package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"

	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/pki"
)

func TestAdminCommands(t *testing.T) {
	if err := Run(t.Context(), config.Plan{}, nil, io.Discard); err == nil {
		t.Fatal("empty command")
	}
	f := newCutover(t)
	plan := f.coord.plan
	plan.ControlSocket = "/run/test/control.sock"
	plan.PKIDir = "/root/pki"
	saved := make(map[string]pki.Change)
	var initialized bool
	var exported pki.Change
	var lostID string
	var loseReply bool
	var applies, lists int
	cli := adminCLI{
		init: func(_ config.Plan, provider string) error {
			initialized = provider == "company"
			return nil
		},
		prepare: func(_ config.Plan, ch pki.Change) (pki.Change, error) {
			if prev, ok := saved[ch.ID]; ok {
				if !ch.Equal(prev) {
					t.Fatal("retry changed original request")
				}
				return prev, nil
			}
			if !ch.Valid() || len(ch.ID) < 20 {
				t.Fatal("invalid operation ID or change")
			}
			// Use a fresh public certificate for the SQLite journal. C5
			// tests the coordinator's trust checks with signed changes.
			if ch.Action != "revoke" {
				ch.DER = f.change(t, ch.Device.Name, ch.ID, ch.Expected).DER
			}
			saved[ch.ID] = ch
			return ch, nil
		},
		load: func(_ config.Plan, provider, id string) (pki.Change, error) {
			if ch, ok := saved[id]; ok && ch.Device.Provider == provider {
				return ch, nil
			}
			return pki.Change{}, os.ErrNotExist
		},
		export: func(_ config.Plan, ch pki.Change) error {
			exported = ch
			return nil
		},
		call: func(ctx context.Context, path string, req control.Request) (control.Response, error) {
			if path != plan.ControlSocket {
				t.Fatalf("socket = %s", path)
			}
			var result any
			var err error
			switch req.Command {
			case "status", "upstreams list", "sessions list":
				result = req.Command
			case "sessions terminate":
				if req.Session != "ike-1" {
					t.Fatalf("session = %q", req.Session)
				}
			case "pki list":
				lists++
				result, err = f.store.List(ctx, req.Provider)
			case "pki apply":
				applies++
				if !req.Change.Equal(saved[req.Change.ID]) {
					t.Fatal("change not saved before submission")
				}
				result, err = f.store.Apply(ctx, *req.Change)
				if err == nil && loseReply {
					lostID, loseReply = req.Change.ID, false
					return control.Response{}, io.ErrUnexpectedEOF
				}
			default:
				t.Fatalf("unexpected command %q", req.Command)
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(result)
			return control.Response{Code: 200, Result: data}, err
		},
	}
	run := func(cmd string) string {
		t.Helper()
		var out bytes.Buffer
		if err := cli.run(t.Context(), plan, strings.Fields(cmd), &out); err != nil {
			t.Fatalf("%s: %v", cmd, err)
		}
		return strings.TrimSpace(out.String())
	}
	for _, cmd := range []string{"status", "upstreams list", "sessions list"} {
		if got := run(cmd); got != `"`+cmd+`"` {
			t.Errorf("%s: %s", cmd, got)
		}
	}
	if run("sessions terminate ike-1") != "null" {
		t.Fatal("session termination")
	}
	if run("pki init company") != `{"Provider":"company"}` || !initialized {
		t.Fatal("provider not initialized")
	}
	if run("pki list company") != "[]" {
		t.Fatal("nonempty registry")
	}
	const device = " company n.kozlov --device iphone"
	change := func(action, extra string) pki.Record {
		t.Helper()
		var result struct {
			pki.Record
			ExportDir string
		}
		if err := json.Unmarshal([]byte(run("pki "+action+device+extra)), &result); err != nil {
			t.Fatal(err)
		}
		if result.Device != (pki.Device{Provider: "company", User: "n.kozlov", Name: "iphone"}) ||
			!result.Change.Equal(saved[result.ID]) || !validRecord(result.Record) {
			t.Fatal("wrong result")
		}
		if !result.Revoked && result.ExportDir != filepath.Join(plan.PKIDir, "company", "exports", result.ID) {
			t.Fatal("missing export path")
		}
		return result.Record
	}
	first := change("issue", "")
	if next := change("export", ""); !sameRecord(first, next) || !exported.Equal(first.Change) || applies != 1 {
		t.Fatal("export changed active certificate")
	}
	rotated := change("reissue", "")
	if rotated.Expected != 1 || rotated.ID == first.ID || bytes.Equal(first.DER, rotated.DER) {
		t.Fatal("wrong reissue")
	}
	loseReply = true
	var out bytes.Buffer
	err := cli.run(t.Context(), plan, strings.Fields("pki revoke"+device), &out)
	if lostID == "" || err == nil || !strings.Contains(err.Error(), "--operation-id "+lostID) || out.Len() != 0 {
		t.Fatalf("lost response: %q, %v", out.String(), err)
	}
	if err := cli.run(t.Context(), plan, strings.Fields("pki export"+device), io.Discard); err == nil {
		t.Fatal("exported revoked certificate")
	}
	latest := change("issue", "")
	if latest.Expected != 3 {
		t.Fatal("new issue lost revoked generation")
	}
	beforeRetry := lists
	replay := change("revoke", " --operation-id "+lostID)
	if replay.Expected != 2 || !replay.Revoked || lists != beforeRetry || len(saved) != 4 {
		t.Fatal("replayed against new generation")
	}
	old := change("issue", " --operation-id="+first.ID)
	if !sameRecord(old, first) || lists != beforeRetry || len(saved) != 4 {
		t.Fatal("reissued on retry")
	}
	var records []pki.Record
	if err := json.Unmarshal([]byte(run("pki list company")), &records); err != nil || len(records) != 1 {
		t.Fatalf("registry: %v", err)
	}
	active := records[0]
	if active.Revoked || !bytes.Equal(active.DER, latest.DER) {
		t.Fatal("stale revoke")
	}
	before := applies
	for _, cmd := range []string{
		"pki revoke" + device + " --operation-id missing",
		"pki issue" + device + " --operation-id " + lostID,
		"pki revoke company someone --device iphone --operation-id " + lostID,
		"pki revoke company n.kozlov --device tablet --operation-id " + lostID,
		"pki export" + device + " --operation-id " + latest.ID,
		"pki revoke" + device + " --device tablet",
		"pki revoke" + device + " --operation-id " + lostID + " --operation-id " + lostID,
		"pki issue company n.kozlov", "pki init company junk", "pki list unknown",
		"pki revoke" + device + " --password secret", "sessions terminate", "status junk",
	} {
		err := cli.run(t.Context(), plan, strings.Fields(cmd), io.Discard)
		if err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("wrong error for %q: %v", cmd, err)
		}
	}
	if applies != before || len(saved) != 4 {
		t.Fatal("invalid retry changed registry")
	}
}

func TestAdminCommandsFallback(t *testing.T) {
	plan := config.Plan{Providers: map[string]config.Provider{"company": {Name: "company", Type: "x509"}}}
	for _, cause := range []error{os.ErrNotExist, syscall.ECONNREFUSED, os.ErrPermission, io.ErrUnexpectedEOF, context.DeadlineExceeded, nil} {
		var calls int
		cli := adminCLI{
			call: func(context.Context, string, control.Request) (control.Response, error) {
				if cause == nil {
					return control.Response{Code: 503, Error: "incomplete"}, nil
				}
				return control.Response{}, &os.PathError{Op: "connect", Path: "socket", Err: cause}
			},
			offline: func(context.Context, config.Plan, control.Request) (control.Response, error) {
				calls++
				return control.Response{}, ErrBusy
			},
		}
		for _, cmd := range []string{"status", "sessions list", "sessions terminate one", "upstreams list"} {
			if err := cli.run(t.Context(), plan, strings.Fields(cmd), io.Discard); err == nil || calls != 0 {
				t.Fatalf("offline runtime command %q: %v", cmd, err)
			}
		}
		err := cli.run(t.Context(), plan, []string{"pki", "list", "company"}, io.Discard)
		allowed := cause == os.ErrNotExist || cause == syscall.ECONNREFUSED
		if err == nil || allowed != (calls == 1) || allowed != errors.Is(err, ErrBusy) {
			t.Errorf("fallback after %v: %d calls, %v", cause, calls, err)
		}
	}
}

func TestAdminSingleDevice(t *testing.T) {
	for _, offline := range []bool{false, true} {
		f := newCutover(t)
		phone, tablet := f.change(t, "phone", "first", 0), f.change(t, "tablet", "second", 0)
		f.seed(t, phone, tablet)
		handle := func(req control.Request) (control.Response, error) {
			var result any
			var err error
			switch req.Command {
			case "pki list":
				if req.Device == nil || *req.Device != phone.Device {
					return control.Response{Code: 500, Error: "full registry exceeds response limit"}, nil
				}
				result, err = control.ListRecords(t.Context(), f.coord, req.Provider, req.Device)
			case "pki apply":
				if req.Device != nil {
					t.Fatal("list filter on apply")
				}
				result, err = f.coord.Apply(t.Context(), *req.Change)
			default:
				t.Fatal(req.Command)
			}
			if err != nil {
				t.Fatal(err)
			}
			data, err := json.Marshal(result)
			return control.Response{Code: 200, Result: data}, err
		}
		cli := adminCLI{
			prepare: func(_ config.Plan, ch pki.Change) (pki.Change, error) { return ch, nil },
			call: func(_ context.Context, _ string, req control.Request) (control.Response, error) {
				if offline {
					return control.Response{}, os.ErrNotExist
				}
				return handle(req)
			},
			offline: func(_ context.Context, _ config.Plan, req control.Request) (control.Response, error) {
				return handle(req)
			},
		}
		err := cli.run(t.Context(), f.coord.plan, strings.Fields("pki revoke company alice --device phone"), io.Discard)
		if err != nil || f.reg.Allowed(cutoverPrincipal(phone)) || !f.reg.Allowed(cutoverPrincipal(tablet)) {
			t.Errorf("wrong admission after revoke, offline=%v: %v", offline, err)
		}
	}
}
