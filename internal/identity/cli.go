package identity

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
)

// Run handles a single administrative command. Key operations stay in the
// root process. Only the public change may cross the process boundary.
func Run(ctx context.Context, plan config.Plan, args []string, out io.Writer) error {
	if os.Geteuid() != 0 {
		return fmt.Errorf("administrative commands require root: %w", os.ErrPermission)
	}
	cli := adminCLI{
		init: pki.Init, prepare: pki.Prepare, load: pki.LoadChange, export: pki.Export,
		call: control.Call, offline: callOffline,
	}
	return cli.run(ctx, plan, args, out)
}

type adminCLI struct {
	init    func(config.Plan, string) error
	prepare func(config.Plan, pki.Change) (pki.Change, error)
	load    func(config.Plan, string, string) (pki.Change, error)
	export  func(config.Plan, pki.Change) error
	call    func(context.Context, string, control.Request) (control.Response, error)
	offline func(context.Context, config.Plan, control.Request) (control.Response, error)
}

var errUsage = errors.New("invalid administrative command or arguments")

func (cli adminCLI) run(ctx context.Context, plan config.Plan, args []string, out io.Writer) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	var req control.Request
	switch {
	case len(args) == 1 && args[0] == "status":
		req.Command = "status"
	case len(args) == 2 && (args[0] == "upstreams" || args[0] == "sessions") && args[1] == "list":
		req.Command = args[0] + " list"
	case len(args) == 3 && args[0] == "sessions" && args[1] == "terminate" && args[2] != "":
		req.Command, req.Session = "sessions terminate", session.ID(args[2])
	case len(args) >= 3 && args[0] == "pki":
		return cli.pkiCommand(ctx, plan, args[1:], out)
	default:
		return errUsage
	}
	data, err := cli.request(ctx, plan, req)
	if err != nil {
		return err
	}
	return json.NewEncoder(out).Encode(data)
}

func (cli adminCLI) request(ctx context.Context, plan config.Plan, req control.Request) (json.RawMessage, error) {
	resp, err := cli.call(ctx, plan.ControlSocket, req)
	// A refused or missing socket permits an attempt to acquire ownership.
	// Transport failures after submission leave the operation unconfirmed.
	if (req.Command == "pki list" || req.Command == "pki apply") &&
		(errors.Is(err, os.ErrNotExist) || errors.Is(err, syscall.ECONNREFUSED)) {
		resp, err = cli.offline(ctx, plan, req)
	}
	if err != nil {
		return nil, err
	}
	switch resp.Code {
	case 200:
		return resp.Result, nil
	case 409:
		return nil, pki.ErrConflict
	default:
		return nil, fmt.Errorf("%s incomplete (code %d)", req.Command, resp.Code)
	}
}

func (cli adminCLI) list(ctx context.Context, plan config.Plan, provider string, device *pki.Device) ([]pki.Record, error) {
	data, err := cli.request(ctx, plan, control.Request{Command: "pki list", Provider: provider, Device: device})
	if err != nil {
		return nil, err
	}
	var records []pki.Record
	if err := json.Unmarshal(data, &records); err != nil || device != nil && len(records) > 1 {
		return nil, errors.New("invalid PKI list")
	}
	if records == nil {
		records = []pki.Record{}
	}
	for _, r := range records {
		if !validRecord(r) || r.Device.Provider != provider || device != nil && r.Device != *device {
			return nil, errors.New("invalid PKI record")
		}
	}
	return records, nil
}

func deviceArgs(args []string) (name, id string, err error) {
	for len(args) != 0 {
		key, value, inline := strings.Cut(args[0], "=")
		args = args[1:]
		if !inline && len(args) > 0 {
			value, args = args[0], args[1:]
		}
		if strings.TrimSpace(value) == "" || strings.HasPrefix(value, "--") {
			return "", "", errUsage
		}
		switch {
		case key == "--device" && name == "":
			name = value
		case key == "--operation-id" && id == "" && pki.ValidOperationID(value):
			id = value
		default:
			return "", "", errUsage
		}
	}
	if name == "" {
		return "", "", errUsage
	}
	return name, id, nil
}

func (cli adminCLI) pkiCommand(ctx context.Context, plan config.Plan, args []string, out io.Writer) error {
	action, provider := args[0], args[1]
	if p := plan.Providers[provider]; p.Type != "x509" || p.Name != provider || provider == "" {
		return errors.New("unknown X.509 provider")
	}
	switch action {
	case "init", "list":
		if len(args) != 2 {
			return errUsage
		}
		if action == "init" {
			if err := cli.init(plan, provider); err != nil {
				return err
			}
			return json.NewEncoder(out).Encode(struct{ Provider string }{provider})
		}
		records, err := cli.list(ctx, plan, provider, nil)
		if err != nil {
			return err
		}
		return json.NewEncoder(out).Encode(records)
	case "issue", "reissue", "revoke", "export":
		if len(args) < 4 || strings.TrimSpace(args[2]) == "" || strings.HasPrefix(args[2], "--") {
			return errUsage
		}
	default:
		return errUsage
	}
	name, id, err := deviceArgs(args[3:])
	if err != nil || action == "export" && id != "" {
		return errUsage
	}
	d := pki.Device{Provider: provider, User: args[2], Name: name}
	var ch pki.Change
	if id != "" {
		// Never reconstruct Expected from today's registry for a replay.
		ch, err = cli.load(plan, provider, id)
		if err != nil {
			return fmt.Errorf("load PKI operation: %w", err)
		}
		if ch.ID != id || ch.Action != action || ch.Device != d {
			return pki.ErrConflict
		}
	} else {
		records, err := cli.list(ctx, plan, provider, &d)
		if err != nil {
			return err
		}
		var current pki.Record
		if len(records) == 1 {
			current = records[0]
		}
		active := current.Generation != 0 && !current.Revoked
		if active != (action != "issue") {
			return pki.ErrConflict
		}
		if action == "export" {
			if err := cli.export(plan, current.Change); err != nil {
				return err
			}
			return writeRecord(out, plan, current)
		}
		ch = pki.Change{ID: rand.Text(), Action: action, Device: d, Expected: current.Generation}
	}
	if err := cli.apply(ctx, plan, ch, out); err != nil {
		return fmt.Errorf("PKI %s (--operation-id %s): %w", action, ch.ID, err)
	}
	return nil
}

func (cli adminCLI) apply(ctx context.Context, plan config.Plan, ch pki.Change, out io.Writer) error {
	prepared, err := cli.prepare(plan, ch)
	if err != nil {
		return err
	}
	data, err := cli.request(ctx, plan, control.Request{Command: "pki apply", Provider: ch.Device.Provider, Change: &prepared})
	if err != nil {
		return err
	}
	var r pki.Record
	if json.Unmarshal(data, &r) != nil || !validRecord(r) || !r.Change.Equal(prepared) {
		return errors.New("unconfirmed PKI operation")
	}
	return writeRecord(out, plan, r)
}

func writeRecord(out io.Writer, plan config.Plan, r pki.Record) error {
	result := struct {
		pki.Record
		ExportDir string `json:",omitempty"`
	}{Record: r}
	if !r.Revoked {
		result.ExportDir = filepath.Join(plan.PKIDir, r.Device.Provider, "exports", r.ID)
	}
	return json.NewEncoder(out).Encode(result)
}
