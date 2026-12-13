package identity

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"ssh-gate/internal/control"
	"ssh-gate/internal/pki"
)

func TestAdminCommandsOffline(t *testing.T) {
	plan := ownerPlan(t.TempDir())
	req := offlineRequest{StateDir: plan.StateDir, PKIDir: plan.PKIDir}
	req.Provider.Name, req.Provider.Type = "company", "x509"
	encode := func() []byte {
		t.Helper()
		data, err := json.Marshal(req)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	if os.Geteuid() == 0 {
		if err := Offline(t.Context(), bytes.NewReader(encode()), io.Discard); err == nil {
			t.Fatal("root helper")
		}
	}
	for _, data := range []string{
		"{}", string(encode()) + " null", strings.Repeat(" ", maxOfflineRequest) + string(encode()),
		strings.Replace(string(encode()), "{", `{"Command":"status",`, 1),
		strings.Replace(string(encode()), "{", `{"private":"secret",`, 1),
		strings.Replace(string(encode()), "{", `{"Device":{"Provider":"other","User":"alice","Name":"phone"},`, 1),
		strings.Replace(string(encode()), "{", `{"Device":{"Provider":"company","User":"alice"},`, 1),
	} {
		var out bytes.Buffer
		err := serveOffline(t.Context(), strings.NewReader(data), &out)
		if err == nil || strings.Contains(err.Error(), "secret") || out.Len() != 0 {
			t.Fatalf("invalid request: %v", err)
		}
	}
	if _, err := os.Stat(plan.StateDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("created state on bad input: %v", err)
	}

	call := func(code int) json.RawMessage {
		t.Helper()
		var out bytes.Buffer
		if err := serveOffline(t.Context(), bytes.NewReader(encode()), &out); err != nil {
			t.Fatal(err)
		}
		var resp control.Response
		if err := json.Unmarshal(out.Bytes(), &resp); err != nil || resp.Code != code || (code == 200) != (resp.Error == "") {
			t.Fatalf("offline reply = %s, error = %v", out.String(), err)
		}
		if code != 200 && string(resp.Result) != "null" {
			t.Fatal("returned data on failure")
		}
		return resp.Result
	}
	call(200)
	db, err := openOwnedStore(plan.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	f := newCutover(t)
	issued := f.change(t, "iphone", "issued", 0)
	revoke := pki.Change{ID: "revoke", Device: issued.Device, Expected: 1, Action: "revoke"}
	req.Change = &revoke
	call(423)
	if _, err := db.Apply(t.Context(), issued); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}

	// A missing CA prevents loading the active generation. A future
	// owner must see the original state and can finish the same revoke.
	call(503)
	db, err = openOwnedStore(plan.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Operation(t.Context(), revoke.ID); !errors.Is(err, pki.ErrOperationNotFound) {
		t.Fatalf("write before Load: %v", err)
	}
	committed, err := db.Apply(t.Context(), revoke)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	var replay pki.Record
	if err := json.Unmarshal(call(200), &replay); err != nil || !sameRecord(replay, committed) {
		t.Fatalf("wrong replay: %v", err)
	}
	req.Change.Expected++
	call(409)
	req.Change = nil
	var list []pki.Record
	if err := json.Unmarshal(call(200), &list); err != nil || len(list) != 1 || !sameRecord(list[0], committed) {
		t.Fatalf("wrong offline list: %v", err)
	}
	device := issued.Device
	req.Device = &device
	if err := json.Unmarshal(call(200), &list); err != nil || len(list) != 1 || !sameRecord(list[0], committed) {
		t.Fatalf("wrong offline device: %v", err)
	}
	device.User = "other"
	if err := json.Unmarshal(call(200), &list); err != nil || len(list) != 0 {
		t.Fatalf("offline list included another user: %v", err)
	}
	req.Change = &revoke
	if err := serveOffline(t.Context(), bytes.NewReader(encode()), io.Discard); err == nil {
		t.Fatal("accepted a list filter on a change")
	}
	if _, err := os.Stat(filepath.Join(plan.StateDir, "identity", "state.db")); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(plan.PKIDir); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("helper created PKI files: %v", err)
	}
}
