package identity

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"syscall"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/control"
	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
)

const (
	maxOfflineRequest = 64 << 10
	maxOfflineReply   = 16 << 20
)

// The helper needs just the public CA location and subject. It must not
// receive the rest of the plan, credentials, or the user's environment.
type offlineRequest struct {
	StateDir, PKIDir string
	Provider         struct{ Name, Type, Organization, Domain string }
	Change           *pki.Change
	Device           *pki.Device `json:",omitempty"`
}

func serviceCredential() (*syscall.Credential, error) {
	account, err := user.Lookup("ssh-gate")
	if err != nil {
		return nil, err
	}
	group, err := user.LookupGroup("ssh-gate")
	if err != nil || account.Gid != group.Gid {
		return nil, errors.New("invalid ssh-gate service group")
	}
	uid, uerr := strconv.ParseUint(account.Uid, 10, 32)
	gid, gerr := strconv.ParseUint(group.Gid, 10, 32)
	if uerr != nil || gerr != nil || uid == 0 || gid == 0 || uid == 1<<32-1 || gid == 1<<32-1 {
		return nil, errors.New("invalid ssh-gate service credentials")
	}
	// NoSetGroups is false, so even an empty list clears inherited groups.
	return &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}, nil
}

func callOffline(ctx context.Context, plan config.Plan, req control.Request) (control.Response, error) {
	cred, err := serviceCredential()
	if err != nil {
		return control.Response{}, err
	}
	p := plan.Providers[req.Provider]
	input := offlineRequest{StateDir: plan.StateDir, PKIDir: plan.PKIDir, Change: req.Change, Device: req.Device}
	input.Provider.Name, input.Provider.Type = p.Name, p.Type
	input.Provider.Organization, input.Provider.Domain = p.Organization, p.Domain
	data, err := json.Marshal(input)
	if err != nil || len(data) > maxOfflineRequest {
		return control.Response{}, errors.New("invalid offline request")
	}
	ctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "/proc/self/exe", "internal-offline")
	cmd.Dir = "/"
	cmd.Env = []string{}
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: cred}
	cmd.Stdin = bytes.NewReader(data)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return control.Response{}, err
	}
	if err := cmd.Start(); err != nil {
		return control.Response{}, err
	}
	reply, readErr := io.ReadAll(io.LimitReader(stdout, maxOfflineReply+1))
	stdout.Close()
	if err := cmd.Wait(); err != nil {
		return control.Response{}, err
	}
	var resp control.Response
	if readErr != nil || len(reply) > maxOfflineReply || json.Unmarshal(reply, &resp) != nil ||
		resp.Code == 200 && (resp.Result == nil || resp.Error != "") {
		return control.Response{}, errors.New("invalid offline reply")
	}
	if resp.Code == 423 {
		return control.Response{}, ErrBusy
	}
	return resp, nil
}

// Offline is the private entry point of the same binary under the service
// account. A nil Change lists records. No runtime operations are accepted.
func Offline(ctx context.Context, in io.Reader, out io.Writer) error {
	if os.Geteuid() == 0 {
		return errors.New("offline helper must not run as root")
	}
	cred, err := serviceCredential()
	if err != nil {
		return err
	}
	groups, err := os.Getgroups()
	if err != nil || len(groups) != 0 || os.Getuid() != int(cred.Uid) || os.Geteuid() != int(cred.Uid) ||
		os.Getgid() != int(cred.Gid) || os.Getegid() != int(cred.Gid) {
		return errors.New("unexpected offline helper credentials")
	}
	return serveOffline(ctx, in, out)
}

func serveOffline(ctx context.Context, in io.Reader, out io.Writer) error {
	data, err := io.ReadAll(io.LimitReader(in, maxOfflineRequest+1))
	if err != nil || len(data) > maxOfflineRequest {
		return errors.New("invalid offline input")
	}
	var req offlineRequest
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if dec.Decode(&req) != nil || dec.Decode(new(any)) != io.EOF {
		return errors.New("invalid offline request")
	}
	p := req.Provider
	if p.Type != "x509" || p.Name == "" || !filepath.IsAbs(req.StateDir) || filepath.Clean(req.StateDir) != req.StateDir ||
		!control.ValidDeviceFilter(p.Name, req.Device) ||
		req.Change != nil && (req.Device != nil || !req.Change.Valid() || req.Change.Device.Provider != p.Name) {
		return errors.New("invalid offline parameters")
	}
	plan := config.Plan{StateDir: req.StateDir, PKIDir: req.PKIDir, Providers: map[string]config.Provider{
		p.Name: {Name: p.Name, Type: p.Type, Organization: p.Organization, Domain: p.Domain},
	}}
	result, err := offlineRegistry(ctx, plan, req)
	var resp control.Response
	switch {
	case errors.Is(err, ErrBusy):
		resp = control.Response{Code: 423, Error: ErrBusy.Error()}
	case errors.Is(err, pki.ErrConflict):
		resp = control.Response{Code: 409, Error: pki.ErrConflict.Error()}
	case err != nil:
		resp = control.Response{Code: 503, Error: "offline PKI operation incomplete"}
	default:
		resp.Code = 200
		resp.Result, err = json.Marshal(result)
		if err != nil {
			return err
		}
	}
	return json.NewEncoder(out).Encode(resp)
}

func offlineRegistry(ctx context.Context, plan config.Plan, req offlineRequest) (result any, err error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	store, err := openOwnedStore(plan.StateDir)
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, store.Close()) }()
	coord := NewCoordinator(plan, store, session.NewRegistry(), nil)
	if req.Change == nil {
		return control.ListRecords(ctx, coord, req.Provider.Name, req.Device)
	}
	if err := coord.Load(ctx, req.Provider.Name); err != nil {
		return nil, err
	}
	return coord.Apply(ctx, *req.Change)
}
