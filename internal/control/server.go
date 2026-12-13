// Package control implements the local administrative API over a Unix socket.
package control

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"ssh-gate/internal/pki"
	"ssh-gate/internal/session"
)

type Runtime interface {
	Status() any
	Upstreams() any
	StopProvider(context.Context, string) error
}

type Operations interface {
	Apply(context.Context, pki.Change) (pki.Record, error)
	List(context.Context, string) ([]pki.Record, error)
}

type Request struct {
	Command, Provider string
	Session           session.ID
	Change            *pki.Change
	Device            *pki.Device `json:",omitempty"`
}

// ValidDeviceFilter checks a pki list selector before either transport
// opens or reads the registry. A nil selector requests the full list.
func ValidDeviceFilter(provider string, d *pki.Device) bool {
	return d == nil || d.Provider == provider && strings.TrimSpace(d.User) != "" && strings.TrimSpace(d.Name) != "" &&
		!strings.ContainsRune(d.User, 0) && !strings.ContainsRune(d.Name, 0)
}

// ListRecords filters only the reply. List still verifies the full snapshot.
func ListRecords(ctx context.Context, ops Operations, provider string, d *pki.Device) ([]pki.Record, error) {
	records, err := ops.List(ctx, provider)
	if err != nil || d == nil {
		return records, err
	}
	for _, record := range records {
		if record.Device == *d {
			return []pki.Record{record}, nil
		}
	}
	return []pki.Record{}, nil
}

type Response struct {
	Code   int
	Result json.RawMessage
	Error  string
}

const (
	endpoint    = "/v1/control"
	maxRequest  = 64 << 10
	maxResponse = 16 << 20
	ioTimeout   = 5 * time.Second
	opTimeout   = 30 * time.Second
)

var errUnsupported = errors.New("control socket requires Linux peer credentials")

type Server struct {
	done  chan error
	close func() error
}

func (s *Server) Done() <-chan error { return s.done }
func (s *Server) Close() error       { return s.close() }

func Serve(path string, rt Runtime, r *session.Registry, ops Operations) (*Server, error) {
	if !supported {
		return nil, errUnsupported
	}
	return serve(path, rt, r, ops, peerUID)
}

type rootKey struct{}

func serve(path string, rt Runtime, r *session.Registry, ops Operations, uid func(net.Conn) (uint32, error)) (*Server, error) {
	if rt == nil || r == nil || ops == nil {
		return nil, errors.New("missing control dependency")
	}
	if err := prepareSocket(path); err != nil {
		return nil, err
	}
	ln, err := net.Listen("unix", path)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0600); err != nil {
		ln.Close()
		return nil, err
	}
	h := &http.Server{
		ReadTimeout:    ioTimeout,
		WriteTimeout:   opTimeout + 2*ioTimeout,
		MaxHeaderBytes: 8 << 10,
		ConnContext: func(ctx context.Context, conn net.Conn) context.Context {
			id, err := uid(conn)
			return context.WithValue(ctx, rootKey{}, err == nil && id == 0)
		},
		Handler: &handler{rt, r, ops},
	}
	h.SetKeepAlivesEnabled(false)
	stopped := make(chan struct{})
	s := &Server{done: make(chan error, 1)}
	s.close = sync.OnceValue(func() error {
		// Shutdown waits for handlers, including changes whose CLI disconnected.
		err := h.Shutdown(context.Background())
		<-stopped
		return err
	})
	go func() {
		err := h.Serve(ln)
		if errors.Is(err, http.ErrServerClosed) {
			err = nil
		}
		s.done <- err
		close(s.done)
		close(stopped)
	}()
	return s, nil
}

func checkSocketPath(path string) error {
	// Cleaning ".." across a symlink can select a different socket directory.
	if !filepath.IsAbs(path) || path != filepath.Clean(path) {
		return errors.New("control socket path must be clean and absolute")
	}
	return nil
}

func prepareSocket(path string) error {
	if err := checkSocketPath(path); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil {
		return err
	}
	if info.Mode() != os.ModeDir|0700 || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("unsafe control socket directory")
	}
	info, err = os.Lstat(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if info.Mode().Type() != os.ModeSocket || int(info.Sys().(*syscall.Stat_t).Uid) != os.Geteuid() {
		return errors.New("unsafe control socket")
	}
	// The owner lock excludes a concurrent restart. Only remove a stale socket.
	conn, err := net.DialTimeout("unix", path, ioTimeout)
	if err == nil {
		conn.Close()
		return syscall.EADDRINUSE
	}
	if !errors.Is(err, syscall.ECONNREFUSED) {
		return err
	}
	return os.Remove(path)
}

type handler struct {
	rt  Runtime
	reg *session.Registry
	ops Operations
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	resp := h.handle(w, r)
	data, err := json.Marshal(resp)
	if err != nil || len(data) > maxResponse {
		resp = Response{Code: http.StatusInternalServerError, Error: "cannot encode control response"}
		data, _ = json.Marshal(resp)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(resp.Code)
	w.Write(data)
}

func (h *handler) handle(w http.ResponseWriter, r *http.Request) Response {
	if r.Context().Value(rootKey{}) != true {
		return Response{Code: http.StatusForbidden, Error: "root required"}
	}
	if r.URL.Path != endpoint {
		return Response{Code: http.StatusNotFound, Error: "unknown endpoint"}
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		return Response{Code: http.StatusMethodNotAllowed, Error: "POST required"}
	}
	body := http.MaxBytesReader(w, r.Body, maxRequest)
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	var req Request
	err := dec.Decode(&req)
	if err == nil {
		err = dec.Decode(new(any))
		if err == io.EOF {
			return h.run(r.Context(), req)
		}
	}
	var tooLarge *http.MaxBytesError
	if errors.As(err, &tooLarge) {
		return Response{Code: http.StatusRequestEntityTooLarge, Error: "control request too large"}
	}
	return Response{Code: http.StatusBadRequest, Error: "invalid control request"}
}

func (h *handler) run(ctx context.Context, req Request) Response {
	if req.Device != nil && (req.Command != "pki list" || req.Change != nil || !ValidDeviceFilter(req.Provider, req.Device)) {
		return Response{Code: http.StatusBadRequest, Error: "invalid device filter"}
	}
	if req.Command == "pki apply" {
		// Once accepted, cutover must finish even if the caller goes away.
		ctx = context.WithoutCancel(ctx)
	}
	ctx, cancel := context.WithTimeout(ctx, opTimeout)
	defer cancel()
	var result any
	var err error
	switch req.Command {
	case "status":
		result = h.rt.Status()
	case "upstreams list":
		result = h.rt.Upstreams()
	case "sessions list":
		result = h.reg.List()
	case "sessions terminate":
		if req.Session == "" {
			return Response{Code: http.StatusBadRequest, Error: "session required"}
		}
		err = h.reg.Terminate(ctx, req.Session)
	case "pki list":
		if req.Provider == "" {
			return Response{Code: http.StatusBadRequest, Error: "provider required"}
		}
		result, err = ListRecords(ctx, h.ops, req.Provider, req.Device)
	case "pki apply":
		if req.Change == nil || req.Change.Device.Provider == "" || req.Provider != "" && req.Provider != req.Change.Device.Provider {
			return Response{Code: http.StatusBadRequest, Error: "invalid PKI change"}
		}
		result, err = h.ops.Apply(ctx, *req.Change)
	default:
		return Response{Code: http.StatusBadRequest, Error: "unknown command"}
	}
	if errors.Is(err, pki.ErrConflict) {
		return Response{Code: http.StatusConflict, Error: pki.ErrConflict.Error()}
	}
	if err != nil {
		return Response{Code: http.StatusServiceUnavailable, Error: req.Command + " incomplete"}
	}
	data, err := json.Marshal(result)
	if err != nil {
		return Response{Code: http.StatusInternalServerError, Error: "cannot encode control result"}
	}
	return Response{Code: http.StatusOK, Result: data}
}
