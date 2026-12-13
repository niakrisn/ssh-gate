package monitoring

import (
	"context"
	"errors"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/web/assets"
)

func Start(plan config.Plan, view func() View) (lifecycle.Instance, error) {
	if view == nil {
		return nil, errors.New("missing monitoring view")
	}
	ln, err := net.Listen("tcp", plan.HealthListen)
	if err != nil {
		return nil, err
	}
	hosts := map[string]bool{"localhost": true, "127.0.0.1": true, "::1": true}
	host, _, _ := net.SplitHostPort(plan.HealthListen)
	if host != "" && !net.ParseIP(host).IsUnspecified() {
		hosts[hostName(host)] = true
	}
	for _, h := range plan.UIAllowedHosts {
		hosts[hostName(h)] = true
	}
	ui := assets.Local()
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !ReadOnly(w, r) {
			return
		}
		switch r.URL.Path {
		case "/healthz":
			_, _ = w.Write([]byte("ok"))
			return
		case "/readyz":
			if !view().Ready {
				http.Error(w, "not ready", http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("ok"))
			return
		}
		if !hosts[hostName(r.Host)] {
			http.Error(w, "forbidden host", http.StatusForbidden)
			return
		}
		switch r.URL.Path {
		case "/api/status":
			WriteJSON(w, view().Status(plan))
		case "/api/connections":
			Connections(w, r, view().Connections)
		default:
			ui.ServeHTTP(w, r)
		}
	})
	return ServeHTTP(context.Background(), &limitedListener{ln, make(chan struct{}, 128)}, &http.Server{Handler: h}, nil), nil
}

func hostName(host string) string {
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	} else if strings.HasPrefix(host, "[") && strings.HasSuffix(host, "]") {
		host = host[1 : len(host)-1]
	}
	return strings.TrimSuffix(strings.ToLower(host), ".")
}

// ReadOnly applies the same response policy to both panels, including errors.
func ReadOnly(w http.ResponseWriter, r *http.Request) bool {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Cache-Control", "no-store")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Security-Policy", "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
	if r.Method != http.MethodGet {
		h.Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

type limitedListener struct {
	net.Listener
	slots chan struct{}
}

type limitedConn struct {
	net.Conn
	release func()
}

func (c *limitedConn) Close() error {
	defer c.release()
	return c.Conn.Close()
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		select {
		case l.slots <- struct{}{}:
			return &limitedConn{c, sync.OnceFunc(func() { <-l.slots })}, nil
		default:
			_ = c.Close()
		}
	}
}

type service struct {
	listener  net.Listener
	http      *http.Server
	accepting context.Context
	stop      context.CancelFunc
	done      chan error
	drained   chan struct{}
}

// ServeHTTP owns a bound listener and its clients. After Serve returns the
// caller's accept barrier may be released, even while handlers finish.
func ServeHTTP(ctx context.Context, ln net.Listener, srv *http.Server, afterServe func()) lifecycle.Instance {
	accepting, stop := context.WithCancel(ctx)
	s := &service{ln, srv, accepting, stop, make(chan error, 1), make(chan struct{})}
	srv.ReadHeaderTimeout = 5 * time.Second
	srv.ReadTimeout = 5 * time.Second
	srv.WriteTimeout = 5 * time.Second
	srv.IdleTimeout = 30 * time.Second
	srv.MaxHeaderBytes = 64 << 10
	srv.DisableGeneralOptionsHandler = true
	// TLS sessions are registered per socket. Keep requests on one socket
	// sequential and wait for StateClosed even after Server.Close returns.
	srv.Protocols = new(http.Protocols)
	srv.Protocols.SetHTTP1(true)
	var clients sync.WaitGroup
	state := srv.ConnState
	srv.ConnState = func(c net.Conn, st http.ConnState) {
		if st == http.StateNew {
			clients.Add(1)
		}
		if state != nil {
			state(c, st)
		}
		if st == http.StateClosed {
			clients.Done()
		}
	}
	unwatch := context.AfterFunc(ctx, func() { _ = s.StopAccept() })
	go func() {
		err := func() error {
			if afterServe != nil {
				defer afterServe()
			}
			return srv.Serve(ln)
		}()
		unwatch()
		if !s.Ready() && (errors.Is(err, net.ErrClosed) || errors.Is(err, http.ErrServerClosed)) {
			err = nil
		}
		stop()
		s.done <- err
		close(s.done)
		clients.Wait()
		close(s.drained)
	}()
	return s
}

func (s *service) Ready() bool        { return s.accepting.Err() == nil }
func (s *service) Done() <-chan error { return s.done }
func (s *service) StopAccept() error {
	s.stop()
	err := s.listener.Close()
	if errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}
func (s *service) Drain(ctx context.Context) error {
	if err := s.http.Shutdown(ctx); err != nil && !errors.Is(err, net.ErrClosed) {
		return err
	}
	select {
	case <-s.drained:
		return nil
	case <-ctx.Done():
		select {
		case <-s.drained:
			return nil
		default:
			return ctx.Err()
		}
	}
}
func (s *service) ForceClose()  { _ = s.StopAccept(); _ = s.http.Close() }
func (s *service) Close() error { return s.StopAccept() }
