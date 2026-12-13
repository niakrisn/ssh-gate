package http

import (
	"context"
	"errors"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httputil"
	"sync"
	"sync/atomic"
	"time"

	"ssh-gate/internal/upstream"
)

// Transport owns a single pre-opened connection. Closing it here as well
// covers early responses and keeps ownership within the handler lifetime.
func stream(w http.ResponseWriter, r *http.Request, client *watchedConn, out upstream.Conn) {
	progress := client.progress
	conn := &streamConn{
		watchedConn: &watchedConn{Conn: out, progress: progress},
		close:       sync.OnceValue(out.Close),
	}
	defer conn.Close()
	if err := http.NewResponseController(w).EnableFullDuplex(); err != nil {
		http.Error(w, "Full duplex HTTP unavailable", http.StatusInternalServerError)
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	defer context.AfterFunc(ctx, func() { conn.Close() })()
	progress.touch()
	transport := &http.Transport{
		DisableKeepAlives: true, DisableCompression: true,
		ExpectContinueTimeout: time.Second, MaxResponseHeaderBytes: http.DefaultMaxHeaderBytes,
		DialContext: func(context.Context, string, string) (net.Conn, error) { return conn, nil },
	}
	defer transport.CloseIdleConnections()
	request := r.WithContext(ctx)
	if r.Body != nil && r.Body != http.NoBody {
		var body io.Reader = r.Body
		// net/http rejects unsupported expectations before the handler.
		if r.ProtoAtLeast(1, 1) && r.ContentLength != 0 && r.Header.Get("Expect") != "" {
			e := &expectResponse{ResponseWriter: w, body: body, pending: make(http.Header)}
			w, body = e, e
		}
		// ReverseProxy and Transport both close the outgoing body. Only
		// net/http may close the real body after we interrupt pending reads.
		request.Body = io.NopCloser(body)
	}
	proxy := &httputil.ReverseProxy{
		Transport: transport,
		Rewrite: func(p *httputil.ProxyRequest) {
			p.Out.URL = r.URL
			p.Out.Host = r.Host
			// Request.Clone copied the trailer map before the upload filled it.
			p.Out.Trailer = r.Trailer
			p.Out.Header.Del("Proxy-Authorization")
		},
		ModifyResponse: func(resp *http.Response) error {
			if resp.StatusCode == http.StatusSwitchingProtocols {
				return errors.New("HTTP upgrade requires CONNECT")
			}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			http.Error(w, "Bad gateway", statusForError(err))
		},
	}
	proxy.ServeHTTP(w, request)
}

// Transport can start reading the body before ReverseProxy forwards the
// origin's 100, or after the wait expires. Send one explicit 100 at the
// first read to disable net/http's automatic one. Serialize it with other
// responses such as 103, but never hold the lock while waiting for body data.
type expectResponse struct {
	http.ResponseWriter
	body    io.Reader
	first   sync.Once
	mu      sync.Mutex
	pending http.Header
}

func (e *expectResponse) Read(p []byte) (int, error) {
	e.first.Do(func() {
		e.mu.Lock()
		defer e.mu.Unlock()
		if e.pending != nil {
			e.ResponseWriter.WriteHeader(http.StatusContinue)
		}
	})
	return e.body.Read(p)
}

func (e *expectResponse) Unwrap() http.ResponseWriter { return e.ResponseWriter }

func (e *expectResponse) Header() http.Header {
	// ReverseProxy prepares headers while the first read can send 100.
	// Keep them separate until WriteHeader. Trailers go directly through.
	if e.pending != nil {
		return e.pending
	}
	return e.ResponseWriter.Header()
}

func (e *expectResponse) WriteHeader(code int) {
	if code == http.StatusContinue {
		return
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	h := e.ResponseWriter.Header()
	maps.Copy(h, e.pending)
	e.ResponseWriter.WriteHeader(code)
	if code < 200 {
		clear(h)
	} else {
		e.pending = nil
	}
}

type streamConn struct {
	*watchedConn
	close func() error
}

func (c *streamConn) Close() error { return c.close() }

// Both sockets share an idle bound. A transfer making progress in
// either direction may run indefinitely. CONNECT has no idle deadline.
type activity struct {
	last atomic.Int64
}

func (a *activity) touch() { a.last.Store(time.Now().UnixNano()) }

func (a *activity) watch(ctx context.Context, idle time.Duration, expired func()) {
	timer := time.NewTimer(idle)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
			if ctx.Err() != nil {
				return
			}
			left := idle - time.Since(time.Unix(0, a.last.Load()))
			if left <= 0 {
				expired()
				return
			}
			timer.Reset(left)
		}
	}
}

type watchedConn struct {
	upstream.Conn
	progress *activity
}

func (c *watchedConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.progress.touch()
	}
	return n, err
}

func (c *watchedConn) Write(p []byte) (int, error) {
	n, err := c.Conn.Write(p)
	if n > 0 {
		c.progress.touch()
	}
	return n, err
}
