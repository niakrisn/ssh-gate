// Package http accepts one HTTP request or CONNECT tunnel per connection.
package http

import (
	"context"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/ingress/relay"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/upstream"
)

const (
	headerReadTimeout = 30 * time.Second
	idleTimeout       = 5 * time.Minute
)

func Start(ctx context.Context, cfg config.Ingress, opener gateway.Opener) (lifecycle.Instance, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if opener == nil {
		return nil, errors.New("missing HTTP opener")
	}
	ln, err := (&net.ListenConfig{}).Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return nil, err
	}
	return relay.Serve(ctx, ln, func(ctx context.Context, client upstream.Conn) {
		serve(ctx, client, cfg.Name, opener)
	}), nil
}

// relay owns admission and shutdown. Give net/http just the accepted socket
// for header limits, body framing and full-duplex HTTP/1.1 handling.
type singleListener struct {
	client   net.Conn
	accepted bool
}

func (l *singleListener) Addr() net.Addr { return l.client.LocalAddr() }
func (l *singleListener) Close() error   { return nil }
func (l *singleListener) Accept() (net.Conn, error) {
	if l.accepted {
		return nil, net.ErrClosed
	}
	l.accepted = true
	return l.client, nil
}

func serve(ctx context.Context, client upstream.Conn, ingress string, opener gateway.Opener) {
	done := make(chan struct{})
	socket := &watchedConn{Conn: client, progress: &activity{}}
	// net/http can write a parse error before the handler or flush a
	// buffered response after it returns. Cover both until StateClosed.
	httpCtx, stopHTTP := context.WithCancel(ctx)
	defer stopHTTP()
	socket.progress.touch()
	go socket.progress.watch(httpCtx, idleTimeout, func() {
		stopHTTP()
		client.Close()
	})
	srv := &http.Server{
		BaseContext:                  func(net.Listener) context.Context { return httpCtx },
		ReadHeaderTimeout:            headerReadTimeout,
		MaxHeaderBytes:               http.DefaultMaxHeaderBytes,
		DisableGeneralOptionsHandler: true,
		ConnState: func(_ net.Conn, state http.ConnState) {
			if state == http.StateClosed {
				close(done)
			}
		},
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			// Interrupt an unfinished upload before net/http closes the body.
			// Writes must remain available until it flushes the final reply.
			defer func() { client.SetReadDeadline(time.Now()) }()
			out := open(w, r, client, ingress, opener)
			if out == nil {
				return
			}
			if r.Method != http.MethodConnect {
				stream(w, r, socket, out)
				return
			}
			_, rw, err := http.NewResponseController(w).Hijack()
			if err != nil {
				out.Close()
				return
			}
			// StateHijacked is terminal. Drain must wait for the full tunnel,
			// including any reply sent after the client half-closes its writer.
			defer close(done)
			connect(ctx, client, rw.Reader, out, stopHTTP)
		}),
	}
	srv.SetKeepAlivesEnabled(false)
	ln := &singleListener{client: socket}
	srv.Serve(ln)
	if ln.accepted {
		<-done
	}
}

// Open in the handler. Transport can detach its dial goroutine and
// return before a late connection is released during shutdown.
func open(w http.ResponseWriter, r *http.Request, client net.Conn, ingress string, opener gateway.Opener) upstream.Conn {
	target, ok := destination(r)
	if !ok {
		http.Error(w, "Invalid proxy request", http.StatusBadRequest)
		return nil
	}
	req := gateway.Request{
		Ingress: ingress, Protocol: "http", Target: target,
		Source: client.RemoteAddr().(*net.TCPAddr).AddrPort(),
	}
	result, err := opener.Open(r.Context(), req)
	if err == nil && result.Conn != nil && r.Context().Err() == nil {
		return result.Conn
	}
	if result.Conn != nil {
		result.Conn.Close()
	}
	if r.Context().Err() != nil {
		client.Close()
	} else {
		http.Error(w, "Connect failed", statusForError(err))
	}
	return nil
}

func destination(r *http.Request) (gateway.Target, bool) {
	var target gateway.Target
	u := r.URL
	if u == nil || u.Hostname() == "" || u.User != nil || strings.HasSuffix(u.Host, ":") {
		return target, false
	}
	if r.Method == http.MethodConnect {
		if r.RequestURI != u.Host || u.Port() == "" {
			return target, false
		}
	} else if u.Scheme != "http" || r.Header.Get("Upgrade") != "" {
		return target, false
	}
	target.Port = 80
	if p := u.Port(); p != "" {
		port, err := strconv.ParseUint(p, 10, 16)
		if err != nil || port == 0 {
			return target, false
		}
		target.Port = uint16(port)
	}
	host := u.Hostname()
	ip, err := netip.ParseAddr(host)
	if err == nil {
		if ip.Zone() != "" || ip.Is6() != strings.HasPrefix(u.Host, "[") {
			return target, false
		}
		target.IP = ip.Unmap()
	} else {
		if strings.ContainsAny(host, "[]:") || strings.HasPrefix(u.Host, "[") {
			return target, false
		}
		target.Name = host
	}
	return target, true
}

func statusForError(err error) int {
	var failure *gateway.Failure
	if errors.As(err, &failure) {
		switch failure.Kind {
		case "invalid":
			return http.StatusBadRequest
		case "denied":
			return http.StatusForbidden
		case "quota", "unavailable":
			return http.StatusServiceUnavailable
		case "timeout":
			return http.StatusGatewayTimeout
		}
	}
	var network net.Error
	if errors.As(err, &network) && network.Timeout() {
		return http.StatusGatewayTimeout
	}
	return http.StatusBadGateway
}

type bufferedClient struct {
	upstream.Conn
	reader io.Reader
}

func (c *bufferedClient) Read(p []byte) (int, error) { return c.reader.Read(p) }

func connect(ctx context.Context, client upstream.Conn, reader io.Reader, out upstream.Conn, stopHTTP context.CancelFunc) {
	if _, err := io.WriteString(client, "HTTP/1.1 200 Connection Established\r\n\r\n"); err != nil {
		out.Close()
		return
	}
	// Only the acknowledgement is subject to the HTTP idle bound.
	stopHTTP()
	relay.Copy(ctx, &bufferedClient{Conn: client, reader: reader}, out)
}
