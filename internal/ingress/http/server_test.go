package http

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"golang.org/x/crypto/ssh"

	"ssh-gate/internal/config"
	"ssh-gate/internal/gateway"
	"ssh-gate/internal/lifecycle"
	"ssh-gate/internal/upstream"
)

type openFunc func(context.Context, gateway.Request) (gateway.Result, error)

func (f openFunc) Open(ctx context.Context, req gateway.Request) (gateway.Result, error) {
	return f(ctx, req)
}

func startTestProxy(t *testing.T, open openFunc) lifecycle.Instance {
	t.Helper()
	if open == nil {
		open = func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
			if !req.Target.IP.IsLoopback() {
				return gateway.Result{}, fmt.Errorf("unexpected destination %v", req.Target)
			}
			addr := netip.AddrPortFrom(req.Target.IP, req.Target.Port)
			c, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr.String())
			if err != nil {
				return gateway.Result{}, err
			}
			return gateway.Result{Conn: c.(*net.TCPConn)}, nil
		}
	}
	cfg := config.Ingress{Name: "local", Type: "http", Listen: "127.0.0.1:0"}
	s, err := Start(t.Context(), cfg, open)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		s.ForceClose()
		drain, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		if err := s.Drain(drain); err != nil {
			t.Error(err)
		}
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	if !s.Ready() {
		t.Fatal("proxy not ready")
	}
	return s
}

func proxyAddr(s lifecycle.Instance) string {
	return s.(interface{ Addr() net.Addr }).Addr().String()
}

func TestHTTPStart(t *testing.T) {
	cfg := config.Ingress{Name: "local", Type: "http", Listen: "127.0.0.1:0"}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
		return gateway.Result{}, errors.New("unexpected open")
	})
	if _, err := Start(ctx, cfg, open); !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
	if _, err := Start(t.Context(), cfg, nil); err == nil {
		t.Fatal("missing opener accepted")
	}
	s := startTestProxy(t, nil)
	cfg.Listen = proxyAddr(s)
	if _, err := Start(t.Context(), cfg, open); err == nil {
		t.Fatal("busy address accepted")
	}
	if err := s.StopAccept(); err != nil || s.Ready() {
		t.Fatal(err, s.Ready())
	}
	ctx, stop := context.WithTimeout(t.Context(), time.Second)
	defer stop()
	if err := s.Drain(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestHTTPConnect(t *testing.T) {
	for _, tc := range []struct {
		authority string
		target    gateway.Target
	}{
		{"Target.invalid.:443", gateway.Target{Name: "Target.invalid.", Port: 443}},
		{"192.0.2.1:8443", gateway.Target{IP: netip.MustParseAddr("192.0.2.1"), Port: 8443}},
		{"[2001:db8::1]:443", gateway.Target{IP: netip.MustParseAddr("2001:db8::1"), Port: 443}},
	} {
		t.Run(tc.authority, func(t *testing.T) {
			addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
				io.Copy(c, c)
				io.WriteString(c, "after EOF")
			})
			opened := make(chan gateway.Request, 1)
			s := startTestProxy(t, func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
				opened <- req
				conn, err := (&net.Dialer{}).DialContext(ctx, "tcp", addr)
				if err != nil {
					return gateway.Result{}, err
				}
				return gateway.Result{Conn: conn.(*net.TCPConn)}, nil
			})
			c, br := proxyHTTPConn(t, s)
			prefix := []byte("PAYLOAD")
			if _, err := fmt.Fprintf(c, "CONNECT %s HTTP/1.1\r\nHost: ignored\r\n\r\n%s", tc.authority, prefix); err != nil {
				t.Fatal(err)
			}
			r, err := http.ReadResponse(br, nil)
			if err != nil {
				t.Fatal(err)
			}
			status := r.StatusCode
			got := make([]byte, len(prefix))
			if _, err := io.ReadFull(br, got); err != nil {
				t.Fatal(err)
			}
			if status != 200 || !bytes.Equal(got, prefix) {
				t.Fatal(status)
			}
			want := gateway.Request{Ingress: "local", Protocol: "http", Source: c.LocalAddr().(*net.TCPAddr).AddrPort(), Target: tc.target}
			if req := <-opened; req != want {
				t.Fatalf("request=%+v want=%+v", req, want)
			}
			if err := s.StopAccept(); err != nil || s.Ready() {
				t.Fatal(err, s.Ready())
			}
			select {
			case err := <-s.Done():
				if err != nil {
					t.Fatal(err)
				}
			case <-time.After(time.Second):
				t.Fatal("accept still blocked")
			}
			drain, cancel := context.WithTimeout(t.Context(), 30*time.Millisecond)
			defer cancel()
			if err := s.Drain(drain); !errors.Is(err, context.DeadlineExceeded) {
				t.Fatal("premature drain", err)
			}
			if _, err := io.WriteString(c, "MORE"); err != nil {
				t.Fatal(err)
			}
			if err := c.(*net.TCPConn).CloseWrite(); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(br); err != nil || string(got) != "MOREafter EOF" {
				t.Fatal(string(got), err)
			}
			finish, stop := context.WithTimeout(t.Context(), time.Second)
			defer stop()
			if err := s.Drain(finish); err != nil {
				t.Fatal(err)
			}
		})
	}
}

type countedConn struct {
	upstream.Conn
	closes atomic.Int32
}

func (c *countedConn) Close() error {
	c.closes.Add(1)
	if c.Conn == nil {
		return nil
	}
	return c.Conn.Close()
}

func TestHTTPGatewayFailures(t *testing.T) {
	for _, tc := range []struct {
		kind   string
		status int
	}{
		{"invalid", 400}, {"denied", 403}, {"unavailable", 503}, {"quota", 503},
		{"timeout", 504}, {"dial", 502}, {"dns", 502}, {"canceled", 502},
	} {
		for _, method := range []string{"CONNECT", "GET"} {
			t.Run(method+"/"+tc.kind, func(t *testing.T) {
				result := &countedConn{}
				opened := make(chan gateway.Request, 1)
				s := startTestProxy(t, func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
					opened <- req
					return gateway.Result{Conn: result}, fmt.Errorf("open: %w", &gateway.Failure{Kind: tc.kind, Err: errors.New("private reason")})
				})
				c, br := proxyHTTPConn(t, s)
				line, port := "GET http://Name.invalid./a", uint16(80)
				if method == "CONNECT" {
					line, port = "CONNECT Name.invalid.:443", 443
				}
				fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: ignored\r\n\r\n", line)
				r, err := http.ReadResponse(br, nil)
				if err != nil {
					t.Fatal(err)
				}
				body, err := io.ReadAll(r.Body)
				r.Body.Close()
				if err != nil || r.StatusCode != tc.status || bytes.Contains(body, []byte("private reason")) || result.closes.Load() != 1 {
					t.Fatal(r.StatusCode, string(body), result.closes.Load(), err)
				}
				want := gateway.Request{Ingress: "local", Protocol: "http", Source: c.LocalAddr().(*net.TCPAddr).AddrPort(), Target: gateway.Target{Name: "Name.invalid.", Port: port}}
				if req := <-opened; req != want {
					t.Fatalf("request=%+v want=%+v", req, want)
				}
			})
		}
	}
}

func TestHTTPRejectBeforeOpen(t *testing.T) {
	var calls atomic.Int32
	s := startTestProxy(t, func(context.Context, gateway.Request) (gateway.Result, error) {
		calls.Add(1)
		return gateway.Result{}, errors.New("unexpected dial")
	})
	for _, req := range []string{
		"GET /", "OPTIONS *", "GET ftp://host.invalid/file", "GET https://host.invalid/",
		"GET http:///path", "GET http://host.invalid:/", "GET http://host.invalid:0/", "GET http://192.0.2.1:70000/",
		"GET http://[example.invalid]/", "GET http://[192.0.2.1]/", "GET http://[fe80::1%25eth0]/",
		"CONNECT 192.0.2.1:0", "CONNECT 192.0.2.1:70000", "CONNECT 192.0.2.1:abc",
		"CONNECT host.invalid", "CONNECT :443", "CONNECT host.invalid:443/path",
	} {
		c, br := proxyHTTPConn(t, s)
		fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: ignored\r\n\r\n", req)
		checkStatus(t, br, 400)
	}
	for _, te := range []string{"gzip", "gzip, chunked", "chunked, gzip"} {
		c, br := proxyHTTPConn(t, s)
		fmt.Fprintf(c, "POST http://host.invalid/ HTTP/1.1\r\nHost: ignored\r\nTransfer-Encoding: %s\r\n\r\n", te)
		checkStatus(t, br, 501)
	}
	c, br := proxyHTTPConn(t, s)
	go func() {
		fmt.Fprintf(c, "GET http://host.invalid/ HTTP/1.1\r\nHost: ignored\r\n")
		line := "X-Fill: " + strings.Repeat("a", 1000) + "\r\n"
		for range 2 * http.DefaultMaxHeaderBytes / len(line) {
			if _, err := io.WriteString(c, line); err != nil {
				return
			}
		}
	}()
	checkStatus(t, br, 431)
	if calls.Load() != 0 {
		t.Fatal("unexpected opens", calls.Load())
	}
}

func checkStatus(t *testing.T, br *bufio.Reader, want int) {
	t.Helper()
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != want {
		t.Fatalf("status=%d want=%d", r.StatusCode, want)
	}
}
func rawHTTPOrigin(t *testing.T, serve func(net.Conn)) (string, <-chan struct{}) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(3 * time.Second))
		serve(c)
	}()
	t.Cleanup(func() {
		ln.Close()
		select {
		case <-done:
		case <-time.After(4 * time.Second):
			t.Error("origin handler did not stop")
		}
	})
	return ln.Addr().String(), done
}

func proxyHTTPConn(t *testing.T, s lifecycle.Instance) (net.Conn, *bufio.Reader) {
	t.Helper()
	c, err := net.Dial("tcp", proxyAddr(s))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { c.Close() })
	c.SetDeadline(time.Now().Add(2 * time.Second))
	return c, bufio.NewReader(c)
}

func TestHTTPExpectContinue(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", chunked), func(t *testing.T) {
			addr, done := rawHTTPOrigin(t, func(c net.Conn) {
				r, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					t.Error(err)
					return
				}
				io.WriteString(c, "HTTP/1.1 100 Continue\r\n\r\n")
				b, err := io.ReadAll(r.Body)
				if err != nil || string(b) != "hello" {
					t.Errorf("upload=%q err=%v", b, err)
					return
				}
				io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\ndone")
			})
			s := startTestProxy(t, nil)
			c, br := proxyHTTPConn(t, s)
			framing, body := "Content-Length: 5", "hello"
			if chunked {
				framing, body = "Transfer-Encoding: chunked", "5\r\nhello\r\n0\r\n\r\n"
			}
			fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nExpect: 100-continue\r\n%s\r\n\r\n", addr, addr, framing)
			r, err := http.ReadResponse(br, nil)
			if err != nil || r.StatusCode != 100 {
				t.Fatalf("continue=%v err=%v", r, err)
			}
			io.WriteString(c, body)
			r, err = http.ReadResponse(br, nil)
			if err != nil || r.StatusCode != 200 {
				t.Fatalf("final=%v err=%v", r, err)
			}
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || string(b) != "done" {
				t.Fatalf("response=%q err=%v", b, err)
			}
			<-done
		})
	}
}

func TestHTTPDelayedContinue(t *testing.T) {
	for _, chunked := range []bool{false, true} {
		t.Run(fmt.Sprintf("chunked=%v", chunked), func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				defer client.Close()
				defer server.Close()
				proxy, origin := net.Pipe()
				defer proxy.Close()
				defer origin.Close()
				open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
					return gateway.Result{Conn: pipeConn{proxy}}, nil
				})
				go serve(t.Context(), pipeConn{server}, "test", open)
				start := time.Now()
				client.SetDeadline(start.Add(10 * time.Second))
				origin.SetDeadline(start.Add(10 * time.Second))
				framing, body := "Content-Length: 5", "hello"
				if chunked {
					framing, body = "Transfer-Encoding: chunked", "5\r\nhello\r\n0\r\n\r\n"
				}
				fmt.Fprintf(client, "POST http://target.invalid/ HTTP/1.1\r\nHost: ignored\r\nExpect: 100-continue\r\n%s\r\n\r\n", framing)
				req, err := http.ReadRequest(bufio.NewReader(origin))
				if err != nil || req.Header.Get("Expect") != "100-continue" {
					t.Fatal(req, err)
				}
				br := bufio.NewReader(client)
				io.WriteString(origin, "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\n")
				hints, err := http.ReadResponse(br, nil)
				if err != nil || hints.StatusCode != 103 || hints.Header.Get("Link") != "</a>" {
					t.Fatal(hints, err)
				}
				// Withhold the origin's 100 until Transport times out and
				// reading the body makes net/http send its automatic 100.
				checkStatus(t, br, 100)
				if elapsed := time.Since(start); elapsed != time.Second {
					t.Fatal("automatic 100 after", elapsed)
				}
				io.WriteString(origin, "HTTP/1.1 100 Continue\r\nX-Late: hidden\r\n\r\n")
				io.WriteString(client, body)
				data, err := io.ReadAll(req.Body)
				if err != nil || string(data) != "hello" {
					t.Fatal(string(data), err)
				}
				// The response controller must still flush the first chunk
				// before the origin supplies the final trailer.
				go io.WriteString(origin, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Result\r\n\r\n4\r\ndone\r\n")
				final, err := http.ReadResponse(br, nil)
				if err != nil || final.StatusCode != 200 {
					t.Fatalf("final=%v err=%v", final, err)
				}
				data = make([]byte, 4)
				if _, err := io.ReadFull(final.Body, data); err != nil || string(data) != "done" || final.Header.Get("Link") != "" || final.Header.Get("X-Late") != "" {
					t.Fatal(string(data), final.Header, err)
				}
				io.WriteString(origin, "0\r\nX-Result: complete\r\n\r\n")
				data, err = io.ReadAll(final.Body)
				final.Body.Close()
				if err != nil || len(data) != 0 || final.Trailer.Get("X-Result") != "complete" {
					t.Fatal(string(data), final.Trailer, err)
				}
			})
		})
	}
}

func TestHTTPEarlyFinalResponse(t *testing.T) {
	for _, code := range []int{401, 413} {
		for _, expect := range []bool{false, true} {
			t.Run(fmt.Sprintf("%d/expect=%v", code, expect), func(t *testing.T) {
				closed := make(chan error, 1)
				addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
					br := bufio.NewReader(c)
					if _, err := http.ReadRequest(br); err != nil {
						closed <- err
						return
					}
					fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 6\r\n\r\ndenied", code, http.StatusText(code))
					_, err := io.Copy(io.Discard, br)
					closed <- err
				})
				s := startTestProxy(t, nil)
				c, br := proxyHTTPConn(t, s)
				head := ""
				if expect {
					head = "Expect: 100-continue\r\n"
				}
				fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 10000000\r\n%s\r\n", addr, addr, head)
				if !expect {
					io.WriteString(c, "partial")
				}
				var r *http.Response
				for {
					var err error
					r, err = http.ReadResponse(br, nil)
					if err != nil {
						t.Fatal(err)
					}
					if r.StatusCode != 100 {
						break
					}
				}
				if r.StatusCode != code {
					t.Fatalf("status=%d", r.StatusCode)
				}
				b, err := io.ReadAll(r.Body)
				r.Body.Close()
				if err != nil || string(b) != "denied" {
					t.Fatalf("response=%q err=%v", b, err)
				}
				select {
				case err := <-closed:
					if err != nil {
						t.Fatalf("upstream did not close promptly: %v", err)
					}
				case <-time.After(time.Second):
					t.Fatal("unfinished upload retained upstream")
				}
			})
		}
	}
}

func TestHTTPHopHeaders(t *testing.T) {
	seen := make(chan *http.Request, 1)
	addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
		r, err := http.ReadRequest(bufio.NewReader(c))
		if err != nil {
			t.Error(err)
			return
		}
		seen <- r
		io.WriteString(c, "HTTP/1.1 200 OK\r\nConnection: X-Secret\r\nX-Secret: hidden\r\nContent-Length: 2\r\n\r\nok")
	})
	s := startTestProxy(t, nil)
	c, br := proxyHTTPConn(t, s)
	fmt.Fprintf(c, "GET http://%s/path?a=1%%202 HTTP/1.1\r\nHost: %s\r\nConnection: X-Secret\r\nX-Secret: hidden\r\nProxy-Authorization: secret\r\nX-Forwarded-For: forged\r\nForwarded: forged\r\n\r\n", addr, addr)
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	q := <-seen
	for _, k := range []string{"X-Secret", "Proxy-Authorization", "X-Forwarded-For", "Forwarded"} {
		if q.Header.Get(k) != "" {
			t.Errorf("forwarded %s", k)
		}
	}
	if q.URL.RequestURI() != "/path?a=1%202" || q.Host != addr {
		t.Fatalf("target changed: %s %s", q.Host, q.URL)
	}
	if r.Header.Get("X-Secret") != "" {
		t.Error("response hop header leaked")
	}
}

func TestHTTPUpgradeRejected(t *testing.T) {
	addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(c)); err == nil {
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
		}
	})
	s := startTestProxy(t, nil)
	c, br := proxyHTTPConn(t, s)
	fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n", addr, addr)
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 400 {
		t.Fatalf("upgrade=%d", r.StatusCode)
	}
}

func TestHTTPInterimResponses(t *testing.T) {
	addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
		if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
			t.Error(err)
			return
		}
		io.WriteString(c, "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
	})
	s := startTestProxy(t, nil)
	c, br := proxyHTTPConn(t, s)
	fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
	for _, code := range []int{103, 100, 200} {
		r, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		if r.StatusCode != code {
			t.Fatalf("status=%d want %d", r.StatusCode, code)
		}
		if code != 103 && r.Header.Get("Link") != "" {
			t.Fatal("interim headers merged into later response")
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || (code == 200 && strings.TrimSpace(string(b)) != "ok") {
			t.Fatalf("body=%q err=%v", b, err)
		}
	}
}

func TestHTTPFraming(t *testing.T) {
	for _, tc := range []struct {
		method string
		code   int
	}{{"HEAD", 200}, {"GET", 204}, {"GET", 304}} {
		t.Run(fmt.Sprintf("%s/%d", tc.method, tc.code), func(t *testing.T) {
			addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
				if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
					t.Error(err)
					return
				}
				fmt.Fprintf(c, "HTTP/1.1 %d %s\r\nContent-Length: 10\r\n\r\n", tc.code, http.StatusText(tc.code))
			})
			c, br := proxyHTTPConn(t, startTestProxy(t, nil))
			fmt.Fprintf(c, "%s http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", tc.method, addr, addr)
			r, err := http.ReadResponse(br, &http.Request{Method: tc.method})
			if err != nil {
				t.Fatal(err)
			}
			b, err := io.ReadAll(r.Body)
			r.Body.Close()
			if err != nil || len(b) != 0 || r.StatusCode != tc.code {
				t.Fatalf("status=%d body=%q err=%v", r.StatusCode, b, err)
			}
		})
	}
	t.Run("chunked trailers and TE over CL", func(t *testing.T) {
		seen := make(chan error, 1)
		addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
			r, err := http.ReadRequest(bufio.NewReader(c))
			if err != nil {
				seen <- err
				return
			}
			b, err := io.ReadAll(r.Body)
			if err == nil && (string(b) != "hello" || r.Trailer.Get("X-Checksum") != "value" || r.ContentLength != -1 || r.Header.Get("Content-Length") != "") {
				err = fmt.Errorf("bad framing: body=%q length=%d trailer=%v", b, r.ContentLength, r.Trailer)
			}
			seen <- err
			io.WriteString(c, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-Final\r\nContent-Encoding: gzip\r\n\r\n3\r\nabc\r\n0\r\nX-Final: complete\r\n\r\n")
		})
		c, br := proxyHTTPConn(t, startTestProxy(t, nil))
		fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nHost: %s\r\nContent-Length: 999\r\nTransfer-Encoding: chunked\r\nTrailer: X-Checksum\r\n\r\n5\r\nhello\r\n0\r\nX-Checksum: value\r\n\r\n", addr, addr)
		r, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if err != nil || string(b) != "abc" || r.Trailer.Get("X-Final") != "complete" || r.Header.Get("Content-Encoding") != "gzip" {
			t.Fatalf("body=%q headers=%v trailers=%v err=%v", b, r.Header, r.Trailer, err)
		}
		if err := <-seen; err != nil {
			t.Fatal(err)
		}
	})
	t.Run("conflicting content lengths", func(t *testing.T) {
		c, br := proxyHTTPConn(t, startTestProxy(t, nil))
		io.WriteString(c, "POST http://127.0.0.1:9/ HTTP/1.1\r\nHost: 127.0.0.1:9\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n")
		r, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		r.Body.Close()
		if r.StatusCode != 400 {
			t.Fatalf("status=%d", r.StatusCode)
		}
	})
	t.Run("truncated response", func(t *testing.T) {
		addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
				t.Error(err)
				return
			}
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 10000\r\n\r\n"+strings.Repeat("a", 6000))
		})
		c, br := proxyHTTPConn(t, startTestProxy(t, nil))
		fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: %s\r\n\r\n", addr, addr)
		r, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		b, err := io.ReadAll(r.Body)
		r.Body.Close()
		if !errors.Is(err, io.ErrUnexpectedEOF) || len(b) == 0 || !bytes.Equal(b, bytes.Repeat([]byte("a"), len(b))) {
			t.Fatalf("partial response len=%d err=%v", len(b), err)
		}
	})
}

func writeChunks(w io.Writer, size int64, sent *atomic.Int64) error {
	buf := bytes.Repeat([]byte("z"), 32<<10)
	for size > 0 {
		n := int(min(size, int64(len(buf))))
		if _, err := fmt.Fprintf(w, "%x\r\n", n); err != nil {
			return err
		}
		written, err := w.Write(buf[:n])
		if sent != nil {
			sent.Add(int64(written))
		}
		if err != nil {
			return err
		}
		if _, err := io.WriteString(w, "\r\n"); err != nil {
			return err
		}
		size -= int64(n)
	}
	_, err := io.WriteString(w, "0\r\n\r\n")
	return err
}

func TestHTTPChunkedStreamsBeforeEOF(t *testing.T) {
	first := make(chan error, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b := make([]byte, 5)
		_, err := io.ReadFull(r.Body, b)
		if err == nil && string(b) != "hello" {
			err = fmt.Errorf("first chunk=%q", b)
		}
		first <- err
		io.Copy(io.Discard, r.Body)
		io.WriteString(w, "ok")
	}))
	defer origin.Close()
	s := startTestProxy(t, nil)
	c, br := proxyHTTPConn(t, s)
	defer c.Close()
	fmt.Fprintf(c, "POST %s/ HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", origin.URL, strings.TrimPrefix(origin.URL, "http://"))
	select {
	case err := <-first:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(300 * time.Millisecond):
		t.Fatal("origin received no chunk before client EOF")
	}
	io.WriteString(c, "0\r\n\r\n")
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("status=%d", r.StatusCode)
	}
}

func TestHTTPChunkedLargeUpload(t *testing.T) {
	const size = 64 << 20
	type receipt struct {
		size int64
		sum  []byte
		err  error
	}
	seen := make(chan receipt, 1)
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := sha256.New()
		n, err := io.CopyBuffer(h, r.Body, make([]byte, 32<<10))
		seen <- receipt{n, h.Sum(nil), err}
		io.WriteString(w, "ok")
	}))
	defer origin.Close()
	c, br := proxyHTTPConn(t, startTestProxy(t, nil))
	defer c.Close()
	c.SetDeadline(time.Now().Add(20 * time.Second))
	fmt.Fprintf(c, "POST %s/ HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n", origin.URL, strings.TrimPrefix(origin.URL, "http://"))
	written := make(chan error, 1)
	go func() { written <- writeChunks(c, size, nil) }()
	r, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	r.Body.Close()
	if r.StatusCode != 200 {
		t.Fatalf("large upload rejected: %d", r.StatusCode)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	got := <-seen
	h := sha256.New()
	buf := bytes.Repeat([]byte("z"), 32<<10)
	for range size / len(buf) {
		h.Write(buf)
	}
	if got.err != nil || got.size != size || !bytes.Equal(got.sum, h.Sum(nil)) {
		t.Fatalf("upload size=%d hash=%x err=%v", got.size, got.sum, got.err)
	}
}

func TestHTTPChunkedBackpressure(t *testing.T) {
	first, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer close(done)
		io.ReadFull(r.Body, make([]byte, 32<<10))
		close(first)
		<-release
		io.Copy(io.Discard, r.Body)
	}))
	defer origin.Close()
	defer close(release)
	s := startTestProxy(t, nil)
	c, _ := proxyHTTPConn(t, s)
	defer c.Close()
	c.(*net.TCPConn).SetWriteBuffer(32 << 10)
	fmt.Fprintf(c, "POST %s/ HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n", origin.URL, strings.TrimPrefix(origin.URL, "http://"))
	c.SetWriteDeadline(time.Now().Add(300 * time.Millisecond))
	var sent atomic.Int64
	written := make(chan error, 1)
	go func() { written <- writeChunks(c, 64<<20, &sent) }()
	select {
	case <-first:
	case <-time.After(time.Second):
		t.Fatal("origin never saw first bytes")
	}
	select {
	case err := <-written:
		if err == nil {
			t.Fatal("client sent whole upload despite blocked origin")
		}
	case <-time.After(time.Second):
		t.Fatal("write deadline did not stop blocked client")
	}
	if n := sent.Load(); n >= 16<<20 {
		t.Fatalf("proxy absorbed %d bytes behind blocked origin", n)
	}
}

func TestHTTPStreamingMemory(t *testing.T) {
	const clients, size = 8, 64 << 20
	var received atomic.Int64
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 32<<10)
		for {
			n, err := r.Body.Read(buf)
			received.Add(int64(n))
			if n > 0 {
				time.Sleep(100 * time.Microsecond)
			}
			if err == io.EOF {
				break
			}
			if err != nil {
				http.Error(w, err.Error(), 400)
				return
			}
		}
		io.WriteString(w, "ok")
	}))
	defer origin.Close()
	s := startTestProxy(t, nil)
	upload := func(size int64) error {
		c, err := net.Dial("tcp", proxyAddr(s))
		if err != nil {
			return err
		}
		defer c.Close()
		c.SetDeadline(time.Now().Add(30 * time.Second))
		fmt.Fprintf(c, "POST %s/ HTTP/1.1\r\nHost: %s\r\nTransfer-Encoding: chunked\r\n\r\n", origin.URL, strings.TrimPrefix(origin.URL, "http://"))
		if err := writeChunks(c, size, nil); err != nil {
			return err
		}
		r, err := http.ReadResponse(bufio.NewReader(c), nil)
		if err != nil {
			return err
		}
		_, err = io.Copy(io.Discard, r.Body)
		r.Body.Close()
		if r.StatusCode != 200 {
			return fmt.Errorf("upload status %d", r.StatusCode)
		}
		return err
	}
	// Warm the server/runtime before taking the baseline. Neither generator
	// nor receiver stores the transferred payload.
	if err := upload(32 << 10); err != nil {
		t.Fatal(err)
	}
	runtime.GC()
	var baseline runtime.MemStats
	runtime.ReadMemStats(&baseline)
	var peak atomic.Uint64
	peak.Store(baseline.HeapAlloc)
	stop, sampled := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(sampled)
		tick := time.NewTicker(5 * time.Millisecond)
		defer tick.Stop()
		for {
			var stats runtime.MemStats
			runtime.ReadMemStats(&stats)
			if stats.HeapAlloc > peak.Load() {
				peak.Store(stats.HeapAlloc)
			}
			select {
			case <-stop:
				return
			case <-tick.C:
			}
		}
	}()
	var wg sync.WaitGroup
	errs := make(chan error, clients)
	for range clients {
		wg.Add(1)
		go func() { defer wg.Done(); errs <- upload(size) }()
	}
	wg.Wait()
	close(stop)
	<-sampled
	close(errs)
	for err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if n := received.Load(); n != clients*size+(32<<10) {
		t.Errorf("received %d bytes", n)
	}
	extra := peak.Load() - baseline.HeapAlloc
	t.Logf("extra peak HeapAlloc: %d bytes for eight 64MiB uploads", extra)
	if extra >= 64<<20 {
		t.Fatalf("streaming retained %d extra bytes, limit 64MiB", extra)
	}
}

// A local SSH channel has no socket deadlines and shares its transport.
func sshUpload(t *testing.T, consume func(io.Reader)) openFunc {
	t.Helper()
	_, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	cfg := &ssh.ServerConfig{NoClientAuth: true}
	cfg.AddHostKey(signer)
	addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
		server, chans, requests, err := ssh.NewServerConn(c, cfg)
		if err != nil {
			t.Error(err)
			return
		}
		defer server.Close()
		go ssh.DiscardRequests(requests)
		ch, ok := <-chans
		if !ok {
			return
		}
		channel, reqs, err := ch.Accept()
		if err != nil {
			t.Error(err)
			return
		}
		go ssh.DiscardRequests(reqs)
		consume(channel)
		channel.Close()
		server.Wait()
	})
	client, err := ssh.Dial("tcp", addr, &ssh.ClientConfig{User: "test", HostKeyCallback: ssh.FixedHostKey(signer.PublicKey()), Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { client.Close() })
	return func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
		c, err := client.DialContext(ctx, "tcp", netip.AddrPortFrom(req.Target.IP, req.Target.Port).String())
		if err != nil {
			return gateway.Result{}, err
		}
		return gateway.Result{Conn: c.(upstream.Conn)}, nil
	}
}

func TestHTTPUploadAbortReleasesResources(t *testing.T) {
	for _, route := range []string{"direct", "ssh"} {
		t.Run(route, func(t *testing.T) {
			first, closed := make(chan struct{}), make(chan struct{})
			consume := func(c io.Reader) {
				defer close(closed)
				r, err := http.ReadRequest(bufio.NewReader(c))
				if err != nil {
					t.Error(err)
					return
				}
				if _, err := io.ReadFull(r.Body, make([]byte, 5)); err != nil {
					t.Error(err)
					return
				}
				close(first)
				io.Copy(io.Discard, r.Body)
			}
			var open openFunc
			target := "203.0.113.1"
			if route == "direct" {
				target, _ = rawHTTPOrigin(t, func(c net.Conn) { consume(c) })
			} else {
				open = sshUpload(t, consume)
			}
			s := startTestProxy(t, open)
			c, _ := proxyHTTPConn(t, s)
			fmt.Fprintf(c, "POST http://%s/ HTTP/1.1\r\nHost: ignored\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n", target)
			select {
			case <-first:
			case <-time.After(time.Second):
				t.Fatal("upload not started")
			}
			c.(*net.TCPConn).SetLinger(0)
			c.Close()
			select {
			case <-closed:
			case <-time.After(time.Second):
				t.Fatal("aborted upload retained upstream")
			}
			if err := s.StopAccept(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := s.Drain(ctx); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTPForceClose(t *testing.T) {
	for _, line := range []string{"CONNECT target.invalid:443", "GET http://target.invalid/"} {
		t.Run(line, func(t *testing.T) {
			opened := make(chan struct{})
			result := &countedConn{}
			s := startTestProxy(t, func(ctx context.Context, req gateway.Request) (gateway.Result, error) {
				close(opened)
				<-ctx.Done()
				return gateway.Result{Conn: result}, nil
			})
			proxyHTTPConn(t, s) // Client that never sends its headers.
			c, br := proxyHTTPConn(t, s)
			fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: ignored\r\n\r\n", line)
			select {
			case <-opened:
			case <-time.After(time.Second):
				t.Fatal("no open")
			}
			s.ForceClose()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := s.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			if got, err := io.ReadAll(br); err != nil || len(got) != 0 || result.closes.Load() != 1 {
				t.Fatal(string(got), err, result.closes.Load())
			}
		})
	}
}

func TestHTTPPendingOpenClientGone(t *testing.T) {
	for _, line := range []string{"CONNECT target.invalid:443", "GET http://target.invalid/"} {
		t.Run(line, func(t *testing.T) {
			started := make(chan struct{})
			canceled := make(chan struct{})
			s := startTestProxy(t, func(ctx context.Context, _ gateway.Request) (gateway.Result, error) {
				close(started)
				<-ctx.Done()
				close(canceled)
				return gateway.Result{}, ctx.Err()
			})
			c, _ := proxyHTTPConn(t, s)
			fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: ignored\r\n\r\n", line)
			select {
			case <-started:
			case <-time.After(time.Second):
				t.Fatal("no open")
			}
			c.Close()
			select {
			case <-canceled:
			case <-time.After(time.Second):
				t.Fatal("client disconnect did not cancel pending open")
			}
		})
	}
}

func TestHTTPForceCloseActive(t *testing.T) {
	for _, line := range []string{"CONNECT target.invalid:443", "GET http://target.invalid/"} {
		t.Run(line, func(t *testing.T) {
			proxy, origin := net.Pipe()
			defer proxy.Close()
			defer origin.Close()
			origin.SetDeadline(time.Now().Add(2 * time.Second))
			out := &countedConn{Conn: pipeConn{proxy}}
			s := startTestProxy(t, func(context.Context, gateway.Request) (gateway.Result, error) {
				return gateway.Result{Conn: out}, nil
			})
			c, br := proxyHTTPConn(t, s)
			fmt.Fprintf(c, "%s HTTP/1.1\r\nHost: ignored\r\n\r\n", line)
			if strings.HasPrefix(line, "CONNECT") {
				r, err := http.ReadResponse(br, nil)
				if err != nil || r.StatusCode != 200 {
					t.Fatal(r, err)
				}
			} else {
				if _, err := http.ReadRequest(bufio.NewReader(origin)); err != nil {
					t.Fatal(err)
				}
			}
			s.ForceClose()
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			if err := s.Drain(ctx); err != nil {
				t.Fatal(err)
			}
			if b, err := io.ReadAll(origin); err != nil || len(b) != 0 || out.closes.Load() != 1 {
				t.Fatal(b, err, out.closes.Load())
			}
		})
	}
}

func TestHTTPDialTimeout(t *testing.T) {
	s := startTestProxy(t, func(context.Context, gateway.Request) (gateway.Result, error) {
		return gateway.Result{}, &net.DNSError{IsTimeout: true}
	})
	c, br := proxyHTTPConn(t, s)
	io.WriteString(c, "CONNECT target.invalid:443 HTTP/1.1\r\nHost: ignored\r\n\r\n")
	checkStatus(t, br, 504)
}

type pipeConn struct {
	net.Conn
}

func (c pipeConn) RemoteAddr() net.Addr { return &net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 12345} }
func (c pipeConn) CloseWrite() error    { return nil }

func TestHTTPConnectReplyFailure(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	client.Close()
	out := &countedConn{}
	connect(t.Context(), pipeConn{server}, server, out, func() { t.Fatal("started tunnel after reply failure") })
	if got := out.closes.Load(); got != 1 {
		t.Fatal(got)
	}
}

func TestHTTPTimeouts(t *testing.T) {
	for _, test := range []string{"header", "idle", "progress"} {
		t.Run(test, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				start := time.Now()
				client, server := net.Pipe()
				defer client.Close()
				defer server.Close()
				proxy, origin := net.Pipe()
				defer origin.Close()
				defer proxy.Close()
				out := &countedConn{Conn: pipeConn{proxy}}
				open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
					return gateway.Result{Conn: out}, nil
				})
				finished := make(chan struct{})
				go func() {
					serve(t.Context(), pipeConn{server}, "test", open)
					close(finished)
				}()
				client.SetDeadline(start.Add(30 * time.Minute))
				if test == "header" {
					_, err := io.ReadAll(client)
					if err != nil || time.Since(start) != 30*time.Second {
						t.Fatal(time.Since(start), err)
					}
					return
				}
				io.WriteString(client, "GET http://target.invalid/ HTTP/1.1\r\nHost: ignored\r\n\r\n")
				if _, err := http.ReadRequest(bufio.NewReader(origin)); err != nil {
					t.Fatal(err)
				}
				io.WriteString(origin, "HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\n")
				if test == "idle" {
					_, err := io.ReadAll(client)
					if err != nil || time.Since(start) != 5*time.Minute {
						t.Fatal(time.Since(start), err)
					}
				} else {
					go func() {
						for range 4 {
							time.Sleep(2 * time.Minute)
							io.WriteString(origin, "x")
						}
					}()
					r, err := http.ReadResponse(bufio.NewReader(client), nil)
					if err != nil {
						t.Fatal(err)
					}
					body, err := io.ReadAll(r.Body)
					r.Body.Close()
					if err != nil || string(body) != "xxxx" || time.Since(start) != 8*time.Minute {
						t.Fatal(string(body), time.Since(start), err)
					}
				}
				<-finished
				if got := out.closes.Load(); got != 1 {
					t.Fatal(got)
				}
			})
		})
	}
}

func TestHTTPBlockedReply(t *testing.T) {
	for _, tc := range []struct {
		name, line string
		closes     int32
	}{
		{"final flush", "GET http://target.invalid/", 1},
		{"denied", "GET http://denied.invalid/", 0},
		{"invalid target", "GET /", 0},
		{"bad request line", "GET", 0},
		{"connect", "CONNECT target.invalid:443", 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				client, server := net.Pipe()
				defer client.Close()
				defer server.Close()
				proxy, origin := net.Pipe()
				defer proxy.Close()
				defer origin.Close()
				out := &countedConn{Conn: pipeConn{proxy}}
				open := openFunc(func(_ context.Context, req gateway.Request) (gateway.Result, error) {
					if req.Target.Name == "denied.invalid" {
						return gateway.Result{}, &gateway.Failure{Kind: "denied"}
					}
					return gateway.Result{Conn: out}, nil
				})
				finished := make(chan struct{})
				go func() {
					serve(t.Context(), pipeConn{server}, "test", open)
					close(finished)
				}()
				fmt.Fprintf(client, "%s HTTP/1.1\r\nHost: ignored\r\n\r\n", tc.line)
				if tc.name == "final flush" {
					if _, err := http.ReadRequest(bufio.NewReader(origin)); err != nil {
						t.Fatal(err)
					}
					io.WriteString(origin, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")
				}
				// The client leaves the reply unread. A short HTTP response
				// can stay buffered until net/http returns from the handler.
				start := time.Now()
				select {
				case <-finished:
					if elapsed := time.Since(start); elapsed != 5*time.Minute {
						t.Fatal("finished after", elapsed)
					}
					if got := out.closes.Load(); got != tc.closes {
						t.Fatal("upstream closes", got)
					}
				case <-time.After(6 * time.Minute):
					t.Fatal("unread reply still blocks drain after six minutes")
				}
			})
		})
	}
}

func TestHTTPIdleTunnel(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		client, server := net.Pipe()
		defer client.Close()
		defer server.Close()
		proxy, origin := net.Pipe()
		defer proxy.Close()
		defer origin.Close()
		open := openFunc(func(context.Context, gateway.Request) (gateway.Result, error) {
			return gateway.Result{Conn: pipeConn{proxy}}, nil
		})
		go serve(t.Context(), pipeConn{server}, "test", open)
		client.SetDeadline(time.Now().Add(10 * time.Minute))
		io.WriteString(client, "CONNECT target.invalid:443 HTTP/1.1\r\nHost: ignored\r\n\r\n")
		br := bufio.NewReader(client)
		r, err := http.ReadResponse(br, nil)
		if err != nil || r.StatusCode != 200 {
			t.Fatal(r, err)
		}
		time.Sleep(8 * time.Minute)
		if _, err := io.WriteString(origin, "ok"); err != nil {
			t.Fatal(err)
		}
		got := make([]byte, 2)
		if _, err := io.ReadFull(br, got); err != nil || string(got) != "ok" {
			t.Fatal(got, err)
		}
	})
}

func TestHTTPResponseRejection(t *testing.T) {
	for _, response := range []string{
		"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		"HTTP/1.1 200 OK\r\nX-Fill: " + strings.Repeat("x", http.DefaultMaxHeaderBytes) + "\r\n\r\n",
	} {
		addr, _ := rawHTTPOrigin(t, func(c net.Conn) {
			if _, err := http.ReadRequest(bufio.NewReader(c)); err != nil {
				t.Error(err)
				return
			}
			io.WriteString(c, response)
		})
		c, br := proxyHTTPConn(t, startTestProxy(t, nil))
		fmt.Fprintf(c, "GET http://%s/ HTTP/1.1\r\nHost: ignored\r\n\r\n", addr)
		checkStatus(t, br, 502)
	}
}
