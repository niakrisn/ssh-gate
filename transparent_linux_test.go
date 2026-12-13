//go:build linux

package main

import (
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

const (
	// transparentTestWindow bounds waiting for the prepared peer. The scenario
	// starts the client after this process reports the listener as ready.
	transparentTestWindow = 30 * time.Second
	transparentTestPing   = 'P'
	transparentTestPong   = 'Q'
)

// TestTransparentOriginalDestination proves the entry against a real intercepted
// TCP connection: LocalAddr must be the destination the client actually
// addressed in its original SYN, RemoteAddr the client's own internal address,
// and a byte must travel in each direction over that same flow.
//
// It runs only inside the isolated namespace pair prepared for it, because the
// TPROXY rule and the route that makes the marked destination local belong to
// the test environment and the process must not create them. The scenario
// exports:
//
//	SSH_GATE_TPROXY_TEST=1         required; without it the test skips
//	SSH_GATE_TPROXY_LISTEN         bind address, e.g. 0.0.0.0:15001
//	SSH_GATE_TPROXY_EXPECT_LOCAL   original destination, e.g. 198.19.0.7:15001
//	SSH_GATE_TPROXY_EXPECT_REMOTE  client endpoint, e.g. 10.99.0.2:15123
//	SSH_GATE_TPROXY_READY_FILE     written once the listener is accepting
//
// A skip is not an acceptance result: without the variable nothing about the
// intercepted path has been checked.
func TestTransparentOriginalDestination(t *testing.T) {
	if os.Getenv("SSH_GATE_TPROXY_TEST") != "1" {
		t.Skip("set SSH_GATE_TPROXY_TEST=1 inside the prepared TPROXY namespace; a skipped run proves nothing")
	}
	listen := os.Getenv("SSH_GATE_TPROXY_LISTEN")
	wantLocal := os.Getenv("SSH_GATE_TPROXY_EXPECT_LOCAL")
	wantRemote := os.Getenv("SSH_GATE_TPROXY_EXPECT_REMOTE")
	if listen == "" || wantLocal == "" || wantRemote == "" {
		t.Fatal("SSH_GATE_TPROXY_LISTEN, SSH_GATE_TPROXY_EXPECT_LOCAL and SSH_GATE_TPROXY_EXPECT_REMOTE must all be set")
	}

	ln, err := listenTransparentTCP(listen)
	if err != nil {
		t.Fatalf("listenTransparentTCP(%q): %v", listen, err)
	}
	defer ln.Close()

	if ready := os.Getenv("SSH_GATE_TPROXY_READY_FILE"); ready != "" {
		if err := os.WriteFile(ready, []byte(ln.Addr().String()+"\n"), 0o600); err != nil {
			t.Fatalf("write %s: %v", ready, err)
		}
	}

	conn := acceptIntercepted(t, ln)
	defer conn.Close()

	if got := conn.LocalAddr().String(); got != wantLocal {
		t.Errorf("LocalAddr = %s, want the original destination %s", got, wantLocal)
	}
	if got := conn.RemoteAddr().String(); got != wantRemote {
		t.Errorf("RemoteAddr = %s, want the client %s", got, wantRemote)
	}
	// The ownership key must carry both endpoints of the intercepted flow, which
	// is exactly what separates two destinations reached from one client port.
	if got, want := transparentConnKey(conn), wantRemote+"\x00"+wantLocal; got != want {
		t.Errorf("transparentConnKey = %q, want %q", got, want)
	}

	_ = conn.SetReadDeadline(time.Now().Add(transparentTestWindow))
	buf := make([]byte, 1)
	if n, err := conn.Read(buf); err != nil || n != 1 || buf[0] != transparentTestPing {
		t.Fatalf("read from the intercepted client = %d, %q, %v; want 1 byte %q", n, buf, err, transparentTestPing)
	}
	if _, err := conn.Write([]byte{transparentTestPong}); err != nil {
		t.Fatalf("write to the intercepted client: %v", err)
	}
}

// TestTransparentOriginalDestinationClient is the peer of
// TestTransparentOriginalDestination and runs as a separate process inside the
// client namespace, so the SYN really leaves for a destination this host does
// not own. It binds a fixed source port: that is the endpoint the entry must
// report in RemoteAddr.
func TestTransparentOriginalDestinationClient(t *testing.T) {
	if os.Getenv("SSH_GATE_TPROXY_CLIENT") != "1" {
		t.Skip("runs as the client process inside the prepared client namespace")
	}
	target := os.Getenv("SSH_GATE_TPROXY_TARGET")
	source := os.Getenv("SSH_GATE_TPROXY_SOURCE")
	if target == "" || source == "" {
		t.Fatal("SSH_GATE_TPROXY_TARGET and SSH_GATE_TPROXY_SOURCE must both be set")
	}
	targetAddr, err := net.ResolveTCPAddr("tcp4", target)
	if err != nil {
		t.Fatalf("resolve target %s: %v", target, err)
	}
	sourceAddr, err := net.ResolveTCPAddr("tcp4", source)
	if err != nil {
		t.Fatalf("resolve source %s: %v", source, err)
	}

	deadline := time.Now().Add(transparentTestWindow)
	var conn net.Conn
	for {
		d := net.Dialer{LocalAddr: sourceAddr, Timeout: 2 * time.Second}
		conn, err = d.DialContext(t.Context(), "tcp4", targetAddr.String())
		if err == nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("dial %s from %s: %v", target, source, err)
		}
		time.Sleep(250 * time.Millisecond)
	}
	defer conn.Close()

	if _, err := conn.Write([]byte{transparentTestPing}); err != nil {
		t.Fatalf("write to the entry: %v", err)
	}
	_ = conn.SetReadDeadline(time.Now().Add(transparentTestWindow))
	buf := make([]byte, 1)
	if n, err := conn.Read(buf); err != nil || n != 1 || buf[0] != transparentTestPong {
		t.Fatalf("read from the entry = %d, %q, %v; want 1 byte %q", n, buf, err, transparentTestPong)
	}
}

// acceptIntercepted fails instead of blocking forever: with no rule, no route or
// no privilege nothing arrives, and that is the diagnosis worth reporting.
func acceptIntercepted(t *testing.T, ln net.Listener) net.Conn {
	t.Helper()
	type accepted struct {
		conn net.Conn
		err  error
	}
	ready := make(chan accepted, 1)
	go func() {
		conn, err := ln.Accept()
		ready <- accepted{conn, err}
	}()
	select {
	case got := <-ready:
		if got.err != nil {
			t.Fatalf("accept the intercepted connection: %v", got.err)
		}
		return got.conn
	case <-time.After(transparentTestWindow):
		t.Fatalf("no intercepted connection within %s: the TPROXY rule, the mark or the local route is missing", transparentTestWindow)
	}
	return nil
}

// TestListenTransparentTCPPrivilegeReason checks both sides of the privilege
// boundary in one run: as root the entry must open, and without CAP_NET_ADMIN it
// must refuse with the reason instead of handing back a listener that is not
// transparent. A check that only ever ran with the privilege proves nothing about
// the failure path, so the scenario executes this test twice - once as root, once
// as an unprivileged user - and requires the reported reason to name
// IP_TRANSPARENT and CAP_NET_ADMIN.
//
//	SSH_GATE_TPROXY_PRIVILEGE_TEST=1   required, otherwise the test skips
//	SSH_GATE_TPROXY_PRIVILEGE_LISTEN   bind address, e.g. 0.0.0.0:15999
func TestListenTransparentTCPPrivilegeReason(t *testing.T) {
	if os.Getenv("SSH_GATE_TPROXY_PRIVILEGE_TEST") != "1" {
		t.Skip("set SSH_GATE_TPROXY_PRIVILEGE_TEST=1 and run this test once with and once without CAP_NET_ADMIN")
	}
	address := os.Getenv("SSH_GATE_TPROXY_PRIVILEGE_LISTEN")
	if address == "" {
		t.Fatal("SSH_GATE_TPROXY_PRIVILEGE_LISTEN must be set")
	}
	ln, err := listenTransparentTCP(address)
	defer func() {
		if ln != nil {
			ln.Close()
		}
	}()
	if os.Geteuid() != 0 {
		if err == nil {
			t.Fatalf("an unprivileged process opened the transparent entry on %s", address)
		}
		t.Logf("refused without CAP_NET_ADMIN: %v", err)
		if !strings.Contains(err.Error(), "IP_TRANSPARENT") || !strings.Contains(err.Error(), "CAP_NET_ADMIN") {
			t.Fatalf("unprivileged error = %v, want it to name IP_TRANSPARENT and CAP_NET_ADMIN", err)
		}
		return
	}
	if err != nil {
		t.Fatalf("with CAP_NET_ADMIN the entry must open on %s: %v", address, err)
	}
	t.Logf("opened with CAP_NET_ADMIN: local %s", ln.Addr())
}

// TestListenTransparentTCPRejectsNonIPv4: arguments that cannot become a
// transparent IPv4 entry are refused before a socket exists, so a typo can never
// open a listener that is not transparent. No privilege is needed here, because
// no address is resolved and no socket is created.
func TestListenTransparentTCPRejectsNonIPv4(t *testing.T) {
	for _, address := range []string{
		"[::1]:15001",
		"[fe80::1%lo]:15001",
		"ssh-gate.invalid:15001",
		"10.99.0.1",
		"10.99.0.1:15001:0",
		"::ffff:10.99.0.1:15001",
	} {
		ln, err := listenTransparentTCP(address)
		if err == nil {
			ln.Close()
			t.Errorf("listenTransparentTCP(%q) succeeded, want refusal", address)
			continue
		}
		if ln != nil {
			t.Errorf("listenTransparentTCP(%q) returned a listener with error %v", address, err)
		}
	}
}
