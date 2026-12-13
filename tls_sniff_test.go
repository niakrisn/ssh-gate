package main

import (
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeSniffConn replays a fixed byte stream in Reads of at most chunk bytes,
// records every SetReadDeadline call and blocks until the most recently set
// deadline when no data is pending. eof=true makes a drained conn report
// io.EOF instead of blocking.
type fakeSniffConn struct {
	mu        sync.Mutex
	pending   []byte
	chunk     int
	eof       bool
	readCalls int
	deadlines []time.Time
}

// sniffDeadlineError mimics the net.Error a real conn returns on read deadline.
type sniffDeadlineError struct{}

func (sniffDeadlineError) Error() string { return "read deadline exceeded" }
func (sniffDeadlineError) Timeout() bool { return true }

// Temporary is still part of the net.Error interface.
func (sniffDeadlineError) Temporary() bool { return true }

func (c *fakeSniffConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	c.readCalls++
	if len(c.pending) > 0 {
		n := len(p)
		if c.chunk > 0 && n > c.chunk {
			n = c.chunk
		}
		if n > len(c.pending) {
			n = len(c.pending)
		}
		copy(p, c.pending[:n])
		c.pending = c.pending[n:]
		c.mu.Unlock()
		return n, nil
	}
	eof := c.eof
	var last time.Time
	if n := len(c.deadlines); n > 0 {
		last = c.deadlines[n-1]
	}
	c.mu.Unlock()
	if eof || last.IsZero() {
		return 0, io.EOF
	}
	if d := time.Until(last); d > 0 {
		time.Sleep(d)
	}
	return 0, sniffDeadlineError{}
}

func (c *fakeSniffConn) Write(p []byte) (int, error) { return len(p), nil }
func (c *fakeSniffConn) Close() error                { return nil }
func (c *fakeSniffConn) LocalAddr() net.Addr         { return &net.TCPAddr{} }
func (c *fakeSniffConn) RemoteAddr() net.Addr        { return &net.TCPAddr{} }
func (c *fakeSniffConn) SetDeadline(time.Time) error { return nil }
func (c *fakeSniffConn) SetWriteDeadline(time.Time) error {
	return nil
}

func (c *fakeSniffConn) SetReadDeadline(t time.Time) error {
	c.mu.Lock()
	c.deadlines = append(c.deadlines, t)
	c.mu.Unlock()
	return nil
}

// stalledConn only ever reports (0, nil). io.Reader allows that indefinitely,
// so the sniff must end on its own absolute deadline and must not rely on the
// connection noticing the timeout.
type stalledConn struct {
	*fakeSniffConn
	stopped atomic.Bool
}

func (c *stalledConn) Read([]byte) (int, error) {
	if c.stopped.Load() {
		return 0, io.EOF
	}
	return 0, nil
}

// stop releases the conn so a sniff that ignores its deadline cannot keep
// spinning after the test failed.
func (c *stalledConn) stop() { c.stopped.Store(true) }

func (c *fakeSniffConn) deadlineCalls() []time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]time.Time(nil), c.deadlines...)
}

func tlsRecord(typ byte, payload []byte) []byte {
	rec := make([]byte, 5+len(payload))
	rec[0] = typ
	rec[1], rec[2] = 3, 1
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(payload)))
	copy(rec[5:], payload)
	return rec
}

type sniExt struct {
	typ  uint16
	data []byte
}

// serverNameData builds the data of a server_name extension with one
// host_name entry per name.
func serverNameData(names ...string) []byte {
	var list []byte
	for _, n := range names {
		entry := []byte{0}
		entry = binary.BigEndian.AppendUint16(entry, uint16(len(n)))
		entry = append(entry, n...)
		list = append(list, entry...)
	}
	data := binary.BigEndian.AppendUint16(nil, uint16(len(list)))
	return append(data, list...)
}

// buildClientHello assembles a minimal TLS 1.2 ClientHello handshake message
// carrying the given extensions.
func buildClientHello(exts []sniExt) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...) // random
	body = append(body, 0)                   // empty session id
	body = binary.BigEndian.AppendUint16(body, 2)
	body = append(body, 0x00, 0x2f) // one cipher suite
	body = append(body, 1, 0x00)    // one compression: null
	var ext []byte
	for _, e := range exts {
		ext = binary.BigEndian.AppendUint16(ext, e.typ)
		ext = binary.BigEndian.AppendUint16(ext, uint16(len(e.data)))
		ext = append(ext, e.data...)
	}
	if len(ext) > 0 {
		body = binary.BigEndian.AppendUint16(body, uint16(len(ext)))
		body = append(body, ext...)
	}
	hs := []byte{1}
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	return append(hs, body...)
}

// rawHello wraps an arbitrary extension block into a well-framed ClientHello.
func rawHello(extBlock []byte) []byte {
	body := []byte{3, 3}
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)
	body = binary.BigEndian.AppendUint16(body, 2)
	body = append(body, 0x00, 0x2f)
	body = append(body, 1, 0x00)
	body = binary.BigEndian.AppendUint16(body, uint16(len(extBlock)))
	body = append(body, extBlock...)
	hs := []byte{1}
	hs = append(hs, byte(len(body)>>16), byte(len(body)>>8), byte(len(body)))
	return append(hs, body...)
}

// captureClientHello returns the first TLS record a crypto/tls client writes
// for serverName.
func captureClientHello(t *testing.T, serverName string) []byte {
	t.Helper()
	clientSide, serverSide := net.Pipe()
	t.Cleanup(func() {
		clientSide.Close()
		serverSide.Close()
	})
	go func() {
		tc := tls.Client(clientSide, &tls.Config{ServerName: serverName})
		_ = tc.Handshake()
	}()
	header := make([]byte, 5)
	if _, err := io.ReadFull(serverSide, header); err != nil {
		t.Fatalf("read ClientHello header: %v", err)
	}
	body := make([]byte, binary.BigEndian.Uint16(header[3:5]))
	if _, err := io.ReadFull(serverSide, body); err != nil {
		t.Fatalf("read ClientHello body: %v", err)
	}
	if header[0] != 22 || len(body) < 4 || body[0] != 1 {
		t.Fatalf("first record is not a ClientHello: type=%d handshake=%d", header[0], body[0])
	}
	return append(header, body...)
}

// TestSniffFragmentedHelloReplaysExactly feeds one real ClientHello split
// into two TLS records over many small reads, with data after the hello.
func TestSniffFragmentedHelloReplaysExactly(t *testing.T) {
	hello := captureClientHello(t, "direct.example")
	body := hello[5:]
	mid := len(body) / 2
	rec1 := tlsRecord(22, body[:mid])
	rec2 := tlsRecord(22, body[mid:])
	extra := tlsRecord(23, []byte("ping"))
	wire := bytes.Join([][]byte{rec1, rec2, extra}, nil)

	c := &fakeSniffConn{pending: wire, chunk: 7, eof: true}
	info, err := sniffTLSHello(c, 2*time.Second, 64*1024)
	if err != nil {
		t.Fatalf("sniffTLSHello: %v", err)
	}
	if info.Reason != "sni" || info.Name != "direct.example" {
		t.Fatalf("reason=%q name=%q, want sni/direct.example", info.Reason, info.Name)
	}
	// A positive read must stop at the ClientHello boundary: the prefix is
	// exactly both hello records, the following record stays untouched.
	wantPrefix := bytes.Join([][]byte{rec1, rec2}, nil)
	if !bytes.Equal(info.Prefix, wantPrefix) {
		t.Fatalf("prefix len %d, want exactly both hello records (%d bytes)", len(info.Prefix), len(wantPrefix))
	}
	rest, err := io.ReadAll(c)
	if err != nil {
		t.Fatalf("drain: %v", err)
	}
	if !bytes.Equal(rest, extra) {
		t.Fatal("remaining bytes differ from the post-hello record")
	}
	if !bytes.Equal(append(append([]byte{}, info.Prefix...), rest...), wire) {
		t.Fatal("replayed bytes differ from the sent bytes")
	}
	if c.readCalls <= 1 {
		t.Fatalf("expected multiple small reads, got %d", c.readCalls)
	}
	// Exactly one absolute deadline, cleared on exit.
	calls := c.deadlineCalls()
	if len(calls) != 2 || calls[1] != (time.Time{}) || !calls[0].After(time.Now().Add(-time.Minute)) {
		t.Fatalf("deadline calls = %d %v, want one set then one clear", len(calls), calls)
	}
}

// TestSniffArgsCappedByProcessLimits: the process-wide sniff caps hold even
// when the caller asks for more, so no instance can widen the sniff.
func TestSniffArgsCappedByProcessLimits(t *testing.T) {
	t.Run("timeout_capped", func(t *testing.T) {
		c := &fakeSniffConn{}
		start := time.Now()
		info, err := sniffTLSHello(c, 2*time.Second, sniffHelloMaxRead)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("timeout must not be an error: %v", err)
		}
		if info.Reason != "timeout" {
			t.Fatalf("reason=%q, want timeout", info.Reason)
		}
		if calls := c.deadlineCalls(); len(calls) != 2 || calls[0].After(start.Add(sniffHelloTimeout+50*time.Millisecond)) {
			t.Fatalf("deadline calls %v, want at most %v after the call then clear", calls, sniffHelloTimeout)
		}
		if elapsed < 300*time.Millisecond {
			t.Fatalf("elapsed %v, want the capped deadline to be waited out", elapsed)
		}
	})

	t.Run("max_bytes_capped", func(t *testing.T) {
		// One hello declaring a 16 MiB handshake message, followed by filler
		// records: the hello never completes, so only the byte cap can stop it.
		filler := bytes.Repeat([]byte{0xAA}, maxRecordPlaintext-4)
		wire := tlsRecord(22, append([]byte{handshakeClientHello, 0xff, 0xff, 0xff}, filler...))
		for i := 0; i < 4; i++ {
			wire = append(wire, tlsRecord(22, filler)...)
		}
		c := &fakeSniffConn{pending: wire, chunk: 4096, eof: true}
		info, err := sniffTLSHello(c, time.Second, 8*sniffHelloMaxRead)
		if err != nil {
			t.Fatalf("limit must not be an error: %v", err)
		}
		if info.Reason != "limit" || len(info.Prefix) != sniffHelloMaxRead {
			t.Fatalf("reason=%q prefix=%d, want limit at the %d byte process cap",
				info.Reason, len(info.Prefix), sniffHelloMaxRead)
		}
		if left := len(c.pending); left != len(wire)-sniffHelloMaxRead {
			t.Fatalf("conn left %d bytes, want %d: the cap was overread", left, len(wire)-sniffHelloMaxRead)
		}
	})
}

// TestSniffStalledZeroReadEndsAtDeadline: a reader may return (0, nil) forever
// without ever reporting the timeout; the absolute deadline still ends the sniff.
func TestSniffStalledZeroReadEndsAtDeadline(t *testing.T) {
	c := &stalledConn{fakeSniffConn: &fakeSniffConn{}}
	t.Cleanup(c.stop)
	type result struct {
		info TLSHelloInfo
		err  error
	}
	done := make(chan result, 1)
	go func() {
		info, err := sniffTLSHello(c, 50*time.Millisecond, 4096)
		done <- result{info, err}
	}()
	select {
	case res := <-done:
		if res.err != nil {
			t.Fatalf("a stalled reader must end as timeout, got err %v", res.err)
		}
		if res.info.Reason != "timeout" {
			t.Fatalf("reason=%q, want timeout", res.info.Reason)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("sniffTLSHello kept reading a (0, nil) reader past its absolute deadline")
	}
}

// TestSniffIgnoresLegacyRecordVersion: RFC 8446 §5.1 deprecates
// legacy_record_version and requires receivers to ignore it, so the record
// version bytes alone must not decide the classification.
func TestSniffIgnoresLegacyRecordVersion(t *testing.T) {
	hs := buildClientHello([]sniExt{{extServerName, serverNameData("legacy.example")}})
	for _, ver := range [][2]byte{{3, 1}, {3, 3}, {1, 0}, {0x7f, 0x17}} {
		rec := tlsRecord(22, hs)
		rec[1], rec[2] = ver[0], ver[1]
		wire := append([]byte{}, rec...)
		c := &fakeSniffConn{pending: wire, eof: true}
		info, err := sniffTLSHello(c, time.Second, 64*1024)
		if err != nil {
			t.Fatalf("record version %v: %v", ver, err)
		}
		if info.Reason != "sni" || info.Name != "legacy.example" {
			t.Fatalf("record version %v: reason=%q name=%q, want sni/legacy.example", ver, info.Reason, info.Name)
		}
		if !bytes.Equal(info.Prefix, wire) {
			t.Fatalf("record version %v: prefix differs from the hello record", ver)
		}
	}
}

// TestSniffPartialPrefixIsByteExact: on a timeout or an EOF in the middle of a
// hello, every consumed byte must be reported in Prefix and nothing else.
func TestSniffPartialPrefixIsByteExact(t *testing.T) {
	hs := buildClientHello([]sniExt{{extServerName, serverNameData("partial.example")}})
	wire := tlsRecord(22, hs)
	cut := len(wire) / 2

	t.Run("timeout_reports_consumed_bytes", func(t *testing.T) {
		c := &fakeSniffConn{pending: append([]byte{}, wire[:cut]...), chunk: 1}
		info, err := sniffTLSHello(c, 40*time.Millisecond, 4096)
		if err != nil {
			t.Fatalf("timeout must not be an error: %v", err)
		}
		if info.Reason != "timeout" {
			t.Fatalf("reason=%q, want timeout", info.Reason)
		}
		if !bytes.Equal(info.Prefix, wire[:cut]) {
			t.Fatalf("prefix is %d bytes, want the %d consumed bytes", len(info.Prefix), cut)
		}
		if left := len(c.pending); left != 0 {
			t.Fatalf("%d bytes stayed unread while the prefix holds %d", left, len(info.Prefix))
		}
	})

	t.Run("eof_reports_consumed_bytes", func(t *testing.T) {
		c := &fakeSniffConn{pending: append([]byte{}, wire[:cut]...), chunk: 1, eof: true}
		info, err := sniffTLSHello(c, time.Second, 4096)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("err=%v, want io.ErrUnexpectedEOF", err)
		}
		if !bytes.Equal(info.Prefix, wire[:cut]) {
			t.Fatalf("prefix is %d bytes, want the %d consumed bytes", len(info.Prefix), cut)
		}
	})
}

// TestSniffStopsAtHelloRecordBoundary: one Read may deliver every pending byte,
// so the sniff must never request more than the current record and the record
// after the hello must stay in the connection.
func TestSniffStopsAtHelloRecordBoundary(t *testing.T) {
	hs := buildClientHello([]sniExt{{extServerName, serverNameData("boundary.example")}})
	hello := tlsRecord(22, hs)
	after := tlsRecord(23, []byte("after"))
	wire := append(append([]byte{}, hello...), after...)
	c := &fakeSniffConn{pending: wire, eof: true} // chunk 0: each read returns all it was asked for
	info, err := sniffTLSHello(c, time.Second, 64*1024)
	if err != nil {
		t.Fatalf("sniffTLSHello: %v", err)
	}
	if info.Reason != "sni" || info.Name != "boundary.example" {
		t.Fatalf("reason=%q name=%q, want sni/boundary.example", info.Reason, info.Name)
	}
	if !bytes.Equal(info.Prefix, hello) {
		t.Fatalf("prefix is %d bytes, want exactly the hello record (%d)", len(info.Prefix), len(hello))
	}
	if left := len(c.pending); left != len(after) {
		t.Fatalf("conn left %d bytes, want the %d bytes of the following record", left, len(after))
	}
}

// TestSniffCompleteHelloAtByteCapStillNames: a hello whose record ends exactly
// at the cap is complete, so the cap must not outvote the parsed name.
func TestSniffCompleteHelloAtByteCapStillNames(t *testing.T) {
	hs := buildClientHello([]sniExt{{extServerName, serverNameData("cap.example")}})
	wire := tlsRecord(22, hs)
	c := &fakeSniffConn{pending: append([]byte{}, wire...), chunk: 3, eof: true}
	info, err := sniffTLSHello(c, time.Second, len(wire))
	if err != nil {
		t.Fatalf("sniffTLSHello: %v", err)
	}
	if info.Reason != "sni" || info.Name != "cap.example" {
		t.Fatalf("reason=%q name=%q, want sni/cap.example at the exact cap", info.Reason, info.Name)
	}
	if len(info.Prefix) != len(wire) {
		t.Fatalf("prefix is %d bytes, want the whole %d byte record", len(info.Prefix), len(wire))
	}
}

func TestSniffECHDoesNotUseOuterName(t *testing.T) {
	sni := sniExt{0x0000, serverNameData("outer.example")}
	ech := sniExt{0xfe0d, []byte{0x00, 0x00}}
	for _, tc := range []struct {
		name string
		exts []sniExt
	}{
		{"ech_after_sni", []sniExt{sni, ech}},
		{"ech_before_sni", []sniExt{ech, sni}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := tlsRecord(22, buildClientHello(tc.exts))
			c := &fakeSniffConn{pending: wire, eof: true}
			info, err := sniffTLSHello(c, time.Second, 64*1024)
			if err != nil {
				t.Fatalf("sniffTLSHello: %v", err)
			}
			if info.Reason != "ech" || info.Name != "" {
				t.Fatalf("reason=%q name=%q, want ech with empty name", info.Reason, info.Name)
			}
			if !bytes.Equal(info.Prefix, wire) {
				t.Fatal("prefix must contain the whole hello")
			}
		})
	}
}

func TestSniffTimeoutAndLimits(t *testing.T) {
	hs := buildClientHello([]sniExt{{0x0000, serverNameData("limit.example")}})
	wire := tlsRecord(22, hs)

	t.Run("no_data_times_out", func(t *testing.T) {
		c := &fakeSniffConn{}
		start := time.Now()
		info, err := sniffTLSHello(c, 40*time.Millisecond, 4096)
		elapsed := time.Since(start)
		if err != nil {
			t.Fatalf("timeout must not be an error: %v", err)
		}
		if info.Reason != "timeout" || info.Name != "" || len(info.Prefix) != 0 {
			t.Fatalf("info = %+v, want timeout without name and without prefix", info)
		}
		if elapsed < 30*time.Millisecond || elapsed > time.Second {
			t.Fatalf("elapsed %v, want near the 40ms deadline", elapsed)
		}
		if calls := c.deadlineCalls(); len(calls) != 2 || calls[1] != (time.Time{}) {
			t.Fatalf("deadline calls %v, want one absolute deadline then clear", calls)
		}
	})

	t.Run("limit_stops_without_overread", func(t *testing.T) {
		maxBytes := 24
		c := &fakeSniffConn{pending: append([]byte{}, wire...), chunk: 5, eof: true}
		info, err := sniffTLSHello(c, time.Second, maxBytes)
		if err != nil {
			t.Fatalf("limit must not be an error: %v", err)
		}
		if info.Reason != "limit" || info.Name != "" || len(info.Prefix) != maxBytes {
			t.Fatalf("info = %+v, want limit with %d prefix bytes", info, maxBytes)
		}
		if left := len(c.pending); left != len(wire)-maxBytes {
			t.Fatalf("conn left %d bytes, want %d: limit was overread", left, len(wire)-maxBytes)
		}
	})

	t.Run("non_tls_first_byte_returns_immediately", func(t *testing.T) {
		wire := append([]byte("GET / HTTP/1.1\r\n"), bytes.Repeat([]byte("x"), 4096)...)
		c := &fakeSniffConn{pending: wire, eof: true}
		info, err := sniffTLSHello(c, 5*time.Second, 64*1024)
		if err != nil {
			t.Fatalf("sniffTLSHello: %v", err)
		}
		if info.Reason != "non_tls" || info.Name != "" || !bytes.Equal(info.Prefix, []byte("G")) {
			t.Fatalf("info = %+v, want non_tls with one prefix byte", info)
		}
		if c.readCalls != 1 {
			t.Fatalf("non_tls decision took %d reads, want 1", c.readCalls)
		}
	})

	t.Run("ccs_first_byte_is_non_tls", func(t *testing.T) {
		c := &fakeSniffConn{pending: tlsRecord(20, []byte{1}), eof: true}
		info, err := sniffTLSHello(c, time.Second, 4096)
		if err != nil {
			t.Fatalf("sniffTLSHello: %v", err)
		}
		if info.Reason != "non_tls" || info.Name != "" {
			t.Fatalf("info = %+v, want non_tls", info)
		}
	})

	t.Run("eof_mid_hello_is_error", func(t *testing.T) {
		c := &fakeSniffConn{pending: append([]byte{}, wire[:len(wire)-3]...), eof: true}
		_, err := sniffTLSHello(c, time.Second, 64*1024)
		if !errors.Is(err, io.ErrUnexpectedEOF) {
			t.Fatalf("err = %v, want io.ErrUnexpectedEOF", err)
		}
	})

	t.Run("closed_empty_conn_is_eof", func(t *testing.T) {
		c := &fakeSniffConn{eof: true}
		_, err := sniffTLSHello(c, time.Second, 64*1024)
		if !errors.Is(err, io.EOF) {
			t.Fatalf("err = %v, want io.EOF", err)
		}
	})

	t.Run("non_positive_args_are_error", func(t *testing.T) {
		c := &fakeSniffConn{eof: true}
		if _, err := sniffTLSHello(c, 0, 4096); err == nil {
			t.Fatal("zero timeout must be an error")
		}
		if _, err := sniffTLSHello(c, time.Second, 0); err == nil {
			t.Fatal("zero maxBytes must be an error")
		}
		if calls := c.deadlineCalls(); len(calls) != 0 {
			t.Fatalf("deadline set %d times before validation, want 0", len(calls))
		}
	})
}

func TestSniffMalformedAndNameRules(t *testing.T) {
	// Handshake length three bytes shorter than the encoded body: the
	// extension block no longer matches the declared message size.
	shortHS := buildClientHello([]sniExt{{0x0000, serverNameData("a.example")}})
	declared := (int(shortHS[1])<<16 | int(shortHS[2])<<8 | int(shortHS[3])) - 3
	shortHS[1] = byte(declared >> 16)
	shortHS[2] = byte(declared >> 8)
	shortHS[3] = byte(declared)

	// A server_name list entry with name_type != host_name.
	wrongNameType := rawHello([]byte{0x00, 0x00, 0x00, 0x07, 0x00, 0x05, 0x01, 0x00, 0x02, 'a', 'b'})

	// First record fragments the hello, second record uses another type.
	hs := buildClientHello([]sniExt{{0x0000, serverNameData("a.example")}})
	brokenFrag := append(tlsRecord(22, hs[:len(hs)/2]), tlsRecord(23, hs[len(hs)/2:])...)

	oversized := tlsRecord(22, buildClientHello(nil))
	binary.BigEndian.PutUint16(oversized[3:5], 20000)

	for _, tc := range []struct {
		name       string
		wire       []byte
		wantReason string
		wantName   string
	}{
		{"no_extensions_no_sni", tlsRecord(22, buildClientHello(nil)), "no_sni", ""},
		{"ext_without_server_name", tlsRecord(22, buildClientHello([]sniExt{{0x000a, []byte{0, 1, 0}}})), "no_sni", ""},
		{"single_label_accepted", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("localhost")}})), "sni", "localhost"},
		{"mixed_case_preserved", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("MixedCase.Example")}})), "sni", "MixedCase.Example"},
		{"ip_literal_rejected", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("192.0.2.1")}})), "malformed", ""},
		{"space_in_name", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("bad name.example")}})), "malformed", ""},
		{"leading_hyphen", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("-bad.example")}})), "malformed", ""},
		{"trailing_dot", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("a.example.")}})), "malformed", ""},
		{"two_host_names", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("a.example", "b.example")}})), "malformed", ""},
		{"duplicate_extension", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("a.example")}, {0x0000, serverNameData("b.example")}})), "malformed", ""},
		{"empty_server_name_list", tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData()}})), "malformed", ""},
		{"wrong_name_type", tlsRecord(22, wrongNameType), "malformed", ""},
		{"hello_request_handshake", tlsRecord(22, []byte{0, 0, 0, 0}), "malformed", ""},
		{"empty_handshake_record", tlsRecord(22, nil), "malformed", ""},
		{"oversized_record", oversized, "malformed", ""},
		{"broken_fragmentation", brokenFrag, "malformed", ""},
		{"truncated_extension_data", tlsRecord(22, rawHello([]byte{0x00, 0x00, 0x00, 10, 'a'})), "malformed", ""},
		{"shortened_handshake_length", tlsRecord(22, shortHS), "malformed", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			wire := append([]byte{}, tc.wire...)
			c := &fakeSniffConn{pending: wire, chunk: 3, eof: true}
			info, err := sniffTLSHello(c, time.Second, 64*1024)
			if err != nil {
				t.Fatalf("sniffTLSHello: %v", err)
			}
			if info.Reason != tc.wantReason || info.Name != tc.wantName {
				t.Fatalf("reason=%q name=%q, want %q/%q", info.Reason, info.Name, tc.wantReason, tc.wantName)
			}
			rest, err := io.ReadAll(c)
			if err != nil {
				t.Fatalf("drain: %v", err)
			}
			if !bytes.Equal(append(append([]byte{}, info.Prefix...), rest...), wire) {
				t.Fatal("prefix+remaining differs from sent bytes")
			}
		})
	}
}

// FuzzSniffClientHello feeds synthetic local buffers through the pure parser
// and the full read path. It only requires: no panic, terminal reasons in the
// allowed set and the read limit holding.
func FuzzSniffClientHello(f *testing.F) {
	seeds := [][]byte{
		tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("fuzz.example")}})),
		tlsRecord(22, buildClientHello([]sniExt{{0x0000, serverNameData("outer.example")}, {0xfe0d, nil}})),
		tlsRecord(22, buildClientHello(nil)),
		[]byte("GET / HTTP/1.1\r\n\r\n"),
		{22, 3, 3, 0, 5, 2, 0, 0, 1, 3},
		{22, 3, 3, 0, 0},
	}
	for _, s := range seeds {
		f.Add(s)
	}
	const maxBytes = 4096
	f.Fuzz(func(t *testing.T, data []byte) {
		// The parser receives an arbitrary buffer and must treat its length as the
		// message boundary: no panic, only parse-level reasons, no read-layer ones.
		reason, name := parseClientHello(data)
		switch reason {
		case reasonSNI:
			if name == "" {
				t.Fatal("sni verdict without name")
			}
		case reasonNoSNI, reasonECH, reasonMalformed:
			if name != "" {
				t.Fatalf("reason %q carries name %q", reason, name)
			}
		default:
			t.Fatalf("parser returned forbidden reason %q", reason)
		}

		c := &fakeSniffConn{pending: data, chunk: 13, eof: true}
		info, err := sniffTLSHello(c, 2*time.Second, maxBytes)
		if err == nil {
			switch info.Reason {
			case reasonSNI:
				if info.Name == "" {
					t.Fatal("sniff sni verdict without name")
				}
			case reasonNoSNI, reasonECH, reasonMalformed, reasonNonTLS, reasonTimeout, reasonLimit:
				if info.Name != "" {
					t.Fatalf("sniff reason %q carries name %q", info.Reason, info.Name)
				}
			default:
				t.Fatalf("sniff returned forbidden reason %q", info.Reason)
			}
		}
		if len(info.Prefix) > maxBytes {
			t.Fatalf("prefix %d bytes exceeds limit %d", len(info.Prefix), maxBytes)
		}
		rest, rerr := io.ReadAll(c)
		if rerr != nil {
			t.Fatalf("drain: %v", rerr)
		}
		if !bytes.Equal(append(append([]byte{}, info.Prefix...), rest...), data) {
			t.Fatal("prefix+remaining differs from input")
		}
	})
}
