package main

// Bounded plaintext sniffing of a TLS ClientHello: no cryptography, no TLS
// termination, no QUIC. sniffTLSHello reads at most maxBytes bytes within
// timeout and returns every consumed byte in Prefix, unchanged and exactly
// once, so the caller can relay them after the decision. Both arguments are
// capped by the process-wide defaults below. TLS records are consumed
// sequentially in one pass; decoding the assembled ClientHello is the job of
// the pure parseClientHello.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"time"
)

// Process-wide sniff defaults. A server instance copies these values at
// construction; they are not mutable globals and no caller may exceed them.
const (
	sniffHelloTimeout = 500 * time.Millisecond
	sniffHelloMaxRead = 64 * 1024
)

// Allowed TLSHelloInfo.Reason values.
const (
	reasonSNI       = "sni"
	reasonECH       = "ech"
	reasonNoSNI     = "no_sni"
	reasonNonTLS    = "non_tls"
	reasonTimeout   = "timeout"
	reasonMalformed = "malformed"
	reasonLimit     = "limit"
)

const (
	contentTypeHandshake    = 22
	handshakeClientHello    = 1 // TLS handshake type: 0 hello_request, 1 client_hello, 2 server_hello
	extServerName           = 0x0000
	extEncryptedClientHello = 0xfe0d
	maxRecordPlaintext      = 1 << 14 // TLS plaintext record limit, RFC 8446 §5.1
	helloRecordHeaderBytes  = 5       // content type + legacy_record_version + length
)

// errSniffLimit reports that the total byte cap was reached before the bytes
// the record framing needed arrived.
var errSniffLimit = errors.New("sniffTLSHello: read limit reached")

// TLSHelloInfo is the classification result of one bounded sniff.
type TLSHelloInfo struct {
	Name   string
	Reason string // sni, ech, no_sni, non_tls, timeout, malformed, limit
	Prefix []byte // all bytes already read, unmodified
}

// sniffTLSHello reads from c at most maxBytes bytes and until the absolute
// deadline now+timeout, trying to parse a ClientHello. Both arguments are
// capped by sniffHelloTimeout and sniffHelloMaxRead: a caller cannot widen the
// sniff. Only the sni result carries a name. timeout, limit and any parse-level
// outcome are reasons with a nil error; a clean EOF before the first byte or a
// connection error is returned as an error and is not a false name. The read
// deadline set here is always cleared on exit so the connection stays usable
// for relaying.
func sniffTLSHello(c net.Conn, timeout time.Duration, maxBytes int) (TLSHelloInfo, error) {
	if timeout <= 0 || maxBytes <= 0 {
		return TLSHelloInfo{}, fmt.Errorf("sniffTLSHello: timeout=%v maxBytes=%d: both must be positive", timeout, maxBytes)
	}
	if timeout > sniffHelloTimeout {
		timeout = sniffHelloTimeout
	}
	if maxBytes > sniffHelloMaxRead {
		maxBytes = sniffHelloMaxRead
	}
	deadline := time.Now().Add(timeout)
	if err := c.SetReadDeadline(deadline); err != nil {
		return TLSHelloInfo{}, fmt.Errorf("sniffTLSHello: set read deadline: %w", err)
	}
	defer func() { _ = c.SetReadDeadline(time.Time{}) }()

	r := sniffReader{c: c, deadline: deadline, max: maxBytes}
	// The first byte decides non_tls without waiting for a record header.
	if err := r.fill(1); err != nil {
		return r.outcome(err)
	}
	if r.prefix[0] != contentTypeHandshake {
		return TLSHelloInfo{Reason: reasonNonTLS, Prefix: r.prefix}, nil
	}

	var msg []byte // ClientHello handshake bytes, every record appended exactly once
	total := 0     // declared message size, known once its 4-byte header arrived
	for nextRecord := false; ; nextRecord = true {
		if nextRecord {
			if err := r.fill(1); err != nil {
				return r.outcome(err)
			}
			if r.prefix[len(r.prefix)-1] != contentTypeHandshake {
				// A handshake message never continues in another record type.
				return TLSHelloInfo{Reason: reasonMalformed, Prefix: r.prefix}, nil
			}
		}
		if err := r.fill(helloRecordHeaderBytes - 1); err != nil {
			return r.outcome(err)
		}
		hdr := r.prefix[len(r.prefix)-helloRecordHeaderBytes+1:]
		// hdr[0:2] is legacy_record_version: deprecated and ignored by the
		// receiver (RFC 8446 §5.1), so it never rejects a ClientHello.
		rlen := int(binary.BigEndian.Uint16(hdr[2:4]))
		// A zero-length handshake fragment is not allowed (RFC 8446 §5.2) and
		// could never complete the message; a longer record is an overflow.
		if rlen == 0 || rlen > maxRecordPlaintext {
			return TLSHelloInfo{Reason: reasonMalformed, Prefix: r.prefix}, nil
		}
		if err := r.fill(rlen); err != nil {
			return r.outcome(err)
		}
		msg = append(msg, r.prefix[len(r.prefix)-rlen:]...)
		if total == 0 && len(msg) >= 4 {
			if msg[0] != handshakeClientHello {
				// A client never opens with hello_request, server_hello or another type.
				return TLSHelloInfo{Reason: reasonMalformed, Prefix: r.prefix}, nil
			}
			total = 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3]))
		}
		if total > 0 && len(msg) >= total {
			// A positive read never waits for another record.
			reason, name := parseClientHello(msg[:total])
			return TLSHelloInfo{Name: name, Reason: reason, Prefix: r.prefix}, nil
		}
	}
}

// sniffReader reads exact byte counts from one connection inside one absolute
// deadline and one total byte cap. It never asks for more than the caller
// needs, so no byte of a following record is consumed, and it keeps every
// consumed byte in prefix.
type sniffReader struct {
	c        net.Conn
	deadline time.Time
	max      int
	prefix   []byte
}

// fill appends exactly want bytes to prefix. It returns nil only when all of
// them arrived. Every other result is terminal for the sniff: io.EOF, a timeout
// (os.ErrDeadlineExceeded or the connection's own net.Error), errSniffLimit or
// the connection error.
func (r *sniffReader) fill(want int) error {
	buf := make([]byte, want)
	for want > 0 {
		room := r.max - len(r.prefix)
		if room <= 0 {
			return errSniffLimit
		}
		if !time.Now().Before(r.deadline) {
			// The deadline is absolute: a reader that only ever answers (0, nil)
			// never gets to extend the sniff beyond it.
			return os.ErrDeadlineExceeded
		}
		ask := want
		if ask > room {
			ask = room // never consume a byte beyond the cap
		}
		n, err := r.c.Read(buf[:ask])
		r.prefix = append(r.prefix, buf[:n]...)
		want -= n
		if want == 0 {
			// The asked-for bytes arrived; an EOF reported together with them
			// belongs to the next read, as io.Reader prescribes.
			return nil
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// outcome turns a terminal read error into the reported result: the byte cap
// and a timeout are reasons, an EOF after some bytes or a connection error is
// an error, and a clean EOF before the first byte is returned unchanged.
func (r *sniffReader) outcome(err error) (TLSHelloInfo, error) {
	switch {
	case errors.Is(err, errSniffLimit):
		return TLSHelloInfo{Reason: reasonLimit, Prefix: r.prefix}, nil
	case isTimeoutError(err):
		return TLSHelloInfo{Reason: reasonTimeout, Prefix: r.prefix}, nil
	case errors.Is(err, io.EOF):
		if len(r.prefix) == 0 {
			return TLSHelloInfo{}, err
		}
		return TLSHelloInfo{Prefix: r.prefix}, io.ErrUnexpectedEOF
	default:
		return TLSHelloInfo{Prefix: r.prefix}, fmt.Errorf("sniffTLSHello: read: %w", err)
	}
}

func isTimeoutError(err error) bool {
	if errors.Is(err, os.ErrDeadlineExceeded) {
		return true
	}
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// parseClientHello decodes exactly one complete ClientHello handshake message,
// its 4-byte header included. That equality is the input boundary the caller
// must satisfy: a message whose declared length differs from len(msg) is
// malformed, never incomplete. Every length, type and nested vector is checked
// before any access beyond what msg holds. The function is pure and never
// returns the read-layer reasons timeout, limit or non_tls.
func parseClientHello(msg []byte) (reason, name string) {
	if len(msg) < 4 {
		return reasonMalformed, ""
	}
	if declared := 4 + (int(msg[1])<<16 | int(msg[2])<<8 | int(msg[3])); declared != len(msg) {
		return reasonMalformed, "" // truncated message or trailing bytes behind it
	}
	b := msg[4:]
	// legacy_version(2) + random(32) + at least the session id length byte.
	if len(b) < 35 {
		return reasonMalformed, ""
	}
	pos := 34
	sid := int(b[pos])
	pos++
	if sid > 32 || len(b)-pos < sid {
		return reasonMalformed, ""
	}
	pos += sid
	if len(b)-pos < 2 {
		return reasonMalformed, ""
	}
	cs := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if cs == 0 || cs%2 != 0 || len(b)-pos < cs {
		return reasonMalformed, ""
	}
	pos += cs
	if len(b)-pos < 1 {
		return reasonMalformed, ""
	}
	comp := int(b[pos])
	pos++
	if comp == 0 || len(b)-pos < comp {
		return reasonMalformed, ""
	}
	pos += comp
	if len(b) == pos {
		return reasonNoSNI, "" // TLS 1.1 and older: no extension data at all
	}
	if len(b)-pos < 2 {
		return reasonMalformed, ""
	}
	extTotal := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	if extTotal != len(b)-pos {
		return reasonMalformed, "" // trailing bytes after or a truncated extension block
	}
	end := pos + extTotal
	var sawSNI, sawECH bool
	seen := make(map[uint16]bool)
	for pos < end {
		if end-pos < 4 {
			return reasonMalformed, ""
		}
		typ := binary.BigEndian.Uint16(b[pos : pos+2])
		elen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if elen > end-pos {
			return reasonMalformed, ""
		}
		data := b[pos : pos+elen]
		pos += elen
		if seen[typ] {
			return reasonMalformed, "" // an extension type must appear at most once
		}
		seen[typ] = true
		switch typ {
		case extServerName:
			n, ok := parseServerName(data)
			if !ok {
				return reasonMalformed, ""
			}
			sawSNI = true
			name = n
		case extEncryptedClientHello:
			sawECH = true
		}
	}
	// The loop always scans every extension before deciding, so ECH wins even
	// when the outer server_name came first: the outer name stays undisclosed.
	if sawECH {
		return reasonECH, ""
	}
	if sawSNI {
		return reasonSNI, name
	}
	return reasonNoSNI, ""
}

// parseServerName extracts the single host_name from a server_name extension
// body. Ambiguous (several host_name entries) or invalid names are rejected.
func parseServerName(data []byte) (string, bool) {
	if len(data) < 2 {
		return "", false
	}
	listLen := int(binary.BigEndian.Uint16(data[:2]))
	data = data[2:]
	if listLen != len(data) {
		return "", false
	}
	var name string
	found := false
	for len(data) > 0 {
		if len(data) < 3 {
			return "", false
		}
		nameType := data[0]
		nlen := int(binary.BigEndian.Uint16(data[1:3]))
		data = data[3:]
		if nlen > len(data) {
			return "", false
		}
		entry := data[:nlen]
		data = data[nlen:]
		if nameType != 0 {
			return "", false // a ClientHello may only carry host_name entries
		}
		if found {
			return "", false // two host_name entries are ambiguous
		}
		if !validSNIName(entry) {
			return "", false
		}
		name = string(entry)
		found = true
	}
	if !found {
		return "", false // an empty server_name list is a protocol error
	}
	return name, true
}

// validSNIName accepts a plain ASCII DNS host name and rejects IP literals,
// which are not SNI.
func validSNIName(b []byte) bool {
	if len(b) == 0 || len(b) > 253 {
		return false
	}
	if _, err := netip.ParseAddr(string(b)); err == nil {
		return false
	}
	if b[0] == '.' || b[len(b)-1] == '.' {
		return false
	}
	for _, label := range bytes.Split(b, []byte{'.'}) {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, ch := range label {
			switch {
			case ch >= 'a' && ch <= 'z', ch >= 'A' && ch <= 'Z',
				ch >= '0' && ch <= '9', ch == '-', ch == '_':
			default:
				return false
			}
		}
	}
	return true
}
