package transparent

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strings"
	"time"

	"golang.org/x/crypto/cryptobyte"
)

const (
	sniffTimeout = 500 * time.Millisecond
	sniffLimit   = 64 << 10
)

// Keep a copy of the exact wire bytes, including incomplete record headers.
// EOF only ends the client's write side. A timeout or the byte limit also
// falls back to relaying without SNI.
func sniff(c net.Conn) (string, []byte, error) {
	r := &sniffReader{conn: c, deadline: time.Now().Add(sniffTimeout)}
	if err := c.SetReadDeadline(r.deadline); err != nil {
		return "", nil, err
	}
	name, err := readHello(r)
	var timeout net.Error
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) || errors.As(err, &timeout) && timeout.Timeout() {
		err = nil
	}
	return name, r.prefix, errors.Join(err, c.SetReadDeadline(time.Time{}))
}

type sniffReader struct {
	conn     net.Conn
	deadline time.Time
	prefix   []byte
}

func (r *sniffReader) Read(p []byte) (int, error) {
	room := sniffLimit - len(r.prefix)
	if room == 0 {
		return 0, io.EOF
	}
	if !time.Now().Before(r.deadline) {
		return 0, os.ErrDeadlineExceeded
	}
	n, err := r.conn.Read(p[:min(room, len(p))])
	r.prefix = append(r.prefix, p[:n]...)
	return n, err
}

func readHello(r io.Reader) (string, error) {
	var msg []byte
	for {
		var hdr [5]byte
		if _, err := io.ReadFull(r, hdr[:1]); err != nil {
			return "", err
		}
		if hdr[0] != 22 { // Not a handshake record.
			return "", nil
		}
		if _, err := io.ReadFull(r, hdr[1:]); err != nil {
			return "", err
		}
		n := int(binary.BigEndian.Uint16(hdr[3:]))
		if n == 0 || n > 1<<14 {
			return "", nil
		}
		pos := len(msg)
		msg = slices.Grow(msg, n)[:pos+n]
		if _, err := io.ReadFull(r, msg[pos:]); err != nil {
			return "", err
		}
		if msg[0] != 1 { // Not a ClientHello.
			return "", nil
		}
		var hello cryptobyte.String
		handshake := cryptobyte.String(msg[1:])
		if handshake.ReadUint24LengthPrefixed(&hello) {
			return serverName(hello), nil
		}
	}
}

// A name is usable only after checking the entire extension list. ECH can
// follow server_name, and a second copy of any extension is malformed.
func serverName(hello cryptobyte.String) string {
	var sid, ciphers, compression, extensions cryptobyte.String
	if !hello.Skip(34) || !hello.ReadUint8LengthPrefixed(&sid) || len(sid) > 32 ||
		!hello.ReadUint16LengthPrefixed(&ciphers) || ciphers.Empty() || len(ciphers)%2 != 0 ||
		!hello.ReadUint8LengthPrefixed(&compression) || compression.Empty() ||
		!hello.ReadUint16LengthPrefixed(&extensions) || !hello.Empty() {
		return ""
	}
	var name string
	seen := make(map[uint16]bool)
	for !extensions.Empty() {
		var typ uint16
		var data cryptobyte.String
		if !extensions.ReadUint16(&typ) || !extensions.ReadUint16LengthPrefixed(&data) || seen[typ] {
			return ""
		}
		seen[typ] = true
		switch typ {
		case 0xfe0d: // encrypted_client_hello
			return ""
		case 0: // server_name, exactly one host_name
			var list, host cryptobyte.String
			var kind uint8
			if !data.ReadUint16LengthPrefixed(&list) || !data.Empty() ||
				!list.ReadUint8(&kind) || kind != 0 || !list.ReadUint16LengthPrefixed(&host) || !list.Empty() ||
				host.Empty() || len(host) > 253 {
				return ""
			}
			name = string(host)
			if _, err := netip.ParseAddr(name); err == nil {
				return ""
			}
			for label := range strings.SplitSeq(name, ".") {
				if !labelPattern.MatchString(label) {
					return ""
				}
			}
		}
	}
	return name
}

var labelPattern = regexp.MustCompile(`^[a-zA-Z0-9_]([a-zA-Z0-9_-]{0,61}[a-zA-Z0-9_])?$`)
