package upstream

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"time"
)

// ServiceTransport opens a new path channel for each HTTPS request. The
// underlying HTTP transport detaches dials, so use the owner's context
// for both the open and the handshake, even when the caller has gone.
func ServiceTransport(ctx context.Context, host string, roots *x509.CertPool, open func(context.Context) (Conn, error)) *http.Transport {
	return &http.Transport{
		DisableKeepAlives: true,
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			return nil, errors.New("service requires HTTPS")
		},
		DialTLSContext: func(context.Context, string, string) (net.Conn, error) {
			conn, err := open(ctx)
			if err != nil {
				return nil, err
			}
			handshake, cancel := context.WithTimeout(ctx, 3*time.Second)
			defer cancel()
			secure := tls.Client(conn, &tls.Config{ServerName: host, RootCAs: roots, MinVersion: tls.VersionTLS12})
			if err := secure.HandshakeContext(handshake); err != nil {
				conn.Close()
				return nil, err
			}
			return secure, nil
		},
	}
}

func publicProbeIP(ip netip.Addr) bool {
	return ip.IsGlobalUnicast() && !ip.IsPrivate() && ip.Zone() == "" &&
		!netip.MustParsePrefix("0.0.0.0/8").Contains(ip) &&
		!netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

type probeHTTPStatus int

func (s probeHTTPStatus) Error() string {
	return fmt.Sprintf("health URL returned HTTP %d", int(s))
}

var (
	errProbeDNS   = errors.New("resolve probe host")
	errNoPublicIP = errors.New("no public address for probe")
)

func logProbe(scope Scope, healthy bool, err error) {
	log := slog.With("group", scope.Group, "server", scope.Server, "healthy", healthy)
	if err == nil {
		log.Info("HTTPS probe healthy")
		return
	}
	// Wrapped request errors can contain the full URL. Log only known fields.
	reason := "unknown"
	var status probeHTTPStatus
	var cert *tls.CertificateVerificationError
	switch {
	case errors.As(err, &status):
		reason = "http_status"
		log = log.With("status", int(status))
	case errors.Is(err, context.DeadlineExceeded):
		reason = "timeout"
	case errors.Is(err, errProbeDNS), errors.Is(err, errNoPublicIP):
		reason = "dns"
	case errors.As(err, &cert):
		reason = "tls"
	case errors.Is(err, ErrTransport), errors.Is(err, ErrUnavailable):
		reason = "transport"
	}
	log.Warn("HTTPS probe failed", "reason", reason)
}

// HTTPS runs the check on the same path as its fresh DNS query.
func HTTPS(r interface {
	Lookup(context.Context, Path, string, bool) ([]netip.Addr, error)
}) Probe {
	return func(ctx context.Context, p Path, target string) error {
		u, err := url.Parse(target)
		if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
			return errors.New("invalid HTTPS health URL")
		}
		port, err := strconv.ParseUint(cmp.Or(u.Port(), "443"), 10, 16)
		if err != nil || port == 0 {
			return errors.New("invalid HTTPS health port")
		}
		if _, timeout := p.Limits(); timeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, timeout)
			defer cancel()
		}
		// An explicitly configured numeric endpoint needs no DNS. A remote
		// answer for a name cannot redirect the probe to a private address.
		ip, err := netip.ParseAddr(u.Hostname())
		if err != nil {
			ips, err := r.Lookup(ctx, p, u.Hostname(), true)
			if err != nil {
				return fmt.Errorf("%w: %w", errProbeDNS, err)
			}
			for _, candidate := range ips {
				candidate = candidate.Unmap()
				if publicProbeIP(candidate) {
					ip = candidate
					break
				}
			}
			if !ip.IsValid() {
				return errNoPublicIP
			}
		}
		addr := netip.AddrPortFrom(ip.Unmap(), uint16(port))
		client := &http.Client{
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: ServiceTransport(ctx, u.Hostname(), nil, func(ctx context.Context) (Conn, error) {
				return p.Open(ctx, addr, Check, nil)
			}),
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return err
		}
		resp, err := client.Do(req)
		if err != nil {
			return fmt.Errorf("HTTPS probe: %w", err)
		}
		_, readErr := io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		closeErr := resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			return probeHTTPStatus(resp.StatusCode)
		}
		return errors.Join(readErr, closeErr)
	}
}
