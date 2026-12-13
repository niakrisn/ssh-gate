package dns

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"

	"ssh-gate/internal/upstream"
)

func (r *Registry) lookupDoH(ctx context.Context, p upstream.Path, addr netip.AddrPort, endpoint, host string) (dnsAnswer, error) {
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil {
		return dnsAnswer{}, errors.New("invalid DoH URL")
	}
	if u.Path == "" {
		u.Path = "/dns-query"
	}
	query := func(ctx context.Context, kind dnsmessage.Type, legacy bool) (dnsAnswer, error) {
		return r.dohQuery(ctx, p, addr, u, host, kind, legacy)
	}

	// Only a rejection of the first wire query can select the legacy API.
	// Keep both formats and both families under the same deadline.
	first := func(legacy bool) dnsFamilyResult {
		deadline, _ := ctx.Deadline()
		half, cancel := context.WithTimeout(ctx, time.Until(deadline)/2)
		defer cancel()
		a, err := query(half, dnsmessage.TypeA, legacy)
		return dnsFamilyResult{answer: a, err: err}
	}
	a := first(false)
	legacy := false
	switch a.err {
	case dohHTTPStatus(400), dohHTTPStatus(406), dohHTTPStatus(415):
		legacy = true
		a = first(true)
	}
	if err := ctx.Err(); err != nil {
		return dnsAnswer{}, err
	}
	if a.err != nil && !temporaryDNSFailure(a.err) {
		return a.answer, a.err
	}
	second := ctx
	if len(a.answer.addrs) > 0 {
		var cancel context.CancelFunc
		second, cancel = context.WithTimeout(ctx, 250*time.Millisecond)
		defer cancel()
	}
	b, err := query(second, dnsmessage.TypeAAAA, legacy)
	if ctx.Err() != nil {
		return dnsAnswer{}, ctx.Err()
	}
	return combineDNSFamilies(a, dnsFamilyResult{answer: b, err: err}, time.Now())
}

func (r *Registry) dohQuery(ctx context.Context, p upstream.Path, addr netip.AddrPort, u *url.URL, host string, kind dnsmessage.Type, legacy bool) (dnsAnswer, error) {
	q, packet, err := newDNSQuestion(host, kind, 0)
	if err != nil {
		return dnsAnswer{}, err
	}
	target := *u
	params := target.Query()
	accept := "application/dns-message"
	limit := int64(65535)
	if legacy {
		accept = "application/dns-json"
		limit = 1 << 20
		params.Del("dns")
		params.Set("name", strings.TrimSuffix(q.Name.String(), "."))
		params.Set("type", map[dnsmessage.Type]string{dnsmessage.TypeA: "A", dnsmessage.TypeAAAA: "AAAA"}[kind])
	} else {
		params.Set("dns", base64.RawURLEncoding.EncodeToString(packet))
	}
	target.RawQuery = params.Encode()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return dnsAnswer{}, err
	}
	req.Header.Set("Accept", accept)
	transport := upstream.ServiceTransport(ctx, u.Hostname(), r.rootCAs, func(ctx context.Context) (upstream.Conn, error) {
		conn, err := p.Open(ctx, addr, upstream.DNS, nil)
		if err != nil {
			return nil, fmt.Errorf("%w: %w", errUnreachable, err)
		}
		return conn, nil
	})
	client := &http.Client{Transport: transport, CheckRedirect: checkDoHRedirect}
	resp, err := client.Do(req)
	if err != nil {
		return dnsAnswer{}, err
	}
	defer resp.Body.Close()
	received := time.Now()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return dnsAnswer{}, dohHTTPStatus(resp.StatusCode)
	}
	media, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	if err != nil || media != accept && !(legacy && media == "application/json") {
		return dnsAnswer{}, fmt.Errorf("DoH: expected %s", accept)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
	if err != nil {
		return dnsAnswer{}, err
	}
	if int64(len(body)) > limit {
		return dnsAnswer{}, errors.New("DoH response too large")
	}
	if legacy {
		return decodeJSON(body, q, received, resp.Header.Values("Age"))
	}
	decoded, err := decodeDNSAnswer(body, q, 0)
	return dnsAnswer{addrs: decoded.addrs, validUntil: received.Add(dohRemainingTTL(decoded.ttl, resp.Header.Values("Age")))}, err
}

func decodeJSON(body []byte, want dnsmessage.Question, received time.Time, age []string) (dnsAnswer, error) {
	var msg struct {
		Status   *int
		TC       bool
		Question []struct {
			Name string
			Type int
		}
		Answer []struct {
			Name string
			Type int
			Data string
			TTL  *uint32
		}
	}
	if err := json.Unmarshal(body, &msg); err != nil {
		return dnsAnswer{}, err
	}
	if msg.TC || msg.Status == nil || *msg.Status < 0 || *msg.Status > 15 {
		return dnsAnswer{}, errors.New("invalid DoH JSON status")
	}
	fqdn := func(s string) string { return strings.TrimSuffix(s, ".") + "." }
	if len(msg.Question) > 0 && (len(msg.Question) != 1 || msg.Question[0].Type != int(want.Type) ||
		!strings.EqualFold(fqdn(msg.Question[0].Name), want.Name.String())) {
		return dnsAnswer{}, errors.New("DoH JSON question mismatch")
	}
	rcode := dnsmessage.RCode(*msg.Status)
	if rcode != dnsmessage.RCodeSuccess && rcode != dnsmessage.RCodeNameError {
		return dnsAnswer{}, dnsRCodeError(rcode)
	}
	var aliases []dnsmessage.Resource
	for _, rr := range msg.Answer {
		if rr.Type != int(dnsmessage.TypeCNAME) {
			continue
		}
		name, err := dnsmessage.NewName(fqdn(rr.Name))
		if err != nil || rr.Name == "" {
			return dnsAnswer{}, errors.New("invalid DoH JSON alias name")
		}
		target, err := dnsmessage.NewName(fqdn(rr.Data))
		if err != nil || rr.Data == "" {
			return dnsAnswer{}, errors.New("invalid DoH JSON alias target")
		}
		ttl := uint32(30)
		if rr.TTL != nil {
			ttl = *rr.TTL
		}
		aliases = append(aliases, dnsmessage.Resource{
			Header: dnsmessage.ResourceHeader{Name: name, Type: dnsmessage.TypeCNAME, Class: dnsmessage.ClassINET, TTL: ttl},
			Body:   &dnsmessage.CNAMEResource{CNAME: target},
		})
	}
	name, ttl, err := dnsCanonicalName(want.Name, aliases)
	if err != nil {
		return dnsAnswer{}, err
	}
	var answer dnsAnswer
	if rcode == dnsmessage.RCodeNameError {
		answer.validUntil = received.Add(dohRemainingTTL(min(ttl, 10), age))
		return answer, dnsRCodeError(rcode)
	}
	ttl = min(ttl, 30)
	for _, a := range msg.Answer {
		if a.Type != int(want.Type) {
			continue
		}
		if a.Name != "" && !strings.EqualFold(fqdn(a.Name), name) {
			return dnsAnswer{}, errors.New("DoH JSON answer name mismatch")
		}
		ip, err := netip.ParseAddr(a.Data)
		if err != nil || ip.Zone() != "" || want.Type == dnsmessage.TypeA && !ip.Is4() || want.Type == dnsmessage.TypeAAAA && !ip.Is6() {
			return dnsAnswer{}, errors.New("invalid DoH JSON address")
		}
		if a.TTL != nil {
			ttl = min(ttl, *a.TTL)
		}
		answer.addrs = append(answer.addrs, ip.Unmap())
	}
	answer.validUntil = received.Add(dohRemainingTTL(ttl, age))
	return answer, nil
}

func checkDoHRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return errors.New("doh: stopped after 10 redirects")
	}
	origin := via[0].URL
	if req.URL.Scheme != "https" || !strings.EqualFold(origin.Hostname(), req.URL.Hostname()) ||
		cmp.Or(origin.Port(), "443") != cmp.Or(req.URL.Port(), "443") {
		return errors.New("doh: redirect must use HTTPS on the original host and port")
	}
	return nil
}

// dohHTTPStatus is returned only for a received non-2xx HTTP response.
type dohHTTPStatus int

func (s dohHTTPStatus) Error() string {
	return fmt.Sprintf("doh: HTTP status %d", int(s))
}

func dohRemainingTTL(ttl uint32, age []string) time.Duration {
	if len(age) == 0 {
		return time.Duration(ttl) * time.Second
	}
	if len(age) != 1 {
		return 0
	}
	seconds, err := strconv.ParseUint(strings.TrimSpace(age[0]), 10, 64)
	if err != nil || seconds >= uint64(ttl) {
		return 0
	}
	return time.Duration(uint64(ttl)-seconds) * time.Second
}
