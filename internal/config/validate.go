package config

import (
	"math"
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
)

func validID(s string) bool {
	return s != "" && s != "." && s != ".." && !strings.ContainsAny(s, "/\\#") &&
		strings.IndexFunc(s, unicode.IsSpace) < 0 && strings.IndexFunc(s, unicode.IsControl) < 0
}

func (r raw) identifiers() []string {
	var ids []string
	for _, item := range r.list() {
		id := item.text()
		if !validID(id) || slices.Contains(ids, id) {
			item.fail("invalid or duplicate identifier")
		}
		ids = append(ids, id)
	}
	return ids
}

var dnsLabel = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)

func domain(s string) string {
	s = strings.ToLower(strings.TrimSuffix(s, "."))
	if len(s) > 253 {
		return ""
	}
	for _, label := range strings.Split(s, ".") {
		if !dnsLabel.MatchString(label) {
			return ""
		}
	}
	return s
}

func validHost(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err == nil {
		return ip.Zone() == ""
	}
	return domain(host) != ""
}

func (r raw) domain() string {
	host := domain(r.text())
	if host == "" {
		r.fail("invalid DNS name")
	}
	return host
}

func readProvider(name string, r raw) Provider {
	if !validID(name) {
		r.fail("invalid provider name")
	}
	r.only("type", "organization", "domain", "admins", "groups")
	p := Provider{
		Name:         name,
		Type:         r.get("type").text(),
		Organization: r.get("organization").text(),
		Domain:       r.get("domain").domain(),
		Admins:       r.get("admins").identifiers(),
		Groups:       make(map[string][]string),
	}
	if p.Type != "x509" {
		r.get("type").fail("expected x509")
	}
	for user, groups := range r.get("groups").entries {
		if !validID(user) {
			groups.fail("invalid user ID")
		}
		p.Groups[user] = groups.identifiers()
	}
	return p
}

func validPort(s string) bool {
	n, err := strconv.ParseUint(s, 10, 16)
	return err == nil && n != 0
}

func (r raw) httpsURL(fallback string) (string, *url.URL) {
	s := r.textOr(fallback)
	u, err := url.ParseRequestURI(s)
	if err != nil || u.Scheme != "https" || u.User != nil || !validHost(u.Hostname()) ||
		strings.HasSuffix(u.Host, ":") || (u.Port() != "" && !validPort(u.Port())) {
		r.fail("expected an absolute HTTPS URL")
		return "", nil
	}
	return s, u
}

func (r raw) dnsServers(defaultPort uint16) []string {
	var servers []string
	for _, item := range r.list() {
		addr := item.text()
		ap, err := netip.ParseAddrPort(addr)
		if err != nil {
			ip, e := netip.ParseAddr(addr)
			if e != nil {
				item.fail("expected a numeric DNS server with optional port")
			}
			ap = netip.AddrPortFrom(ip, defaultPort)
		}
		if ap.Port() == 0 || ap.Addr().Unmap().IsUnspecified() || ap.Addr().Zone() != "" {
			item.fail("invalid DNS server endpoint")
		}
		servers = append(servers, ap.String())
	}
	if len(servers) == 0 {
		r.fail("expected at least one numeric DNS server")
	}
	return servers
}

// An SSH path can only dial numeric destinations. Never resolve a DoH host
// through the local system resolver to establish the first connection.
func readDoH(r raw) (string, []string) {
	field := r.get("url")
	address, u := field.httpsURL("")
	if u == nil {
		return "", nil
	}
	port := uint16(443)
	if u.Port() != "" {
		n, _ := strconv.ParseUint(u.Port(), 10, 16) // validated by httpsURL
		port = uint16(n)
	}
	servers := r.get("servers")
	if servers.present() {
		return address, servers.dnsServers(port)
	}
	ip, err := netip.ParseAddr(u.Hostname())
	if err != nil {
		servers.fail("a DoH host name requires numeric server addresses")
		return "", nil
	}
	if ip.Unmap().IsUnspecified() {
		field.fail("expected a concrete DoH address")
	}
	return address, []string{netip.AddrPortFrom(ip, port).String()}
}

func readResolver(name string, r raw) Resolver {
	v := Resolver{
		Name:        name,
		Type:        r.get("type").text(),
		TTL:         r.get("ttl").durationOr(30 * time.Second),
		NegativeTTL: r.get("negative_ttl").durationOr(10 * time.Second),
	}
	switch v.Type {
	case "system":
		r.only("type", "ttl", "negative_ttl")
	case "tcp":
		r.only("type", "ttl", "negative_ttl", "servers")
		v.Servers = r.get("servers").dnsServers(53)
	case "doh":
		r.only("type", "ttl", "negative_ttl", "url", "servers")
		v.URL, v.Servers = readDoH(r)
	default:
		r.get("type").fail("expected system, tcp or doh")
	}
	return v
}

func (p Plan) readUpstream(name string, r raw) Upstream {
	if !validID(name) {
		r.fail("invalid upstream name")
	}
	u := Upstream{
		Name:        name,
		Transport:   r.get("transport").text(),
		Resolver:    r.get("resolver").text(),
		MaxAttempts: int(r.get("max_attempts").numberOr(3, 1, 3)),
		Timeout:     r.get("timeout").durationOr(30 * time.Second),
	}
	if u.Timeout >= 10*time.Minute {
		r.get("timeout").fail("must be shorter than the 10 minute history window")
	}
	resolver, ok := p.Resolvers[u.Resolver]
	if !ok {
		r.get("resolver").fail("unknown resolver")
	}
	switch u.Transport {
	case "direct":
		r.only("transport", "resolver", "timeout", "max_attempts", "max_client_tunnels", "ip_family")
		if resolver.Type != "system" {
			r.get("resolver").fail("direct requires system DNS")
		}
		u.MaxClientTunnels = int(r.get("max_client_tunnels").numberOr(0, 0, math.MaxInt))
		switch strings.ToLower(r.get("ip_family").textOr("both")) {
		case "auto", "both":
			u.IPFamily = "both"
		case "ipv4", "v4":
			u.IPFamily = "ipv4"
		case "ipv6", "v6":
			u.IPFamily = "ipv6"
		default:
			r.get("ip_family").fail("expected ipv4, ipv6 or both")
		}
	case "ssh":
		r.only("transport", "resolver", "timeout", "max_attempts", "hash_key", "key_dir", "health_url", "health_interval", "health_timeout", "servers")
		if resolver.Type == "system" {
			r.get("resolver").fail("SSH requires TCP DNS or DoH")
		}
		u.HashKey = r.get("hash_key").textOr("client_ip_destination")
		if u.HashKey != "client_ip" && u.HashKey != "client_ip_destination" {
			r.get("hash_key").fail("expected client_ip or client_ip_destination")
		}
		key := r.get("key_dir")
		u.KeyDirExplicit = key.present()
		u.KeyDir = key.pathOr(filepath.Join(p.StateDir, "ssh", name))
		u.HealthURL, _ = r.get("health_url").httpsURL("https://www.youtube.com")
		u.HealthInterval = r.get("health_interval").durationOr(10 * time.Second)
		u.HealthTimeout = r.get("health_timeout").durationOr(5 * time.Second)
		u.Servers = readServers(r.get("servers"))
	default:
		r.get("transport").fail("expected direct or ssh")
	}
	return u
}

func readServers(r raw) []Server {
	seen := make(map[string]bool)
	var servers []Server
	for _, entry := range r.list() {
		entry.only("id", "address", "user", "transports", "max_client_tunnels", "max_pending_opens", "max_pending_service_opens")
		s := Server{
			ID:                     entry.get("id").text(),
			Address:                entry.get("address").text(),
			User:                   entry.get("user").text(),
			Transports:             int(entry.get("transports").numberOr(4, 1, math.MaxInt)),
			MaxClientTunnels:       int(entry.get("max_client_tunnels").numberOr(4096, 1, math.MaxInt)),
			MaxPendingOpens:        int(entry.get("max_pending_opens").numberOr(256, 1, math.MaxInt)),
			MaxPendingServiceOpens: int(entry.get("max_pending_service_opens").numberOr(256, 1, math.MaxInt)),
		}
		if !validID(s.ID) || seen[s.ID] {
			entry.get("id").fail("invalid or duplicate server ID")
		}
		seen[s.ID] = true
		host, port, err := net.SplitHostPort(s.Address)
		if err != nil || !validPort(port) || !validHost(host) || strings.Contains(host, ":") {
			entry.get("address").fail("expected an IPv4 address or host name and a numeric port")
		}
		servers = append(servers, s)
	}
	if len(servers) == 0 {
		r.fail("expected at least one SSH server")
	}
	return servers
}

func (r raw) prefix() netip.Prefix {
	prefix, err := netip.ParsePrefix(r.text())
	if err != nil {
		r.fail("invalid network prefix")
	}
	if prefix.Addr().Is4In6() && prefix.Bits() >= 96 {
		prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
	}
	return prefix.Masked()
}

func (r raw) ports() (uint16, uint16) {
	if !r.present() {
		return 0, 0
	}
	if r.node.Tag == "!!int" {
		port := uint16(r.numberOr(0, 1, 65535))
		return port, port
	}
	if r.node.Tag != "!!str" {
		r.fail("expected a port or port range")
	}
	left, right, found := strings.Cut(r.node.Value, "-")
	if !found {
		right = left
	}
	from, err1 := strconv.ParseUint(left, 10, 16)
	to, err2 := strconv.ParseUint(right, 10, 16)
	if err1 != nil || err2 != nil || from == 0 || from > to {
		r.fail("invalid port range")
	}
	return uint16(from), uint16(to)
}

func (p Plan) identity(r raw, group bool) string {
	if !r.present() {
		return ""
	}
	key := r.text()
	provider, id, _ := strings.Cut(key, "/")
	pr, ok := p.Providers[provider]
	if !ok || !validID(id) {
		r.fail("expected provider/id with a known provider")
	}
	if group {
		for _, groups := range pr.Groups {
			if slices.Contains(groups, id) {
				return key
			}
		}
		r.fail("unknown group in provider")
	}
	return key
}

func (p Plan) readMatch(r raw) Match {
	if !r.present() {
		r.fail("missing match")
	}
	r.only("ingress", "protocol", "user", "group", "domain", "source", "destination", "port")
	m := Match{
		Ingress:  r.get("ingress").textOr(""),
		Protocol: r.get("protocol").textOr(""),
		User:     p.identity(r.get("user"), false),
		Group:    p.identity(r.get("group"), true),
	}
	if m.Ingress != "" && p.Ingresses[m.Ingress].Name == "" {
		r.get("ingress").fail("unknown ingress")
	}
	switch m.Protocol {
	case "", "socks5", "http", "transparent":
	default:
		r.get("protocol").fail("expected socks5, http or transparent")
	}
	if field := r.get("domain"); field.present() {
		m.Domain = field.domain()
	}
	if field := r.get("source"); field.present() {
		m.Source = field.prefix()
	}
	if field := r.get("destination"); field.present() {
		m.Destination = field.prefix()
	}
	m.PortFrom, m.PortTo = r.get("port").ports()
	return m
}

func (r raw) action() string {
	action := r.text()
	if action != "allow" && action != "deny" {
		r.fail("expected allow or deny")
	}
	return action
}

// Only HTTP and SOCKS5 supply explicit names. Both are anonymous.
func (p Plan) canMatchName(m Match) bool {
	if m.User != "" || m.Group != "" {
		return false
	}
	for name, i := range p.Ingresses {
		if m.Ingress != "" && m.Ingress != name || m.Protocol != "" && m.Protocol != i.Type {
			continue
		}
		if i.Type == "socks5" || i.Type == "http" {
			return true
		}
	}
	return false
}

func (p *Plan) readAccess(r raw) {
	r.only("rules", "default")
	p.Access.Default = r.get("default").action()
	for _, entry := range r.get("rules").list() {
		entry.only("match", "action")
		conditions := entry.get("match")
		m := p.readMatch(conditions)
		if m.Domain != "" && !p.canMatchName(m) {
			conditions.get("domain").fail("domain access requires an explicit proxy")
		}
		p.Access.Rules = append(p.Access.Rules, AccessRule{Match: m, Action: entry.get("action").action()})
	}
}

func (p Plan) upstreamRef(r raw) string {
	name := r.text()
	if _, ok := p.Upstreams[name]; !ok {
		r.fail("unknown upstream")
	}
	return name
}

func (p *Plan) readRouting(r raw) {
	r.only("rules", "default")
	p.Routing.Default = p.upstreamRef(r.get("default"))
	for _, entry := range r.get("rules").list() {
		entry.only("match", "upstream")
		p.Routing.Rules = append(p.Routing.Rules, RouteRule{Match: p.readMatch(entry.get("match")), Upstream: p.upstreamRef(entry.get("upstream"))})
	}
}
