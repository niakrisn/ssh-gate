package config

import (
	"math"
	"net"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

type socket struct {
	protocol string
	port     uint16
}

type binding struct {
	host   string
	source raw
}

// Empty host covers wildcard binds. TCP and UDP have distinct port spaces.
type portPlan map[socket][]binding

// localhost can select either loopback address. Other aliases depend on DNS
// and are checked by the actual bind at startup.
func hostsOverlap(a, b string) bool {
	if a == "" || b == "" || a == b {
		return true
	}
	if b == "localhost" {
		a, b = b, a
	}
	return a == "localhost" && (b == "127.0.0.1" || b == "::1")
}

func (ports portPlan) add(r raw, protocol, host string, port uint16) {
	if ip, err := netip.ParseAddr(host); err == nil {
		host = ip.Unmap().String()
		if ip.Unmap().IsUnspecified() {
			host = ""
		}
	} else {
		host = strings.ToLower(strings.TrimSuffix(host, "."))
	}
	key := socket{protocol, port}
	for _, other := range ports[key] {
		if hostsOverlap(host, other.host) {
			file, line := r.doc.Origin(other.source.at)
			r.fail("%s port %d conflicts with %s at %s:%d", protocol, port, other.source.path, file, line)
			return
		}
	}
	ports[key] = append(ports[key], binding{host, r})
}

func endpoint(r raw, addr string) (string, uint16) {
	host, port, err := net.SplitHostPort(addr)
	n, parseErr := strconv.ParseUint(port, 10, 16)
	if err != nil || parseErr != nil || n == 0 || host != "" && !validHost(host) {
		r.fail("expected [host]:port with port in 1..65535")
	}
	return host, uint16(n)
}

func (p Plan) readIngresses(r, health raw) {
	ports := make(portPlan)
	host, port := endpoint(health, p.HealthListen)
	ports.add(health, "tcp", host, port)
	hasVPN := false
	for name, entry := range r.entries {
		if !validID(name) {
			entry.fail("invalid ingress name")
		}
		kind := entry.get("type").text()
		if kind == "ikev2" && hasVPN {
			entry.fail("only one managed VPN is supported")
		}
		listen := entry.get("listen")
		i := Ingress{Name: name, Type: kind, Listen: listen.text(), Critical: entry.get("critical").boolOr(true)}
		switch kind {
		case "ikev2":
			hasVPN = true
			entry.only("type", "listen", "critical", "id", "authentication", "dns_upstream", "public_ip",
				"pool", "tun", "mtu", "tproxy_port", "mark", "table", "pref", "stats", "records", "denied_destinations")
			p.readVPN(entry, &i, ports)
		case "transparent":
			entry.only("type", "listen", "critical", "allowed_clients", "denied_destinations")
			host, port := endpoint(listen, i.Listen)
			if host != "0.0.0.0" {
				listen.fail("transparent TCP requires 0.0.0.0:port")
			}
			ports.add(listen, "tcp", host, port)
			i.AllowedClients = entry.get("allowed_clients").networks(true)
		case "dns":
			entry.only("type", "listen", "critical", "allowed_clients", "dns_upstream", "records")
			host, port := endpoint(listen, i.Listen)
			if ip, err := netip.ParseAddr(host); err != nil || !ip.Is4() || ip.IsUnspecified() || ip.IsMulticast() {
				listen.fail("DNS requires a concrete IPv4 address")
			}
			ports.add(listen, "tcp", host, port)
			ports.add(listen, "udp", host, port)
			i.AllowedClients = entry.get("allowed_clients").networks(true)
		case "http", "socks5":
			entry.only("type", "listen", "critical")
			host, port := endpoint(listen, i.Listen)
			ports.add(listen, "tcp", host, port)
		default:
			entry.get("type").fail("unknown ingress type")
		}
		if kind == "ikev2" || kind == "dns" {
			i.DNSUpstream = p.dnsUpstream(entry.get("dns_upstream"))
			i.Records = i.readRecords(entry.get("records"))
		}
		if kind == "ikev2" || kind == "transparent" {
			i.DeniedDestinations = entry.get("denied_destinations").networks(false)
		}
		p.Ingresses[name] = i
	}
	if len(p.Ingresses) == 0 {
		r.fail("expected at least one ingress")
	}
}

func (r raw) networks(restricted bool) []netip.Prefix {
	var networks []netip.Prefix
	for _, item := range r.list() {
		p := item.prefix()
		if !p.Addr().Is4() || restricted && (p.Bits() == 0 || p.Addr().IsUnspecified()) {
			item.fail("invalid IPv4 network")
		}
		networks = append(networks, p)
	}
	if restricted && len(networks) == 0 {
		r.fail("expected a restricted IPv4 network")
	}
	return networks
}

func (p Plan) dnsUpstream(r raw) string {
	name := p.upstreamRef(r)
	u := p.Upstreams[name]
	resolver := p.Resolvers[u.Resolver]
	if u.Transport != "ssh" || resolver.Type != "tcp" {
		r.fail("DNS relay requires SSH with numeric TCP DNS servers")
	}
	for _, server := range resolver.Servers {
		ap, err := netip.ParseAddrPort(server)
		if err != nil || !ap.Addr().Is4() {
			r.fail("DNS relay requires IPv4 DNS servers")
		}
	}
	return name
}

func (i Ingress) readRecords(r raw) map[string][]netip.Addr {
	records := make(map[string][]netip.Addr)
	for name, list := range r.entries {
		host := domain(name)
		if host == "" || records[host] != nil {
			list.fail("invalid or duplicate local DNS name")
		}
		for _, item := range list.list() {
			addr, err := netip.ParseAddr(item.text())
			inPool := slices.ContainsFunc(i.AllowedClients, func(p netip.Prefix) bool { return p.Contains(addr) })
			if err != nil || !addr.Is4() || !inPool {
				item.fail("expected an IPv4 address in a client network")
			}
			if host == i.VPN.StatsHost && addr != i.VPN.Gateway {
				item.fail("statistics must resolve to the VPN gateway")
			}
			records[host] = append(records[host], addr)
		}
		if len(records[host]) == 0 {
			list.fail("empty DNS record")
		}
	}
	return records
}

var tunName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,14}$`)

func ValidTUNName(name string) bool { return tunName.MatchString(name) }

func ValidVPNPool(p netip.Prefix) bool {
	return p.IsValid() && p.Addr().Is4() && !p.Addr().IsUnspecified() &&
		p.Bits() > 0 && p.Bits() <= 30 && p == p.Masked()
}

const (
	// Leave room for ESP, UDP and the outer IP header on a 1500-byte path.
	DefaultVPNMTU = 1360
	minVPNMTU     = 1280
	maxVPNMTU     = 1500

	maxVPNTable = 252
	maxVPNPref  = 32765
)

func (v VPN) ValidMTU() bool { return v.MTU >= minVPNMTU && v.MTU <= maxVPNMTU }

func (v VPN) ValidPolicyRule() bool {
	return v.Mark != 0 && v.Table > 0 && v.Table <= maxVPNTable && v.Pref <= maxVPNPref
}

func (p Plan) readVPN(r raw, i *Ingress, ports portPlan) {
	i.Authentication = r.get("authentication").text()
	provider := p.Providers[i.Authentication]
	if provider.Type != "x509" {
		r.get("authentication").fail("expected an X.509 provider")
	}
	i.ID = r.get("id").domain()
	listen := r.get("listen")
	ip, err := netip.ParseAddr(i.Listen)
	if err != nil || ip.Zone() != "" {
		listen.fail("expected a numeric IP address")
	}
	pool := r.get("pool")
	prefix, err := netip.ParsePrefix(pool.text())
	if err != nil || !ValidVPNPool(prefix) {
		pool.fail("expected a canonical IPv4 client network with at least four addresses")
	}
	i.Pool = prefix
	i.AllowedClients = []netip.Prefix{prefix}
	v := VPN{
		Gateway: prefix.Addr().Next(),
		TUN:     r.get("tun").textOr("veepvpn"),
		MTU:     uint32(r.get("mtu").numberOr(DefaultVPNMTU, minVPNMTU, maxVPNMTU)),
		Mark:    uint32(r.get("mark").numberOr(1, 1, math.MaxUint32)),
		Table:   uint32(r.get("table").numberOr(100, 1, maxVPNTable)),
		Pref:    uint32(r.get("pref").numberOr(100, 0, maxVPNPref)),
		Port:    uint16(r.get("tproxy_port").numberOr(15001, 1, 65535)),
	}
	if !ValidTUNName(v.TUN) {
		r.get("tun").fail("invalid TUN interface name")
	}
	if field := r.get("public_ip"); field.present() {
		public, err := netip.ParseAddr(field.text())
		if err != nil || public.Zone() != "" || public.Unmap().IsUnspecified() {
			field.fail("expected a concrete IP address")
		}
		v.PublicIP = public
	}
	ports.add(listen, "udp", i.Listen, 500)
	ports.add(listen, "udp", i.Listen, 4500)
	ports.add(pool, "tcp", v.Gateway.String(), 53)
	ports.add(pool, "udp", v.Gateway.String(), 53)
	ports.add(r.get("tproxy_port"), "tcp", "", v.Port)

	stats := r.get("stats").only("enabled", "host")
	host := stats.get("host")
	enabled := stats.get("enabled").boolOr(false)
	if host.present() || enabled {
		name := domain(host.textOr("stats." + provider.Domain))
		if name == "" {
			host.fail("invalid statistics host")
		}
		if enabled {
			v.StatsHost = name
			ports.add(stats.get("enabled"), "tcp", v.Gateway.String(), 443)
		}
	}
	i.VPN = v
}
