package config

import (
	"net/netip"
	"path/filepath"
	"time"
)

// Plan contains only validated settings. Consumers must treat it as read-only.
type Plan struct {
	Providers                                     map[string]Provider
	Ingresses                                     map[string]Ingress
	Upstreams                                     map[string]Upstream
	Resolvers                                     map[string]Resolver
	Access                                        Access
	Routing                                       Routing
	StateDir, ControlSocket, PKIDir, HealthListen string
	PKIDirExplicit                                bool
	UIAllowedHosts                                []string
	AccessLog                                     bool
}

type Provider struct {
	Name, Type, Organization, Domain string
	Admins                           []string
	Groups                           map[string][]string
}

type Ingress struct {
	Name, Type, Listen, ID, Authentication, DNSUpstream string
	Critical                                            bool
	Pool                                                netip.Prefix
	VPN                                                 VPN
	AllowedClients, DeniedDestinations                  []netip.Prefix
	Records                                             map[string][]netip.Addr
}

type VPN struct {
	TUN, StatsHost    string
	MTU               uint32
	Mark, Table, Pref uint32
	Port              uint16
	Gateway, PublicIP netip.Addr
}

type Resolver struct {
	Name, Type, URL string
	// Servers contains numeric endpoints. DoH keeps URL for HTTP and TLS.
	Servers          []string
	TTL, NegativeTTL time.Duration
}

type Upstream struct {
	Name, Transport, Resolver, HashKey, KeyDir, HealthURL, IPFamily string
	KeyDirExplicit                                                  bool
	Servers                                                         []Server
	MaxClientTunnels, MaxAttempts                                   int
	Timeout, HealthInterval, HealthTimeout                          time.Duration
}

type Server struct {
	ID, Address, User                                                     string
	Transports, MaxClientTunnels, MaxPendingOpens, MaxPendingServiceOpens int
}

type Match struct {
	Ingress, Protocol, User, Group, Domain string
	Source, Destination                    netip.Prefix
	PortFrom, PortTo                       uint16
}

type AccessRule struct {
	Match  Match
	Action string
}

type RouteRule struct {
	Match    Match
	Upstream string
}

type Access struct {
	Rules   []AccessRule
	Default string
}

type Routing struct {
	Rules   []RouteRule
	Default string
}

// Relative paths belong to the declaring file, including in an include tree.
func (r raw) pathOr(fallback string) string {
	path := r.textOr(fallback)
	if filepath.IsAbs(path) {
		return filepath.Clean(path)
	}
	file, _ := r.doc.Origin(r.at)
	absolute, err := filepath.Abs(filepath.Join(filepath.Dir(file), path))
	if err != nil {
		r.fail("cannot resolve relative path: %v", err)
	}
	return absolute
}

// Load reads YAML and resolves references without touching network or key material.
func Load(path string) (Plan, error) {
	doc, err := Read(path)
	if err != nil {
		return Plan{}, err
	}
	d := &decoder{doc: doc}
	root := raw{d, doc.Root, doc.Root, "config"}
	root.only("storage", "pki", "control", "health", "ui", "logging", "authentication", "ingresses", "resolvers", "upstreams", "access", "routing")

	pki := root.get("pki").only("directory").get("directory")
	health := root.get("health").only("listen").get("listen")
	p := Plan{
		StateDir:       root.get("storage").only("directory").get("directory").pathOr("/var/lib/ssh-gate"),
		ControlSocket:  root.get("control").only("socket").get("socket").pathOr("/run/ssh-gate/control.sock"),
		PKIDir:         pki.pathOr("/etc/ssh-gate/pki"),
		PKIDirExplicit: pki.present(),
		HealthListen:   health.textOr("127.0.0.1:9090"),
		AccessLog:      root.get("logging").only("access").get("access").boolOr(false),
		Providers:      make(map[string]Provider),
		Resolvers:      make(map[string]Resolver),
		Upstreams:      make(map[string]Upstream),
		Ingresses:      make(map[string]Ingress),
	}
	for _, item := range root.get("ui").only("allowed_hosts").get("allowed_hosts").list() {
		host := item.text()
		if !validHost(host) {
			item.fail("expected a host name or IP without a port")
		}
		p.UIAllowedHosts = append(p.UIAllowedHosts, host)
	}

	// Resolve in dependency order, independent of file or declaration order.
	for name, entry := range root.get("authentication").entries {
		p.Providers[name] = readProvider(name, entry)
	}
	for name, entry := range root.get("resolvers").entries {
		p.Resolvers[name] = readResolver(name, entry)
	}
	for name, entry := range root.get("upstreams").entries {
		p.Upstreams[name] = p.readUpstream(name, entry)
	}
	p.readIngresses(root.get("ingresses"), health)
	p.readAccess(root.get("access"))
	p.readRouting(root.get("routing"))
	if d.err != nil {
		return Plan{}, d.err
	}
	return p, nil
}
