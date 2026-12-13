package config

import (
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func planFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	path := filepath.Join(dir, name)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestSSHMaterials(t *testing.T) {
	for _, file := range []string{"ssh_key", "ssh_key.pub", "ssh_known_hosts.west"} {
		t.Run(file, func(t *testing.T) {
			dir := t.TempDir()
			p := Plan{Upstreams: map[string]Upstream{"west": {Transport: "ssh", KeyDir: dir}}}
			if err := CheckMaterials(p); err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(dir, file)
			if err := os.Mkdir(path, 0700); err != nil {
				t.Fatal(err)
			}
			if err := CheckMaterials(p); err == nil || !strings.Contains(err.Error(), path) {
				t.Fatalf("expected error for %s, got %v", file, err)
			}
		})
	}
}

func TestPlan(t *testing.T) {
	const file = "testdata/full.yaml"
	plan, err := Load(file)
	if err != nil {
		t.Fatal(err)
	}
	v := plan.Ingresses["employees"].VPN
	if v.Gateway.String() != "10.77.0.1" || v.Port != 15001 || plan.Ingresses["employees"].Critical {
		t.Fatal(v)
	}
	if v.TUN != "veepvpn" || v.MTU != 1360 || v.Mark != 1 || v.Table != 100 || v.Pref != 100 || v.StatsHost != "" || v.PublicIP.IsValid() {
		t.Errorf("VPN defaults: %+v", v)
	}
	if !plan.Ingresses["workstation"].Critical || plan.Ingresses["employees"].DNSUpstream != "europe" ||
		plan.Providers["company"].Name != "company" || plan.Access.Default != "deny" || len(plan.Access.Rules) != 2 ||
		plan.Routing.Default != "europe" || len(plan.Routing.Rules) != 1 || plan.Routing.Rules[0].Upstream != "direct" {
		t.Errorf("dependencies: %+v", plan)
	}
	if plan.StateDir != "/var/lib/ssh-gate" || plan.ControlSocket != "/run/ssh-gate/control.sock" ||
		plan.PKIDir != "/etc/ssh-gate/pki" || plan.PKIDirExplicit || plan.HealthListen != "127.0.0.1:9090" || plan.AccessLog {
		t.Errorf("control defaults: %+v", plan)
	}
	if u := plan.Upstreams["direct"]; u.IPFamily != "both" || u.MaxClientTunnels != 0 || u.MaxAttempts != 3 || u.Timeout != 30*time.Second {
		t.Errorf("direct defaults: %+v", u)
	}
	if r := plan.Resolvers["remote"]; r.TTL != 30*time.Second || r.NegativeTTL != 10*time.Second {
		t.Errorf("DNS defaults: %+v", r)
	}
	u := plan.Upstreams["europe"]
	if u.HashKey != "client_ip_destination" || u.KeyDir != "/var/lib/ssh-gate/ssh/europe" || u.KeyDirExplicit ||
		u.HealthURL != "https://127.0.0.1:8443" || u.HealthInterval != 10*time.Second || u.HealthTimeout != 5*time.Second ||
		u.MaxAttempts != 3 || u.Timeout != 30*time.Second || len(u.Servers) != 1 {
		t.Fatalf("SSH: %+v", u)
	}
	if s := u.Servers[0]; s.MaxClientTunnels != 4096 || s.MaxPendingOpens != 256 || s.MaxPendingServiceOpens != 256 {
		t.Errorf("server defaults: %+v", s)
	}

	data, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	full := string(data)
	t.Run("paths follow declaring file across working directories", func(t *testing.T) {
		root := t.TempDir()
		sub := filepath.Join(root, "d")
		if err := os.Mkdir(sub, 0700); err != nil {
			t.Fatal(err)
		}
		planFile(t, sub, "paths.yaml", `storage: {directory: state}
pki: {directory: ../certs}
upstreams:
  asia:
    transport: ssh
    resolver: remote
    key_dir: keys
    health_url: https://127.0.0.1:8443
    servers: [{id: exit-1, address: 192.0.2.2:22, user: tunnel}]
`)
		planFile(t, root, "root.yaml", "include: d/paths.yaml\ncontrol: {socket: run/control.sock}\n"+full)
		for _, path := range []string{"root.yaml", "../root.yaml"} {
			if path == "root.yaml" {
				t.Chdir(root)
			} else {
				t.Chdir(sub)
			}
			p, err := Load(path)
			if err != nil {
				t.Fatal(err)
			}
			if p.StateDir != filepath.Join(sub, "state") || p.PKIDir != filepath.Join(root, "certs") ||
				p.ControlSocket != filepath.Join(root, "run/control.sock") || !p.PKIDirExplicit ||
				p.Upstreams["asia"].KeyDir != filepath.Join(sub, "keys") || !p.Upstreams["asia"].KeyDirExplicit ||
				p.Upstreams["europe"].KeyDir != filepath.Join(sub, "state/ssh/europe") || p.Upstreams["europe"].KeyDirExplicit {
				t.Errorf("loading %q: state=%q pki=%q socket=%q keys=%q/%q", path, p.StateDir, p.PKIDir, p.ControlSocket,
					p.Upstreams["asia"].KeyDir, p.Upstreams["europe"].KeyDir)
			}
		}
	})
	for _, tc := range []struct {
		name, url, servers string
		want               []string
	}{
		{"named endpoint", "https://DNS.Example:8443/dns-query", "[127.0.0.1, '127.0.0.2:9443', '::1']", []string{"127.0.0.1:8443", "127.0.0.2:9443", "[::1]:8443"}},
		{"default port", "https://dns.example/dns-query", "[127.0.0.1]", []string{"127.0.0.1:443"}},
		{"IPv4 endpoint", "https://127.0.0.1/dns-query", "", []string{"127.0.0.1:443"}},
		{"IPv6 endpoint", "https://[::1]:8443/dns-query", "", []string{"[::1]:8443"}},
	} {
		t.Run("DoH "+tc.name, func(t *testing.T) {
			web := "resolvers:\n  web:\n    type: doh\n    url: " + tc.url
			if tc.servers != "" {
				web += "\n    servers: " + tc.servers
			}
			p, err := Load(planFile(t, t.TempDir(), "web.yaml", strings.Replace(full, "resolvers:", web, 1)))
			if err != nil {
				t.Fatal(err)
			}
			if r := p.Resolvers["web"]; r.URL != tc.url || !slices.Equal(r.Servers, tc.want) {
				t.Fatalf("DoH resolver: %+v", r)
			}
		})
	}
	t.Run("distinct loopback listeners and quoted decimal port", func(t *testing.T) {
		body := strings.NewReplacer(
			"127.0.0.1:1080", "[::1]:9090",
			"ingress: workstation}", "ingress: workstation, port: '0100'}",
		).Replace(full)
		p, err := Load(planFile(t, t.TempDir(), "local.yaml", body))
		if err != nil {
			t.Fatal(err)
		}
		if m := p.Access.Rules[0].Match; m.PortFrom != 100 || m.PortTo != 100 {
			t.Fatalf("quoted port: %+v", m)
		}
	})
	t.Run("direct only", func(t *testing.T) {
		p, err := Load(planFile(t, t.TempDir(), "local.yaml", `ingresses:
  web: {type: http, listen: "127.0.0.1:8080"}
upstreams:
  lan: {transport: direct, resolver: local, max_client_tunnels: 0, ip_family: ipv6}
resolvers:
  local: {type: system}
access:
  rules: [{match: {protocol: http, domain: Example.org.}, action: allow}]
  default: deny
routing: {default: lan}
`))
		if err != nil {
			t.Fatal(err)
		}
		if p.Upstreams["lan"].IPFamily != "ipv6" || p.Access.Rules[0].Match.Domain != "example.org" {
			t.Fatal(p)
		}
	})
	t.Run("VPN MTU", func(t *testing.T) {
		for _, mtu := range []uint32{1280, 1400, 1500} {
			body := strings.Replace(full, "critical: false", fmt.Sprintf("mtu: %d", mtu), 1)
			plan, err := Load(planFile(t, t.TempDir(), "vpn.yaml", body))
			if err != nil {
				t.Fatal(err)
			}
			if got := plan.Ingresses["employees"].VPN.MTU; got != mtu {
				t.Fatalf("MTU = %d, want %d", got, mtu)
			}
		}
	})
	t.Run("disabled stats do not claim HTTPS", func(t *testing.T) {
		body := strings.Replace(full, "critical: false", `stats: {enabled: false, host: web.example.org}
  web: {type: http, listen: "10.77.0.1:443"}`, 1)
		p, err := Load(planFile(t, t.TempDir(), "disabled.yaml", body))
		if err != nil || p.Ingresses["employees"].VPN.StatsHost != "" {
			t.Fatal(p.Ingresses, err)
		}
	})
	t.Run("forward references and overrides", func(t *testing.T) {
		dir := t.TempDir()
		planFile(t, dir, "rules.yaml", `access:
  rules:
    - match: {ingress: employees, user: company/alice, group: company/dev, port: 80-443, source: 10.77.0.0/24}
      action: allow
routing:
  rules:
    - match: {ingress: employees, domain: example.org, destination: 192.0.2.0/24, port: 443}
      upstream: direct
`)
		body := strings.NewReplacer(
			"domain: vpn.example.org", "domain: vpn.example.org\n    admins: [alice]\n    groups: {alice: [dev]}",
			"critical: false", "critical: false\n    stats: {enabled: true}\n    mark: 2\n    table: 101\n    pref: 200\n    public_ip: 192.0.2.1\n    tproxy_port: 15002",
			"transports: 4", "max_pending_service_opens: 32",
			"transport: ssh", "transport: ssh\n    key_dir: /var/lib/ssh-gate/ssh/europe",
		).Replace(full)
		plan, err := Load(planFile(t, dir, "root.yaml", "include: [rules.yaml]\n"+body+`
storage: {directory: /data}
pki: {directory: /etc/ssh-gate/pki}
control: {socket: /run/control.sock}
logging: {access: true}
ui: {allowed_hosts: [example.org]}
health: {listen: 127.0.0.1:9100}
`))
		if err != nil {
			t.Fatal(err)
		}
		m := plan.Access.Rules[0].Match
		if m.PortFrom != 80 || m.PortTo != 443 || m.Source.String() != "10.77.0.0/24" || m.User != "company/alice" ||
			m.Group != "company/dev" || !slices.Equal(plan.Providers["company"].Groups["alice"], []string{"dev"}) {
			t.Errorf("access: %+v", m)
		}
		m = plan.Routing.Rules[0].Match
		if m.PortFrom != 443 || m.PortTo != 443 || m.Destination.String() != "192.0.2.0/24" {
			t.Errorf("routing: %+v", m)
		}
		v := plan.Ingresses["employees"].VPN
		if v.Mark != 2 || v.Table != 101 || v.Pref != 200 || v.Port != 15002 || v.PublicIP.String() != "192.0.2.1" || v.StatsHost != "stats.vpn.example.org" {
			t.Errorf("VPN: %+v", v)
		}
		u := plan.Upstreams["europe"]
		if !plan.PKIDirExplicit || !u.KeyDirExplicit || u.Servers[0].Transports != 4 || u.Servers[0].MaxPendingServiceOpens != 32 ||
			!plan.AccessLog || plan.HealthListen != "127.0.0.1:9100" || plan.ControlSocket != "/run/control.sock" || plan.StateDir != "/data" ||
			!slices.Equal(plan.UIAllowedHosts, []string{"example.org"}) {
			t.Errorf("explicit settings: %+v", plan)
		}
	})
	t.Run("standalone listeners and independent server IDs", func(t *testing.T) {
		body := strings.Replace(full, "ingresses:", `  asia:
    transport: ssh
    resolver: remote
    health_url: https://127.0.0.1:8443
    servers: [{id: exit-1, address: 192.0.2.2:22, user: tunnel}]
ingresses:
  relay:
    type: dns
    listen: 10.78.0.1:53
    dns_upstream: asia
    allowed_clients: [10.78.0.0/24]
    records: {Test.Example.: [10.78.0.2]}
  tproxy:
    type: transparent
    listen: 0.0.0.0:15002
    allowed_clients: [10.78.0.0/24]
    denied_destinations: [192.0.2.0/24]
  proxy:
    type: http
    listen: 192.0.2.10:500`, 1)
		p, err := Load(planFile(t, t.TempDir(), "standalone.yaml", body))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(p.Ingresses["relay"].Records["test.example"], []netip.Addr{netip.MustParseAddr("10.78.0.2")}) ||
			!slices.Equal(p.Ingresses["tproxy"].DeniedDestinations, []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}) {
			t.Fatal(p.Ingresses)
		}
	})
	t.Run("consumer location in include", func(t *testing.T) {
		dir := t.TempDir()
		planFile(t, dir, "rules.yaml", "routing:\n  rules:\n    - match: {ingress: workstation}\n      upstream: absent\n")
		_, err := Load(planFile(t, dir, "root.yaml", "include: [rules.yaml]\n"+full))
		if err == nil || !strings.Contains(err.Error(), "rules.yaml:4") {
			t.Fatalf("want location of reference: %v", err)
		}
	})
	for _, tc := range []struct{ name, old, new, field string }{
		{"unknown", "critical: false", "unlisted: secret", "unlisted"},
		{"unknown nested", "critical: false", "stats: {unlisted: secret}", "unlisted"},
		{"wrong type", "critical: false", "critical: null", "critical"},
		{"provider path", "  company:", "  ..:", ".."},
		{"group path", "  europe:", "  ../europe:", "../europe"},
		{"two VPNs", "critical: false", "critical: false\n  another: {type: ikev2}", "another"},
		{"vpn authentication", "authentication: company", "authentication: absent", "authentication"},
		{"proxy authentication", "type: socks5", "type: socks5\n    authentication: company", "authentication"},
		{"direct relay", "dns_upstream: europe", "dns_upstream: direct", "dns_upstream"},
		{"missing relay", "dns_upstream: europe", "dns_upstream: absent", "dns_upstream"},
		{"empty DNS", `servers: ["1.1.1.1:53"]`, "servers: []", "servers"},
		{"named DNS", "1.1.1.1:53", "localhost:53", "servers"},
		{"DoH relay", "type: tcp\n    servers: [\"1.1.1.1:53\"]", "type: doh\n    url: https://127.0.0.1:8443/dns-query", "dns_upstream"},
		{"DoH without addresses", "resolvers:", "resolvers:\n  web: {type: doh, url: 'https://dns.example/dns-query'}", "servers"},
		{"DoH named server", "resolvers:", "resolvers:\n  web: {type: doh, url: 'https://dns.example/dns-query', servers: [other.example]}", "servers"},
		{"DoH empty addresses", "resolvers:", "resolvers:\n  web: {type: doh, url: 'https://dns.example/dns-query', servers: []}", "servers"},
		{"DoH wildcard", "resolvers:", "resolvers:\n  web: {type: doh, url: 'https://0.0.0.0/dns-query'}", "url"},
		{"DoH zero port", "resolvers:", "resolvers:\n  web: {type: doh, url: 'https://dns.example/dns-query', servers: ['127.0.0.1:0']}", "servers"},
		{"zero TTL", "type: tcp", "type: tcp\n    ttl: 0s", "ttl"},
		{"empty SSH", "servers:\n      - id: exit-1\n        address: exit.example.org:22\n        user: tunnel\n        transports: 4", "servers: []", "servers"},
		{"SSH system resolver", "resolver: remote", "resolver: local", "resolver"},
		{"direct TCP resolver", "resolver: local", "resolver: remote", "resolver"},
		{"unknown resolver", "resolver: remote", "resolver: absent", "resolver"},
		{"duplicate ID", "transports: 4", "transports: 4\n      - {id: exit-1, address: 127.0.0.1:22, user: test}", "id"},
		{"invalid ID", "id: exit-1", "id: 'bad#id'", "id"},
		{"zero transports", "transports: 4", "transports: 0", "transports"},
		{"zero server limit", "transports: 4", "max_pending_opens: 0", "max_pending_opens"},
		{"bad SSH address", "exit.example.org:22", "exit.example.org:0", "address"},
		{"bad attempts", "transport: ssh", "transport: ssh\n    max_attempts: 4", "max_attempts"},
		{"long timeout", "transport: ssh", "transport: ssh\n    timeout: 10m", "timeout"},
		{"plain health URL", "https://127.0.0.1:8443", "http://127.0.0.1:8443", "health_url"},
		{"bad group", "upstream: direct", "upstream: missing", "upstream"},
		{"bad ingress", "ingress: workstation", "ingress: missing", "ingress"},
		{"bad user", "ingress: employees", "user: alice", "user"},
		{"unknown group", "ingress: employees", "group: company/missing", "group"},
		{"missing access default", "default: deny", "", "default"},
		{"missing route default", "default: europe", "", "default"},
		{"invalid action", "action: allow", "action: permit", "action"},
		{"invalid protocol", "ingress: workstation", "protocol: unknown", "protocol"},
		{"inverted range", "ingress: workstation", "port: 443-80", "port"},
		{"large port", "ingress: workstation", "port: 65536", "port"},
		{"zero port", "ingress: workstation", "port: 0", "port"},
		{"ambiguous port", "ingress: workstation", "port: 0100", "port"},
		{"ambiguous mark", "critical: false", "mark: 0100", "mark"},
		{"domain access on VPN", "ingress: employees", "ingress: employees, domain: example.org", "domain"},
		{"domain access on transparent", "ingress: employees", "protocol: transparent, domain: example.org", "domain"},
		{"domain access for VPN identity", "ingress: employees", "user: company/alice, domain: example.org", "domain"},
		{"invalid stats record", "critical: false", "stats: {enabled: true}\n    records: {stats.vpn.example.org: [10.77.0.2]}", "records"},
		{"record outside pool", "critical: false", "records: {host.example.org: [10.78.0.1]}", "records"},
		{"bad public IP", "critical: false", "public_ip: 0.0.0.0", "public_ip"},
		{"pool host bits", "10.77.0.0/24", "10.77.0.1/24", "pool"},
		{"small pool", "10.77.0.0/24", "10.77.0.0/31", "pool"},
		{"invalid tun", "critical: false", "tun: bad@name", "tun"},
		{"small MTU", "critical: false", "mtu: 1279", "mtu"},
		{"large MTU", "critical: false", "mtu: 1501", "mtu"},
		{"zero MTU", "critical: false", "mtu: 0", "mtu"},
		{"quoted MTU", "critical: false", "mtu: '1360'", "mtu"},
		{"MTU outside VPN", "type: socks5", "type: socks5\n    mtu: 1360", "mtu"},
		{"zero mark", "critical: false", "mark: 0", "mark"},
		{"reserved table", "critical: false", "table: 253", "table"},
		{"pref too late", "critical: false", "pref: 32766", "pref"},
		{"invalid tproxy", "critical: false", "tproxy_port: 0", "tproxy_port"},
		{"monitor port", "127.0.0.1:1080", "0.0.0.0:9090", "9090"},
		{"mapped monitor port", "127.0.0.1:1080", "[::ffff:127.0.0.1]:9090", "9090"},
		{"localhost monitor port", "127.0.0.1:1080", "localhost:9090", "9090"},
		{"localhost IPv6 port", "critical: false", "critical: false\n  a: {type: http, listen: 'LOCALHOST.:8080'}\n  b: {type: http, listen: '[::1]:8080'}", "8080"},
		{"same DNS name", "critical: false", "critical: false\n  a: {type: http, listen: 'Web.Example.:8080'}\n  b: {type: http, listen: 'web.example:8080'}", "8080"},
		{"TPROXY port", "127.0.0.1:1080", "127.0.0.1:15001", "15001"},
		{"DNS port", "127.0.0.1:1080", "0.0.0.0:53", "53"},
		{"stats port", "critical: false", "stats: {enabled: true}\n  web: {type: http, listen: '10.77.0.1:443'}", "443"},
		{"UDP IKE port", "critical: false", "critical: false\n  relay: {type: dns, listen: '192.0.2.10:4500', allowed_clients: [10.78.0.0/24], dns_upstream: europe}", "4500"},
		{"open DNS", "critical: false", "critical: false\n  relay: {type: dns, listen: '10.78.0.1:53', allowed_clients: [0.0.0.0/0], dns_upstream: europe}", "allowed_clients"},
		{"multicast DNS", "critical: false", "critical: false\n  relay: {type: dns, listen: '224.0.0.1:53', allowed_clients: [10.78.0.0/24], dns_upstream: europe}", "listen"},
		{"missing restriction", "critical: false", "critical: false\n  relay: {type: transparent, listen: '0.0.0.0:15002'}", "allowed_clients"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.Replace(full, tc.old, tc.new, 1)
			if body == full {
				t.Fatal("missing test input")
			}
			_, err := Load(planFile(t, t.TempDir(), "bad.yaml", body))
			if err == nil || !strings.Contains(err.Error(), tc.field) || strings.Contains(err.Error(), "secret") {
				t.Fatalf("expected error mentioning %q, got %v", tc.field, err)
			}
			_, after, ok := strings.Cut(err.Error(), "bad.yaml:")
			var line int
			if _, scanErr := fmt.Sscanf(after, "%d", &line); !ok || scanErr != nil || line < 1 {
				t.Fatalf("missing source location: %v", err)
			}
		})
	}
}
