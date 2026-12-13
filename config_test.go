package main

import (
	"context"
	"errors"
	"flag"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"
)

// TestBadConfigExitStatus: a config file the operator must fix cannot be
// restarted around. Logging is not up yet at that point, so the exit status is
// set by hand; the child re-runs main the way the SIGTERM test does.
func TestBadConfigExitStatus(t *testing.T) {
	if os.Getenv("SSH_GATE_TEST_BADCONFIG") == "1" {
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		os.Args = []string{os.Args[0], "--config", os.Getenv("SSH_GATE_TEST_CONFIG")}
		main()
		return
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte("typo_key: 1\n"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestBadConfigExitStatus$")
	cmd.Env = append(os.Environ(), "SSH_GATE_TEST_BADCONFIG=1", "SSH_GATE_TEST_CONFIG="+path)
	out, err := cmd.CombinedOutput()

	var exit *exec.ExitError
	if !errors.As(err, &exit) {
		t.Fatalf("err = %v, want a non-zero exit; output: %s", err, out)
	}
	if exit.ExitCode() != exitConfig {
		t.Fatalf("exit = %d, want %d; output: %s", exit.ExitCode(), exitConfig, out)
	}
	if !strings.Contains(string(out), "load config") {
		t.Fatalf("output = %q, want the config error", out)
	}
}

const policyRuleNetworkConfig = `IFACE=veepvpn
POOL=10.77.0.0/24
DNS=10.77.0.1
PORT=15001
MARK=0x2
TABLE=101
PREF=200
`

const policyRuleProxyYAML = "proxy:\n  http:\n    listen: [\"127.0.0.1:3128\"]\n"

const policyRuleTransparentYAML = "proxy:\n  transparent:\n    listen: [\"0.0.0.0:15001\"]\n    allowed_clients: [\"10.77.0.0/24\"]\n"

func TestPolicyRuleConfigStartupValues(t *testing.T) {
	_, err := loadStartupConfig(writeConfig(t, policyRuleTransparentYAML), writeConfig(t, policyRuleNetworkConfig))
	if err == nil || !strings.Contains(err.Error(), "separate VPN network config") {
		t.Fatalf("got %v, want unsupported separate network config", err)
	}
}

func TestPolicyRuleDisabledWithoutFlag(t *testing.T) {
	for _, tc := range []struct{ name, body string }{
		{"standard proxy", policyRuleProxyYAML},
		{"manually configured transparent proxy", policyRuleTransparentYAML},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadStartupConfig(writeConfig(t, tc.body), "")
			if err != nil {
				t.Fatal(err)
			}
			checkPolicyRuleStartup(t, tc.body, "", "create data dir")
		})
	}
}

func TestPolicyRuleConfigStartup(t *testing.T) {
	if os.Getenv("SSH_GATE_TEST_POLICY_STARTUP") == "1" {
		os.Args = append([]string{os.Args[0]}, flag.Args()...)
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		main()
		return
	}
	path := writeConfig(t, policyRuleNetworkConfig)
	for _, body := range []string{policyRuleProxyYAML, policyRuleTransparentYAML} {
		checkPolicyRuleStartup(t, body, path, "separate VPN network config")
	}
}

func checkPolicyRuleStartup(t *testing.T, body, vpnConfig, want string) {
	t.Helper()
	// A file in place of the state directory stops startup before key
	// generation or listeners, even when all configuration is accepted.
	blocked := writeConfig(t, "not a directory")
	path := writeConfig(t, body+"storage:\n  directory: "+strconv.Quote(blocked)+"\n")
	args := []string{"-test.run=^TestPolicyRuleConfigStartup$", "--", "--config", path}
	if vpnConfig != "" {
		args = append(args, "--vpn-network-config", vpnConfig)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], args...)
	cmd.Env = []string{"SSH_GATE_TEST_POLICY_STARTUP=1"}
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	if !errors.As(err, &exit) || exit.ExitCode() != exitConfig || !strings.Contains(string(out), want) {
		t.Fatalf("want exit %d and %q, got %v; output: %s", exitConfig, want, err, out)
	}
}

// TestParseKeepalivePeriod covers the semantics of SSH_KEEPALIVE_PERIOD:
// valid Go durations pass through; 0/0s disable keepalive (0); empty or
// unparseable input is a hard error so the container fails loud on bad
// input (loadConfig always supplies a non-empty default).
func TestParseKeepalivePeriod(t *testing.T) {
	valid := map[string]struct {
		want    float64 // seconds, 0 = disabled
		wantErr bool
	}{
		"90s": {want: 90},
		"2m":  {want: 120},
		"1h":  {want: 3600},
		"0s":  {want: 0},
		"0":   {want: 0},
		"":    {wantErr: true},
		"abc": {wantErr: true},
		"10x": {wantErr: true},
	}

	for raw, want := range valid {
		got, err := parseKeepalivePeriod(raw)
		if want.wantErr {
			if err == nil {
				t.Errorf("parseKeepalivePeriod(%q): expected error, got nil", raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseKeepalivePeriod(%q): unexpected error: %v", raw, err)
			continue
		}
		if got.Seconds() != want.want {
			t.Errorf("parseKeepalivePeriod(%q) = %v, want %v seconds", raw, got, want.want)
		}
	}
}

// TestParseKeepaliveInterval covers the semantics of SSH_KEEPALIVE_INTERVAL:
// durations become whole seconds for TCP_KEEPINTVL, sub-second values round
// up to 1 s; 0 keeps the kernel default (0); empty, negative or unparseable
// input are hard errors.
func TestParseKeepaliveInterval(t *testing.T) {
	valid := map[string]struct {
		want    int
		wantErr bool
	}{
		"1s":     {want: 1},
		"10s":    {want: 10},
		"90s":    {want: 90},
		"1m":     {want: 60},
		"1500ms": {want: 1},
		"0s":     {want: 0},
		"":       {wantErr: true},
		"-1s":    {wantErr: true},
		"abc":    {wantErr: true},
	}
	for raw, want := range valid {
		got, err := parseKeepaliveInterval(raw)
		if want.wantErr {
			if err == nil {
				t.Errorf("parseKeepaliveInterval(%q): expected error, got nil", raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseKeepaliveInterval(%q): unexpected error: %v", raw, err)
			continue
		}
		if got != want.want {
			t.Errorf("parseKeepaliveInterval(%q) = %d, want %d", raw, got, want.want)
		}
	}
}

// TestParseKeepaliveProbes covers the semantics of SSH_KEEPALIVE_PROBES:
// non-negative integers pass through; 0 keeps the kernel default (0); empty,
// negative or non-integer input are hard errors.
func TestParseKeepaliveProbes(t *testing.T) {
	valid := map[string]struct {
		want    int
		wantErr bool
	}{
		"5":   {want: 5},
		"9":   {want: 9},
		"0":   {want: 0},
		"":    {wantErr: true},
		"-1":  {wantErr: true},
		"abc": {wantErr: true},
	}
	for raw, want := range valid {
		got, err := parseKeepaliveProbes(raw)
		if want.wantErr {
			if err == nil {
				t.Errorf("parseKeepaliveProbes(%q): expected error, got nil", raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseKeepaliveProbes(%q): unexpected error: %v", raw, err)
			continue
		}
		if got != want.want {
			t.Errorf("parseKeepaliveProbes(%q) = %d, want %d", raw, got, want.want)
		}
	}
}

// TestParseDialTimeout covers the semantics of SSH_DIAL_TIMEOUT: valid Go
// durations pass through; zero/negative/unparseable values are hard errors
// because an unbounded destination dial can hang forever on a blackholed host.
func TestParseDialTimeout(t *testing.T) {
	valid := map[string]struct {
		want    float64 // seconds
		wantErr bool
	}{
		"30s": {want: 30},
		"2m":  {want: 120},
		"1ms": {want: 0.001},
		"0s":  {wantErr: true},
		"0":   {wantErr: true},
		"":    {wantErr: true},
		"-5s": {wantErr: true},
		"abc": {wantErr: true},
	}

	for raw, want := range valid {
		got, err := parseDialTimeout(raw)
		if want.wantErr {
			if err == nil {
				t.Errorf("parseDialTimeout(%q): expected error, got nil", raw)
			}
			continue
		}
		if err != nil {
			t.Errorf("parseDialTimeout(%q): unexpected error: %v", raw, err)
			continue
		}
		if got.Seconds() != want.want {
			t.Errorf("parseDialTimeout(%q) = %v, want %v seconds", raw, got, want.want)
		}
	}
}

func TestConfigureDNS(t *testing.T) {
	rules, err := NewRuleEngine(nil)
	if err != nil {
		t.Fatalf("NewRuleEngine: %v", err)
	}
	cfg := config{tunnelDNS: []string{"1.1.1.1:53", "9.9.9.9:5353"}}
	configureDNS(rules, cfg, testDialer{})
	if mode := rules.DNSStatus().Mode; mode != "servers" {
		t.Fatalf("mode = %s, want servers", mode)
	}
	if len(rules.dns.tunnel) != 2 || rules.dns.tunnel[0].name != "1.1.1.1" || rules.dns.tunnel[1].name != "9.9.9.9:5353" {
		t.Fatalf("tunnel = %+v", rules.dns.tunnel)
	}

	rules, err = NewRuleEngine(nil)
	if err != nil {
		t.Fatalf("NewRuleEngine: %v", err)
	}
	configureDNS(rules, config{dohHost: "dns.google"}, testDialer{})
	if mode := rules.DNSStatus().Mode; mode != "doh" {
		t.Fatalf("mode = %s, want doh", mode)
	}
	if len(rules.dns.tunnel) != 1 || rules.dns.tunnel[0].name != "dns.google" {
		t.Fatalf("tunnel = %+v", rules.dns.tunnel)
	}
}

func TestDNSCacheTTLConfig(t *testing.T) {
	base := `proxy:
  socks5:
    listen: [":1080"]
`
	for _, tc := range []struct {
		name string
		body string
		want time.Duration
		bad  bool
	}{
		{name: "default", body: base, want: 30 * time.Second},
		{name: "configured", body: base + "dns:\n  cache:\n    positive: 2m\n    negative: 15s\n", want: 2 * time.Minute},
		{name: "zero rejected", body: base + "dns:\n  cache:\n    positive: 0s\n", bad: true},
		{name: "invalid rejected", body: base + "dns:\n  cache:\n    positive: soon\n", bad: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigFile(writeConfig(t, tc.body))
			if tc.bad {
				if err == nil {
					t.Fatal("loadConfigFile succeeded, want error")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if cfg.dnsCacheTTL != tc.want {
				t.Fatalf("dnsCacheTTL = %v, want %v", cfg.dnsCacheTTL, tc.want)
			}
			if tc.name == "configured" && cfg.dnsNegativeTTL != 15*time.Second {
				t.Fatalf("dnsNegativeTTL = %v, want 15s", cfg.dnsNegativeTTL)
			}
		})
	}
}

func TestParseHostList(t *testing.T) {
	got, err := parseHostList("UI_ALLOWED_HOSTS", " gate.lan, 192.168.1.5 ,,fe80::1")
	if err != nil {
		t.Fatalf("parseHostList: %v", err)
	}
	if len(got) != 3 || got[0] != "gate.lan" || got[1] != "192.168.1.5" || got[2] != "fe80::1" {
		t.Fatalf("parseHostList = %v", got)
	}
	for _, bad := range []string{"gate.lan:9090", "[::1]", "http://gate.lan", "a b"} {
		if _, err := parseHostList("UI_ALLOWED_HOSTS", bad); err == nil {
			t.Errorf("parseHostList(%q): expected error", bad)
		}
	}
	if got, err := parseHostList("UI_ALLOWED_HOSTS", ""); err != nil || len(got) != 0 {
		t.Fatalf("parseHostList(\"\") = %v, %v; want empty", got, err)
	}
}

// TestLoadConfigDoHEndpointShape: the DoH client builds
// https://<host>/dns-query itself, so a value that carries a scheme, a path or
// a space names a nonsense host. It would start fine and only break on the
// first tunnel lookup, so startup has to refuse it.
func TestLoadConfigDoHEndpointShape(t *testing.T) {
	config := func(host string) string {
		return "proxy:\n  socks5:\n    listen: [\":1080\"]\ndns:\n  tunnel:\n    doh_host: \"" + host + "\"\n"
	}
	for _, host := range []string{"dns.google", "dns.example:8443", "192.0.2.1", "[2001:db8::1]:443"} {
		if _, err := loadConfigFile(writeConfig(t, config(host))); err != nil {
			t.Errorf("doh_host %q rejected: %v", host, err)
		}
	}
	for _, host := range []string{"https://dns.google", "dns.google/dns-query", "dns google", "dns.google:notaport", "dns.google:0", ":443"} {
		if _, err := loadConfigFile(writeConfig(t, config(host))); err == nil {
			t.Errorf("doh_host %q accepted", host)
		}
	}
}

func writeConfig(t *testing.T, body string) string {
	t.Helper()
	path := t.TempDir() + "/config.yaml"
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestLoadConfigRejectsServerIDsThatBreakKnownHostsFormat(t *testing.T) {
	for _, id := range []string{"edge a", "edge\na", "#edge"} {
		body := "ssh:\n  servers:\n    - id: \"" + id + "\"\n      host: ssh.example.test\n      user: tunnel\n"
		if _, err := loadConfigFile(writeConfig(t, body)); err == nil {
			t.Errorf("server id %q accepted", id)
		}
	}
}

func TestShippedYAMLConfigsLoad(t *testing.T) {
	for _, path := range []string{"config.example.yaml", "debian/ssh-gate.config.yaml", "deploy/vpn/transparent/config.example.yaml"} {
		if _, err := loadConfigFile(path); err != nil {
			t.Errorf("load %s: %v", path, err)
		}
	}
}

// routing.direct.rules is a sequence in the documented form, but the e2e stand
// can only get it from Compose interpolation, which produces text. Both
// spellings must arrive as the same rules, including the comma-separated string
// DIRECT_RULES held before the config file existed. Commas belong to the string
// spelling alone: a sequence entry is one rule even when it contains one.
func TestLoadConfigRulesAcceptsSequenceAndString(t *testing.T) {
	minimal := "proxy:\n  socks5:\n    listen: [\"127.0.0.1:0\"]\nssh:\n  servers:\n    - id: edge-a\n      host: ssh.example.test\n      user: tunnel\n"
	for _, tc := range []struct {
		name, rules string
		want        []string
	}{
		{"sequence", "routing:\n  direct:\n    rules:\n      - re:\\.ru$\n      - ip:198.51.100.0/24\n", []string{`re:\.ru$`, "ip:198.51.100.0/24"}},
		{"string", "routing:\n  direct:\n    rules: re:\\.ru$, ip:198.51.100.0/24\n", []string{`re:\.ru$`, "ip:198.51.100.0/24"}},
		{"sequence with comma", "routing:\n  direct:\n    rules:\n      - \"re:host[0,3]$\"\n", []string{`re:host[0,3]$`}},
		{"empty", "routing:\n  direct:\n    rules:\n", nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigFile(writeConfig(t, minimal+tc.rules))
			if err != nil {
				t.Fatalf("config: %v", err)
			}
			if !slices.Equal(cfg.directRules, tc.want) {
				t.Errorf("directRules = %q, want %q", cfg.directRules, tc.want)
			}
			if _, err := NewRuleEngine(cfg.directRules); err != nil {
				t.Errorf("rules do not parse: %v", err)
			}
		})
	}
}

// The e2e stand keeps its gate config inline in docker-compose.e2e.yml, because
// only the Compose file can interpolate the server endpoint and the routing
// policy from .env. Compose expands those placeholders at run time, so
// standConfig expands them the same way: a typo in that block would otherwise
// surface only as a container that exits on startup.
func standConfig(t *testing.T, env map[string]string) config {
	t.Helper()
	raw, err := os.ReadFile("docker-compose.e2e.yml")
	if err != nil {
		t.Fatalf("read compose file: %v", err)
	}
	var compose struct {
		Configs map[string]struct {
			Content string `yaml:"content"`
		} `yaml:"configs"`
	}
	if err := yaml.Unmarshal(raw, &compose); err != nil {
		t.Fatalf("parse compose file: %v", err)
	}
	body := compose.Configs["gate_config"].Content
	if body == "" {
		t.Fatal("docker-compose.e2e.yml has no configs.gate_config.content")
	}
	expanded := os.Expand(body, func(expr string) string {
		// Compose writes ${NAME}, ${NAME:-default} and ${NAME:?message}. An
		// empty value takes the default too, which is how Compose treats both.
		name, arg, hasArg := strings.Cut(expr, ":")
		if v, ok := env[name]; ok {
			if v != "" || !hasArg {
				return v
			}
		}
		switch {
		case !hasArg:
			t.Errorf("config references ${%s}, which the stand does not resolve", expr)
		case strings.HasPrefix(arg, "?"):
			t.Errorf("config requires ${%s}, which the stand does not resolve", expr)
		default:
			return strings.TrimPrefix(arg, "-")
		}
		return ""
	})
	cfg, err := loadConfigFile(writeConfig(t, expanded))
	if err != nil {
		t.Fatalf("stand config: %v", err)
	}
	return cfg
}

// e2eEndpoint is the stand's own .env content as far as the test cares: the
// real values are credentials and stay out of the repository. Routing settings
// are present but empty, which is the shape of an .env that predates them.
var e2eEndpoint = map[string]string{
	"SSH_HOST":         "ssh.example.invalid",
	"SSH_PORT":         "2200",
	"SSH_USER":         "tunnel",
	"DIRECT_RULES":     "",
	"DIRECT_IP_FAMILY": "",
}

func TestE2EStandConfigLoads(t *testing.T) {
	cfg := standConfig(t, e2eEndpoint)
	if len(cfg.sshServers) != 1 {
		t.Fatalf("stand must declare exactly one SSH server, got %d", len(cfg.sshServers))
	}
	server := cfg.sshServers[0]
	if server.host != "ssh.example.invalid" || server.port != 2200 || server.user != "tunnel" {
		t.Errorf("endpoint placeholders did not reach the config: %+v", server)
	}
	if server.transports < 2 {
		t.Errorf("the stand needs two transports to show per-slot spread, got %d", server.transports)
	}
}

// The stand must route by the rules in .env, not by its own policy: a stand
// that silently drops them tests a configuration no deployment uses, and an
// empty rule list turns every destination into a tunneled one.
func TestE2EStandRoutesByEnvRules(t *testing.T) {
	rules := `re:\.ru$,re:example\.com$,ip:198.51.100.0/24`
	cfg := standConfig(t, map[string]string{
		"SSH_HOST":         "ssh.example.invalid",
		"SSH_PORT":         "2200",
		"SSH_USER":         "tunnel",
		"DIRECT_RULES":     rules,
		"DIRECT_IP_FAMILY": "ipv4",
	})
	// Compose hands the gate one comma-separated string, so the entries the
	// operator wrote have to arrive one per rule.
	if want := []string{`re:\.ru$`, `re:example\.com$`, "ip:198.51.100.0/24"}; !slices.Equal(cfg.directRules, want) {
		t.Errorf("directRules = %q, want %q from the .env value %q", cfg.directRules, want, rules)
	}
	if cfg.directIPFamily != FamilyIPv4 {
		t.Errorf("directIPFamily = %v, want ipv4 from .env", cfg.directIPFamily)
	}
	engine, err := NewRuleEngine(cfg.directRules)
	if err != nil {
		t.Fatalf("rules from .env do not parse: %v", err)
	}
	for _, tc := range []struct{ host, want string }{
		{"example.ru", `direct:re:\.ru$`},
		{"www.example.com", `direct:re:example\.com$`},
		{"198.51.100.7", `direct:ip:198.51.100.0/24`},
	} {
		if route, reason := engine.decideHost(tc.host); route != RouteDirect || reason != tc.want {
			t.Errorf("decideHost(%q) = (%s, %s), want (direct, %s)", tc.host, route, reason, tc.want)
		}
	}
	if route, reason := engine.decideHost("example.org"); route != RouteTunnel || reason != "fallback" {
		t.Errorf("decideHost(unlisted) = (%s, %s), want (tunnel, fallback)", route, reason)
	}
}

// An operator without DIRECT_RULES in .env still gets a usable stand: the
// placeholders must render no rules and the config default, not one empty rule
// or an empty ip_family.
func TestE2EStandWithoutEnvRulesStillLoads(t *testing.T) {
	cfg := standConfig(t, e2eEndpoint)
	if len(cfg.directRules) != 0 {
		t.Errorf("directRules = %q, want no rules when .env has none", cfg.directRules)
	}
	if cfg.directIPFamily != FamilyBoth {
		t.Errorf("directIPFamily = %v, want the config default both", cfg.directIPFamily)
	}
	if _, err := NewRuleEngine(cfg.directRules); err != nil {
		t.Errorf("empty rules must parse: %v", err)
	}
}

func TestLoadConfigYAMLDefaultsAndNestedProxy(t *testing.T) {
	cfg, err := loadConfigFile(writeConfig(t, `proxy:
  socks5:
    listen: ["0.0.0.0:1080"]
  http:
    listen: ["0.0.0.0:3128"]
ssh:
  servers:
    - id: edge-a
      host: ssh.example.test
      user: tunnel
`))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.proxyModes, []string{"socks5", "http"}) || cfg.sshPort != 22 || cfg.dialTimeout != 30*time.Second {
		t.Fatalf("unexpected defaults: %+v", cfg)
	}
	if !slices.Equal(cfg.socks5Addrs, []string{"0.0.0.0:1080"}) || !slices.Equal(cfg.httpAddrs, []string{"0.0.0.0:3128"}) {
		t.Fatalf("proxy listeners: %v %v", cfg.socks5Addrs, cfg.httpAddrs)
	}
}

func TestLoadConfigRejectsUnknownAndDuplicateServerID(t *testing.T) {
	for _, body := range []string{
		"proxy:\n  socks5:\n    listen: [\":1080\"]\nunknown: true\n",
		"proxy:\n  socks5:\n    listen: [\":1080\"]\nssh:\n  servers:\n    - {id: x, host: a, user: u}\n    - {id: x, host: b, user: u}\n",
	} {
		if _, err := loadConfigFile(writeConfig(t, body)); err == nil {
			t.Fatalf("accepted invalid YAML config: %s", body)
		}
	}
}

func TestLoadConfigAllowsNoSSHServers(t *testing.T) {
	cfg, err := loadConfigFile(writeConfig(t, "proxy:\n  http:\n    listen: [\":3128\"]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.sshHost != "" || !slices.Equal(cfg.proxyModes, []string{"http"}) {
		t.Fatalf("unexpected config: %+v", cfg)
	}
}

// TestLoadConfigSSHPendingServiceOpens pins the per-server service-open budget
// against the DNS relay: the relay admits 128 queries in flight and each query
// is one SSH direct-tcpip channel, so the default has to cover that burst with
// the same margin as max_pending_opens. A smaller default made one client's
// resolver burst log "SSH pending-open limit reached" on a healthy transport.
// A limit the operator sets by hand is kept as written, fail-fast unchanged.
func TestLoadConfigSSHPendingServiceOpens(t *testing.T) {
	serverOnly := `proxy:
  socks5:
    listen: ["127.0.0.1:0"]
ssh:
  servers:
    - id: edge-a
      host: ssh.example.test
      user: tunnel
`
	for _, tc := range []struct {
		name string
		body string
		want int
	}{
		{name: "default covers the DNS relay", body: serverOnly, want: 256},
		{name: "explicit smaller value is kept", body: serverOnly + "      limits:\n        max_pending_service_opens: 32\n", want: 32},
		{name: "explicit larger value is kept", body: serverOnly + "      limits:\n        max_pending_service_opens: 512\n", want: 512},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigFile(writeConfig(t, tc.body))
			if err != nil {
				t.Fatal(err)
			}
			if got := cfg.sshServers[0].maxPendingServiceOpens; got != tc.want {
				t.Errorf("maxPendingServiceOpens = %d, want %d", got, tc.want)
			}
		})
	}
}

// TestDNSRelayConfig covers the optional dns.relay block. Without it a
// configuration produces exactly the listeners it produced before; with it every
// value that would leave the entry point without a resolver, or turn it into an
// open resolver, is refused while the file is read - before a port is opened and
// with the usual EX_CONFIG status. The resolver addresses are not a second list:
// they keep coming from dns.tunnel.servers.
func TestDNSRelayConfig(t *testing.T) {
	if os.Getenv("SSH_GATE_TEST_BADRELAY") == "1" {
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		os.Args = []string{os.Args[0], "--config", os.Getenv("SSH_GATE_TEST_CONFIG")}
		main()
		return
	}

	const proxy = "proxy:\n  socks5:\n    listen: [\"127.0.0.1:0\"]\n"

	// dnsBlock keeps every dns.* key of a case in one mapping: two top-level
	// "dns:" keys would be a duplicate-key error, not the case under test.
	dnsBlock := func(lines ...string) string {
		out := "dns:\n"
		for _, line := range lines {
			out += "  " + line + "\n"
		}
		return out
	}
	relayBlock := func(listen, allowed string) []string {
		return []string{"relay:", "  listen: [" + listen + "]", "  allowed_clients: [" + allowed + "]"}
	}
	relayOnly := func(listen, allowed string) string {
		return proxy + dnsBlock(relayBlock(listen, allowed)...)
	}
	withTunnel := func(servers, listen, allowed string) string {
		return proxy + dnsBlock(append([]string{"tunnel:", "  servers: [" + servers + "]"}, relayBlock(listen, allowed)...)...)
	}

	t.Run("absent block changes nothing", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, proxy))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.dnsRelay != nil {
			t.Fatalf("dnsRelay = %+v, want nil without dns.relay", cfg.dnsRelay)
		}
		if !slices.Equal(cfg.socks5Addrs, []string{"127.0.0.1:0"}) {
			t.Fatalf("socks5Addrs = %v, want the listeners this file always produced", cfg.socks5Addrs)
		}
	})

	t.Run("shipped example keeps it off", func(t *testing.T) {
		cfg, err := loadConfigFile("config.example.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.dnsRelay != nil {
			t.Fatal("config.example.yaml opens a DNS listener by default; the block has to stay commented out")
		}
	})

	t.Run("documented block", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, relayOnly(`"10.77.0.1:53"`, `"10.77.0.0/24"`)))
		if err != nil {
			t.Fatalf("the documented dns.relay was rejected: %v", err)
		}
		rel := cfg.dnsRelay
		if rel == nil {
			t.Fatal("dns.relay configured but config.dnsRelay is nil")
		}
		if !slices.Equal(rel.Listen, []string{"10.77.0.1:53"}) {
			t.Fatalf("Listen = %v, want [10.77.0.1:53]", rel.Listen)
		}
		if len(rel.AllowedClients) != 1 || rel.AllowedClients[0].String() != "10.77.0.0/24" {
			t.Fatalf("AllowedClients = %v, want [10.77.0.0/24]", rel.AllowedClients)
		}
		var upstreams []string
		for _, up := range rel.Upstreams {
			upstreams = append(upstreams, up.String())
		}
		if len(upstreams) != 2 || !slices.Equal(upstreams, cfg.tunnelDNS) {
			t.Fatalf("Upstreams = %v, want dns.tunnel.servers %v", upstreams, cfg.tunnelDNS)
		}
		if rel.HashKey != cfg.balancingHashKey || rel.MaxAttempts != cfg.retryMaxAttempts {
			t.Fatalf("HashKey/MaxAttempts = %q/%d, want balancing %q/%d", rel.HashKey, rel.MaxAttempts, cfg.balancingHashKey, cfg.retryMaxAttempts)
		}
	})

	t.Run("resolvers come from dns.tunnel.servers", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, withTunnel(`"9.9.9.9:5353"`, `"10.77.0.1:53"`, `"10.77.0.0/24"`)))
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(cfg.tunnelDNS, []string{"9.9.9.9:5353"}) {
			t.Fatalf("tunnelDNS = %v, want the proxies to keep the same resolver", cfg.tunnelDNS)
		}
		if cfg.dnsRelay == nil || len(cfg.dnsRelay.Upstreams) != 1 || cfg.dnsRelay.Upstreams[0].String() != "9.9.9.9:5353" {
			t.Fatalf("Upstreams = %v, want [9.9.9.9:5353]", cfg.dnsRelay)
		}
	})

	t.Run("dns only is a complete entry point", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, dnsBlock(relayBlock(`"10.77.0.1:53"`, `"10.77.0.0/24"`)...)))
		if err != nil {
			t.Fatalf("dns.relay without any proxy was rejected: %v", err)
		}
		if len(cfg.proxyModes) != 0 {
			t.Fatalf("proxyModes = %v, want none", cfg.proxyModes)
		}
		if cfg.dnsRelay == nil {
			t.Fatal("dnsRelay is nil")
		}
	})

	for _, tc := range []struct{ name, body, wantPart string }{
		{"empty listen", proxy + dnsBlock("relay:", `  listen: []`, `  allowed_clients: ["10.77.0.0/24"]`), "dns.relay"},
		{"missing listen", proxy + dnsBlock("relay:", `  allowed_clients: ["10.77.0.0/24"]`), "dns.relay"},
		{"empty allowed_clients", proxy + dnsBlock("relay:", `  listen: ["10.77.0.1:53"]`, `  allowed_clients: []`), "dns.relay"},
		{"missing allowed_clients", proxy + dnsBlock("relay:", `  listen: ["10.77.0.1:53"]`), "dns.relay"},
		{"wildcard client", relayOnly(`"10.77.0.1:53"`, `"0.0.0.0/0"`), "dns.relay"},
		{"zero length network", relayOnly(`"10.77.0.1:53"`, `"10.77.0.0/0"`), "dns.relay"},
		{"IPv6 client", relayOnly(`"10.77.0.1:53"`, `"fd00::/64"`), "dns.relay"},
		{"IPv6 client with full length", relayOnly(`"10.77.0.1:53"`, `"::1/128"`), "dns.relay"},
		{"client without prefix length", relayOnly(`"10.77.0.1:53"`, `"10.77.0.5"`), "dns.relay"},
		{"name in listen", relayOnly(`"dns.example:53"`, `"10.77.0.0/24"`), "dns.relay"},
		{"wildcard listen", relayOnly(`"0.0.0.0:53"`, `"10.77.0.0/24"`), "dns.relay"},
		{"IPv6 listen", relayOnly(`"[fd00::1]:53"`, `"10.77.0.0/24"`), "dns.relay"},
		{"listen without port", relayOnly(`"10.77.0.1"`, `"10.77.0.0/24"`), "dns.relay"},
		{"listen with port 0", relayOnly(`"10.77.0.1:0"`, `"10.77.0.0/24"`), "dns.relay"},
		{"multicast listen", relayOnly(`"239.255.0.1:53"`, `"10.77.0.0/24"`), "dns.relay"},
		{"IPv6 resolver", withTunnel(`"2001:db8::1"`, `"10.77.0.1:53"`, `"10.77.0.0/24"`), "dns.relay"},
		{"named resolver", withTunnel(`"resolver.example"`, `"10.77.0.1:53"`, `"10.77.0.0/24"`), "dns.tunnel.servers"},
		// There is no upstream list of its own, so the strict decoder is the one that
		// refuses this key; naming the key is what identifies the mistake.
		{"separate resolver list", proxy + dnsBlock("relay:", `  listen: ["10.77.0.1:53"]`, `  allowed_clients: ["10.77.0.0/24"]`, `  upstreams: ["1.1.1.1:53"]`), "upstreams"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfigFile(writeConfig(t, tc.body))
			if err == nil {
				t.Fatal("loadConfigFile accepted a configuration the operator has to fix")
			}
			if !strings.Contains(err.Error(), tc.wantPart) {
				t.Fatalf("error %q does not name %q", err, tc.wantPart)
			}
		})
	}

	t.Run("doh host and relay are incompatible here", func(t *testing.T) {
		body := proxy + dnsBlock("tunnel:", `  doh_host: dns.google`, "relay:", `  listen: ["10.77.0.1:53"]`, `  allowed_clients: ["10.77.0.0/24"]`)
		if _, err := loadConfigFile(writeConfig(t, body)); err == nil {
			t.Fatal("dns.relay accepted together with dns.tunnel.doh_host")
		} else if !strings.Contains(err.Error(), "dns.relay") {
			t.Fatalf("error %q does not name dns.relay", err)
		}
	})

	t.Run("a rejected block stops startup with EX_CONFIG", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := relayOnly(`"0.0.0.0:53"`, `"0.0.0.0/0"`)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestDNSRelayConfig$")
		cmd.Env = append(os.Environ(), "SSH_GATE_TEST_BADRELAY=1", "SSH_GATE_TEST_CONFIG="+path)
		out, err := cmd.CombinedOutput()

		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("err = %v, want a non-zero exit; output: %s", err, out)
		}
		if exit.ExitCode() != exitConfig {
			t.Fatalf("exit = %d, want %d; output: %s", exit.ExitCode(), exitConfig, out)
		}
		if !strings.Contains(string(out), "dns.relay") {
			t.Fatalf("output = %q, want the dns.relay error", out)
		}
	})
}

func TestDNSRelayLocalRecordsConfig(t *testing.T) {
	base := vpnConfigBase + vpnBlock(vpnEntries...)
	anchor := "    listen: [\"10.77.0.1:53\"]\n    allowed_clients: [\"10.77.0.0/24\"]\n"
	if !strings.Contains(base, anchor) {
		t.Fatal("test config is missing the dns.relay insertion point")
	}
	withRecords := func(records string) string {
		return strings.Replace(base, anchor, anchor+"    local_records:\n"+records, 1)
	}

	for _, tc := range []struct {
		name    string
		records string
		wantErr string
	}{
		{
			name: "accepts local IPv4 record inside the VPN pool",
			records: `      - name: "stats.niakrisn.ru"
        ipv4: "10.77.0.1"
`,
		},
		{
			name: "rejects duplicate names",
			records: `      - name: "stats.niakrisn.ru"
        ipv4: "10.77.0.1"
      - name: "stats.niakrisn.ru"
        ipv4: "10.77.0.2"
`,
			wantErr: "duplicate",
		},
		{
			name: "rejects invalid DNS names",
			records: `      - name: "sg..niakrisn.ru"
        ipv4: "10.77.0.1"
`,
			wantErr: "name",
		},
		{
			name: "rejects IPv6 address",
			records: `      - name: "stats.niakrisn.ru"
        ipv4: "2001:db8::1"
`,
			wantErr: "IPv4",
		},
		{
			name: "rejects address outside VPN pool",
			records: `      - name: "stats.niakrisn.ru"
        ipv4: "10.78.0.1"
`,
			wantErr: "pool",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg, err := loadConfigFile(writeConfig(t, withRecords(tc.records)))
			if err != nil && strings.Contains(err.Error(), "field local_records not found") {
				t.Fatalf("local_records was not decoded: %v", err)
			}
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("valid local record was rejected: %v", err)
				}
				if cfg.dnsRelay == nil {
					t.Fatal("dns.relay is nil")
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

// TestTransparentConfigOptIn covers the optional proxy.transparent block.
// Without it a configuration produces exactly the listeners it produced
// before; with it the entry is validated while the file is read - before any
// socket is opened and with the usual EX_CONFIG status. The bind is the IPv4
// wildcard with a fixed port, because a transparent entry receives flows for
// any original destination; what restricts it is allowed_clients plus the
// operator's rules, not the bound address.
func TestTransparentConfigOptIn(t *testing.T) {
	if os.Getenv("SSH_GATE_TEST_BADTRANSPARENT") == "1" {
		flag.CommandLine = flag.NewFlagSet(os.Args[0], flag.ExitOnError)
		os.Args = []string{os.Args[0], "--config", os.Getenv("SSH_GATE_TEST_CONFIG")}
		main()
		return
	}

	// proxyBlock keeps every proxy.* key of a case in one mapping: two
	// top-level "proxy:" keys would be a duplicate-key error, not the case
	// under test.
	proxyBlock := func(lines ...string) string {
		out := "proxy:\n"
		for _, line := range lines {
			out += "  " + line + "\n"
		}
		return out
	}
	transparentLines := func(listen, allowed string, denied ...string) []string {
		lines := []string{"transparent:", "  listen: [" + listen + "]", "  allowed_clients: [" + allowed + "]"}
		for _, d := range denied {
			lines = append(lines, "  denied_destinations: ["+d+"]")
		}
		return lines
	}
	transparentOnly := func(entries ...string) string { return proxyBlock(entries...) }
	withSOCKS5 := func(entries ...string) string {
		return proxyBlock(append([]string{"socks5:", `  listen: ["127.0.0.1:0"]`}, entries...)...)
	}
	documented := transparentLines(`"0.0.0.0:15001"`, `"10.77.0.0/24"`, `"198.19.0.0/24"`)

	t.Run("absent block changes nothing", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, `proxy:`+"\n"+`  socks5:`+"\n"+`    listen: ["127.0.0.1:0"]`+"\n"))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.transparent != nil {
			t.Fatalf("transparent = %+v, want nil without proxy.transparent", cfg.transparent)
		}
		if !slices.Equal(cfg.socks5Addrs, []string{"127.0.0.1:0"}) {
			t.Fatalf("socks5Addrs = %v, want the listeners this file always produced", cfg.socks5Addrs)
		}
	})

	t.Run("shipped example keeps it off", func(t *testing.T) {
		cfg, err := loadConfigFile("config.example.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.transparent != nil {
			t.Fatal("config.example.yaml opens a transparent entry by default; the block has to stay absent")
		}
	})

	t.Run("documented block", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, transparentOnly(documented...)))
		if err != nil {
			t.Fatalf("the documented proxy.transparent was rejected: %v", err)
		}
		tr := cfg.transparent
		if tr == nil {
			t.Fatal("proxy.transparent configured but config.transparent is nil")
		}
		if !slices.Equal(tr.Listen, []string{"0.0.0.0:15001"}) {
			t.Fatalf("Listen = %v, want [0.0.0.0:15001]", tr.Listen)
		}
		if len(tr.AllowedClients) != 1 || tr.AllowedClients[0].String() != "10.77.0.0/24" {
			t.Fatalf("AllowedClients = %v, want [10.77.0.0/24]", tr.AllowedClients)
		}
		if len(tr.DeniedDestinations) != 1 || tr.DeniedDestinations[0].String() != "198.19.0.0/24" {
			t.Fatalf("DeniedDestinations = %v, want [198.19.0.0/24]", tr.DeniedDestinations)
		}
		if len(cfg.proxyModes) != 0 {
			t.Fatalf("proxyModes = %v, want none: the transparent entry is not SOCKS5 or HTTP", cfg.proxyModes)
		}
	})

	t.Run("denied_destinations is optional", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, withSOCKS5(transparentLines(`"0.0.0.0:15001"`, `"10.77.0.0/24"`)...)))
		if err != nil {
			t.Fatalf("transparent without denied_destinations was rejected: %v", err)
		}
		if cfg.transparent == nil || len(cfg.transparent.DeniedDestinations) != 0 {
			t.Fatalf("transparent = %+v, want an entry with no denied networks", cfg.transparent)
		}
		if !slices.Equal(cfg.socks5Addrs, []string{"127.0.0.1:0"}) {
			t.Fatalf("socks5Addrs = %v, want the SOCKS5 listener kept its address", cfg.socks5Addrs)
		}
	})

	t.Run("transparent alone is a complete entry point", func(t *testing.T) {
		if _, err := loadConfigFile(writeConfig(t, transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"10.77.0.0/24"`)...))); err != nil {
			t.Fatalf("proxy.transparent without any other listener was rejected: %v", err)
		}
	})

	for _, tc := range []struct{ name, body, wantPart string }{
		{"empty listen", transparentOnly("transparent:", `  listen: []`, `  allowed_clients: ["10.77.0.0/24"]`), "proxy.transparent"},
		{"missing listen", transparentOnly("transparent:", `  allowed_clients: ["10.77.0.0/24"]`), "proxy.transparent"},
		{"empty allowed_clients", transparentOnly("transparent:", `  listen: ["0.0.0.0:15001"]`, `  allowed_clients: []`), "proxy.transparent"},
		{"missing allowed_clients", transparentOnly("transparent:", `  listen: ["0.0.0.0:15001"]`), "proxy.transparent"},
		{"wildcard client", transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"0.0.0.0/0"`)...), "proxy.transparent"},
		{"zero length network", transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"10.77.0.0/0"`)...), "proxy.transparent"},
		{"IPv6 client", transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"fd00::/64"`)...), "proxy.transparent"},
		{"client without prefix length", transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"10.77.0.5"`)...), "proxy.transparent"},
		{"name in listen", transparentOnly(transparentLines(`"vpn.example:15001"`, `"10.77.0.0/24"`)...), "proxy.transparent"},
		// The entry intercepts arbitrary destinations, so a concrete address
		// would silently serve only flows for that one address: the wildcard
		// with a fixed port is the only honest bind, see the block's comment.
		{"specific listen address", transparentOnly(transparentLines(`"10.77.0.1:15001"`, `"10.77.0.0/24"`)...), "proxy.transparent"},
		{"IPv6 wildcard listen", transparentOnly(transparentLines(`"[::]:15001"`, `"10.77.0.0/24"`)...), "proxy.transparent"},
		{"listen without port", transparentOnly(transparentLines(`"0.0.0.0"`, `"10.77.0.0/24"`)...), "proxy.transparent"},
		{"listen with port 0", transparentOnly(transparentLines(`"0.0.0.0:0"`, `"10.77.0.0/24"`)...), "proxy.transparent"},
		{"listen with a huge port", transparentOnly(transparentLines(`"0.0.0.0:99999"`, `"10.77.0.0/24"`)...), "proxy.transparent"},
		{"denied destination without length", transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"10.77.0.0/24"`, `"198.19.0.0"`)...), "proxy.transparent"},
		{"IPv6 denied destination", transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"10.77.0.0/24"`, `"fd00::/64"`)...), "proxy.transparent"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfigFile(writeConfig(t, tc.body))
			if err == nil {
				t.Fatal("loadConfigFile accepted a configuration the operator has to fix")
			}
			if !strings.Contains(err.Error(), tc.wantPart) {
				t.Fatalf("error %q does not name %q", err, tc.wantPart)
			}
		})
	}

	t.Run("a rejected block stops startup with EX_CONFIG", func(t *testing.T) {
		path := filepath.Join(t.TempDir(), "config.yaml")
		body := transparentOnly(transparentLines(`"0.0.0.0:15001"`, `"0.0.0.0/0"`)...)
		if err := os.WriteFile(path, []byte(body), 0600); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestTransparentConfigOptIn$")
		cmd.Env = append(os.Environ(), "SSH_GATE_TEST_BADTRANSPARENT=1", "SSH_GATE_TEST_CONFIG="+path)
		out, err := cmd.CombinedOutput()

		var exit *exec.ExitError
		if !errors.As(err, &exit) {
			t.Fatalf("err = %v, want a non-zero exit; output: %s", err, out)
		}
		if exit.ExitCode() != exitConfig {
			t.Fatalf("exit = %d, want %d; output: %s", exit.ExitCode(), exitConfig, out)
		}
		if !strings.Contains(string(out), "proxy.transparent") {
			t.Fatalf("output = %q, want the proxy.transparent error", out)
		}
	})
}

// vpnConfigBase is the gateway configuration the embedded IKEv2 responder
// demands without the vpn block itself: the two entry points VPN clients
// reach, each allowing exactly the pool the responder assigns.
const vpnConfigBase = `proxy:
  transparent:
    listen: ["0.0.0.0:15001"]
    allowed_clients: ["10.77.0.0/24"]
dns:
  tunnel:
    servers: ["192.0.2.53"]
  relay:
    listen: ["10.77.0.1:53"]
    allowed_clients: ["10.77.0.0/24"]
`

// vpnBaseWithRelease is vpnConfigBase with the legacy UDS block under
// dns.relay: the external-veepin mode, removed from the config model along
// with the socket transport, so the strict decoder refuses the key.
const vpnBaseWithRelease = `proxy:
  transparent:
    listen: ["0.0.0.0:15001"]
    allowed_clients: ["10.77.0.0/24"]
dns:
  tunnel:
    servers: ["192.0.2.53"]
  relay:
    listen: ["10.77.0.1:53"]
    allowed_clients: ["10.77.0.0/24"]
    address_release:
      listen: /run/ssh-gate-transparent/lease.sock
      allowed_uid: 0
`

// vpnEntries is the documented vpn.ikev2 block, one line per key, so a case
// drops keys or replaces values without rebuilding the block by hand.
var vpnEntries = []string{
	"listen: 192.0.2.10",
	"public_ip: 192.0.2.10",
	"id: vpn.example.test",
	"cert_file: /etc/ssh-gate/vpn/server.crt",
	"key_file: /etc/ssh-gate/vpn/server.key",
	"client_ca_file: /etc/ssh-gate/vpn/client-ca.crt",
	"pool: 10.77.0.0/24",
	"dns: [10.77.0.1]",
	"tun: veepvpn",
}

func vpnBlock(entries ...string) string {
	body := "vpn:\n  ikev2:\n"
	for _, entry := range entries {
		body += "    " + entry + "\n"
	}
	return body
}

func vpnBlockWithout(drop ...string) string {
	entries := make([]string, 0, len(vpnEntries))
	for _, entry := range vpnEntries {
		key, _, _ := strings.Cut(entry, ":")
		if !slices.Contains(drop, key) {
			entries = append(entries, entry)
		}
	}
	return vpnBlock(entries...)
}

func vpnBlockReplaced(key, value string) string {
	entries := make([]string, len(vpnEntries))
	for i, entry := range vpnEntries {
		name, _, _ := strings.Cut(entry, ":")
		if name == key {
			entries[i] = key + ": " + value
		} else {
			entries[i] = entry
		}
	}
	return vpnBlock(entries...)
}

func TestVPNIKEv2ExampleUsesSGIdentity(t *testing.T) {
	cfg, err := loadConfigFile("deploy/vpn/transparent/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.vpn == nil {
		t.Fatal("example does not configure vpn.ikev2")
	}
	if got := cfg.vpn.id; got != "sg.niakrisn.ru" {
		t.Errorf("vpn.ikev2.id = %q, want sg.niakrisn.ru", got)
	}
}

func TestVPNConfigOptIn(t *testing.T) {
	t.Run("absent block changes nothing", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, `proxy:
  socks5:
    listen: ["127.0.0.1:0"]
`))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.vpn != nil {
			t.Fatalf("vpn = %+v, want nil without the vpn.ikev2 block", cfg.vpn)
		}
		if !slices.Equal(cfg.socks5Addrs, []string{"127.0.0.1:0"}) {
			t.Fatalf("socks5Addrs = %v, want the listeners this file always produced", cfg.socks5Addrs)
		}
	})

	t.Run("documented block", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlock(vpnEntries...)))
		if err != nil {
			t.Fatalf("the documented vpn.ikev2 block was rejected: %v", err)
		}
		v := cfg.vpn
		if v == nil {
			t.Fatal("vpn.ikev2 configured but config.vpn is nil")
		}
		if want := netip.MustParseAddr("192.0.2.10"); v.listen != want {
			t.Errorf("listen = %s, want %s", v.listen, want)
		}
		if want := netip.MustParseAddr("192.0.2.10"); v.publicIP != want {
			t.Errorf("public_ip = %s, want %s", v.publicIP, want)
		}
		if v.id != "vpn.example.test" {
			t.Errorf("id = %q", v.id)
		}
		if v.certFile != "/etc/ssh-gate/vpn/server.crt" || v.keyFile != "/etc/ssh-gate/vpn/server.key" {
			t.Errorf("cert_file/key_file = %q/%q", v.certFile, v.keyFile)
		}
		if v.clientCAFile != "/etc/ssh-gate/vpn/client-ca.crt" {
			t.Errorf("client_ca_file = %q", v.clientCAFile)
		}
		if v.pool != netip.MustParsePrefix("10.77.0.0/24") {
			t.Errorf("pool = %s, want 10.77.0.0/24", v.pool)
		}
		if len(v.dns) != 1 || v.dns[0] != netip.MustParseAddr("10.77.0.1") {
			t.Errorf("dns = %v, want [10.77.0.1]", v.dns)
		}
		if v.tun != "veepvpn" {
			t.Errorf("tun = %q", v.tun)
		}
	})

	t.Run("public_ip is optional", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, vpnConfigBase+vpnBlockWithout("public_ip")))
		if err != nil {
			t.Fatalf("optional keys were demanded: %v", err)
		}
		if cfg.vpn.publicIP.IsValid() {
			t.Errorf("public_ip = %s, want unset", cfg.vpn.publicIP)
		}
	})

	t.Run("shipped gateway example turns it on", func(t *testing.T) {
		cfg, err := loadConfigFile("deploy/vpn/transparent/config.example.yaml")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.vpn == nil {
			t.Fatal("deploy/vpn/transparent/config.example.yaml must show the embedded responder")
		}
		v := cfg.vpn
		// The example is the app-01 deployment, not placeholder addresses:
		// the responder binds this host's public address under the name the
		// server certificate carries, and the private key is read only from
		// the credential directory LoadCredential=server.key in
		// ssh-gate-transparent.service fills - never from /etc, so the key
		// file on disk stays root-owned 0600 and the PKI's CA key stays out
		// of the service. Certificate and client CA carry no secret and load
		// as plain world-readable files.
		if want := netip.MustParseAddr("201.24.123.145"); v.listen != want {
			t.Errorf("example listen = %s, want %s", v.listen, want)
		}
		if v.id != "sg.niakrisn.ru" {
			t.Errorf("example id = %q, want sg.niakrisn.ru", v.id)
		}
		if v.keyFile != "/run/credentials/ssh-gate-transparent.service/server.key" {
			t.Errorf("example key_file = %q, want the service credential path /run/credentials/ssh-gate-transparent.service/server.key", v.keyFile)
		}
		if v.certFile != "/etc/ssh-gate/vpn/server.crt" {
			t.Errorf("example cert_file = %q, want /etc/ssh-gate/vpn/server.crt", v.certFile)
		}
		if v.clientCAFile != "/etc/ssh-gate/vpn/client-ca.crt" {
			t.Errorf("example client_ca_file = %q, want /etc/ssh-gate/vpn/client-ca.crt", v.clientCAFile)
		}
		if v.pool != netip.MustParsePrefix("10.77.0.0/24") {
			t.Errorf("example pool = %s, want 10.77.0.0/24", v.pool)
		}
		if len(v.dns) != 1 || v.dns[0] != netip.MustParseAddr("10.77.0.1") {
			t.Errorf("example dns = %v, want [10.77.0.1]", v.dns)
		}
		if cfg.dnsRelay == nil || len(cfg.dnsRelay.LocalRecords) != 1 || cfg.dnsRelay.LocalRecords[0].Name != "stats.niakrisn.ru." || cfg.dnsRelay.LocalRecords[0].IPv4 != netip.MustParseAddr("10.77.0.1") {
			t.Errorf("example local DNS records = %+v, want stats.niakrisn.ru -> 10.77.0.1", cfg.dnsRelay)
		}
		if cfg.stats == nil || cfg.stats.listen != "10.77.0.1:443" || cfg.stats.certFile != "/etc/ssh-gate/vpn/web.crt" || cfg.stats.keyFile != "/run/credentials/ssh-gate-transparent.service/web.key" || cfg.stats.clientCAFile != v.clientCAFile || len(cfg.stats.adminClientIDs) != 0 {
			t.Errorf("example stats config = %+v, want VPN-only HTTPS with empty admin list", cfg.stats)
		}
		// VPN clients leave through the named exit as the named account. This
		// entry has neither SOCKS5 nor HTTP proxy listeners; its other TCP
		// listeners are the transparent relay and VPN-only stats HTTPS.
		if len(cfg.sshServers) != 1 {
			t.Fatalf("example ssh servers = %d, want exactly one", len(cfg.sshServers))
		}
		s := cfg.sshServers[0]
		if s.host != "app-02.niakrisn.ru" || s.port != 22 || s.user != "gatekeeper" {
			t.Errorf("example ssh server = %s:%d user %s, want app-02.niakrisn.ru:22 user gatekeeper", s.host, s.port, s.user)
		}
		if len(cfg.socks5Addrs) != 0 || len(cfg.httpAddrs) != 0 {
			t.Errorf("example opens proxy listeners socks5=%v http=%v, want neither: VPN clients reach this entry only through the transparent port", cfg.socks5Addrs, cfg.httpAddrs)
		}
	})

	for _, tc := range []struct{ name, block string }{
		{"missing listen", vpnBlockWithout("listen")},
		{"missing id", vpnBlockWithout("id")},
		{"missing cert_file", vpnBlockWithout("cert_file")},
		{"missing key_file", vpnBlockWithout("key_file")},
		{"missing pool", vpnBlockWithout("pool")},
		{"missing dns", vpnBlockWithout("dns")},
		{"empty dns", vpnBlockReplaced("dns", "[]")},
		{"missing tun", vpnBlockWithout("tun")},
		{"listen is a name", vpnBlockReplaced("listen", "vpn.example.test")},
		{"public_ip is a name", vpnBlockReplaced("public_ip", "vpn.example.test")},
		{"pool without length", vpnBlockReplaced("pool", "10.77.0.0")},
		{"pool is IPv6", vpnBlockReplaced("pool", "fd00:10:10::/64")},
		{"pool is everything", vpnBlockReplaced("pool", "0.0.0.0/0")},
		{"pool with host bits", vpnBlockReplaced("pool", "10.77.0.5/24")},
		{"dns is a name", vpnBlockReplaced("dns", "[dns.example]")},
		{"dns is IPv6", vpnBlockReplaced("dns", "[fd00::1]")},
		{"dns with a port", vpnBlockReplaced("dns", "[10.77.0.1:53]")},
		{"tun too long", vpnBlockReplaced("tun", "veepvpn-interface-0")},
		{"tun with a slash", vpnBlockReplaced("tun", "ve/ep")},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := loadConfigFile(writeConfig(t, vpnConfigBase+tc.block))
			if err == nil {
				t.Fatal("loadConfigFile accepted a configuration the operator has to fix")
			}
			if !strings.Contains(err.Error(), "vpn.ikev2") {
				t.Fatalf("error %q does not name vpn.ikev2", err)
			}
		})
	}
}

// The observer keys leases and DNS hints by the client address the pool hands
// out, so pool, relay allowlist and transparent allowlist must name the same
// single prefix or one entry would attribute traffic to a client the
// responder never assigned.
func TestVPNConfigRejectsMismatchedClientPools(t *testing.T) {
	vpn := vpnBlock(vpnEntries...)
	for _, tc := range []struct{ name, body string }{
		{"transparent allows another pool",
			strings.Replace(vpnConfigBase, `allowed_clients: ["10.77.0.0/24"]`, `allowed_clients: ["10.78.0.0/24"]`, 1) + vpn},
		{"relay allows another pool",
			strings.Replace(vpnConfigBase, `allowed_clients: ["10.77.0.0/24"]`, `allowed_clients: ["10.78.0.0/24"]`, 2) + vpn},
		{"pool names another network",
			vpnConfigBase + vpnBlockReplaced("pool", "10.78.0.0/24")},
		{"transparent accepts a second prefix",
			strings.Replace(vpnConfigBase, `allowed_clients: ["10.77.0.0/24"]`, `allowed_clients: ["10.77.0.0/24", "10.78.0.0/24"]`, 1) + vpn},
		{"relay accepts a second prefix",
			strings.Replace(vpnConfigBase, `allowed_clients: ["10.77.0.0/24"]`, `allowed_clients: ["10.77.0.0/24", "10.78.0.0/24"]`, 2) + vpn},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfigFile(writeConfig(t, tc.body))
			if err == nil {
				t.Fatal("mismatched client prefixes accepted")
			}
			if !strings.Contains(err.Error(), "vpn.ikev2") {
				t.Fatalf("error %q does not name vpn.ikev2", err)
			}
		})
	}
}

func TestVPNConfigRejectsMissingEntryPoints(t *testing.T) {
	vpn := vpnBlock(vpnEntries...)
	t.Run("without dns.relay", func(t *testing.T) {
		body := `proxy:
  transparent:
    listen: ["0.0.0.0:15001"]
    allowed_clients: ["10.77.0.0/24"]
` + vpn
		_, err := loadConfigFile(writeConfig(t, body))
		if err == nil {
			t.Fatal("vpn without dns.relay accepted")
		}
		if !strings.Contains(err.Error(), "dns.relay") {
			t.Fatalf("error %q does not name dns.relay", err)
		}
	})
	t.Run("without proxy.transparent", func(t *testing.T) {
		body := `dns:
  tunnel:
    servers: ["192.0.2.53"]
  relay:
    listen: ["10.77.0.1:53"]
    allowed_clients: ["10.77.0.0/24"]
` + vpn
		_, err := loadConfigFile(writeConfig(t, body))
		if err == nil {
			t.Fatal("vpn without proxy.transparent accepted")
		}
		if !strings.Contains(err.Error(), "proxy.transparent") {
			t.Fatalf("error %q does not name proxy.transparent", err)
		}
	})
}

// The responder authenticates clients by certificate; with no client CA it
// starts and then rejects every client, so an absent or empty
// client_ca_file must fail at load, not at the first client handshake.
func TestVPNConfigRejectsMissingClientCA(t *testing.T) {
	for _, tc := range []struct{ name, block string }{
		{"absent", vpnBlockWithout("client_ca_file")},
		{"empty", vpnBlockReplaced("client_ca_file", "")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			_, err := loadConfigFile(writeConfig(t, vpnConfigBase+tc.block))
			if err == nil {
				t.Fatal("vpn.ikev2 without client_ca_file accepted")
			}
			if !strings.Contains(err.Error(), "vpn.ikev2.client_ca_file") {
				t.Fatalf("error %q does not name vpn.ikev2.client_ca_file", err)
			}
		})
	}
}

func TestStatsConfigValidation(t *testing.T) {
	base := vpnConfigBase + vpnBlock(vpnEntries...)
	relayAnchor := `    listen: ["10.77.0.1:53"]
    allowed_clients: ["10.77.0.0/24"]
`
	statsBase := strings.Replace(base, relayAnchor, relayAnchor+`    local_records:
      - name: "stats.niakrisn.ru"
        ipv4: "10.77.0.1"
`, 1)
	if statsBase == base {
		t.Fatal("test config is missing the dns.relay insertion point")
	}
	statsBlock := func(entries ...string) string {
		body := "stats:\n"
		for _, entry := range entries {
			body += "  " + entry + "\n"
		}
		return body
	}
	validStats := []string{
		`listen: "10.77.0.1:443"`,
		`cert_file: "/etc/ssh-gate/vpn/web.crt"`,
		`key_file: "/run/credentials/ssh-gate-transparent.service/web.key"`,
		`admin_client_ids: ["admin"]`,
	}

	t.Run("absent block stays disabled", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, base))
		if err != nil {
			t.Fatal(err)
		}
		if cfg.stats != nil {
			t.Fatalf("stats = %+v, want nil without the stats block", cfg.stats)
		}
	})

	t.Run("valid block inherits VPN client CA", func(t *testing.T) {
		cfg, err := loadConfigFile(writeConfig(t, statsBase+statsBlock(validStats...)))
		if err != nil {
			t.Fatalf("valid stats block rejected: %v", err)
		}
		if cfg.stats == nil {
			t.Fatal("stats block configured but cfg.stats is nil")
		}
		if cfg.stats.listen != "10.77.0.1:443" || cfg.stats.certFile != "/etc/ssh-gate/vpn/web.crt" || cfg.stats.keyFile != "/run/credentials/ssh-gate-transparent.service/web.key" {
			t.Errorf("stats config = %+v", cfg.stats)
		}
		if cfg.stats.clientCAFile != cfg.vpn.clientCAFile {
			t.Errorf("stats client CA = %q, want VPN client CA %q", cfg.stats.clientCAFile, cfg.vpn.clientCAFile)
		}
		if !slices.Equal(cfg.stats.adminClientIDs, []string{"admin"}) {
			t.Errorf("admin_client_ids = %v, want [admin]", cfg.stats.adminClientIDs)
		}
	})

	t.Run("empty admin list disables details", func(t *testing.T) {
		entries := append([]string(nil), validStats...)
		entries[len(entries)-1] = "admin_client_ids: []"
		cfg, err := loadConfigFile(writeConfig(t, statsBase+statsBlock(entries...)))
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.stats.adminClientIDs) != 0 {
			t.Fatalf("admin_client_ids = %v, want empty", cfg.stats.adminClientIDs)
		}
	})

	t.Run("requires local DNS record for the stats name", func(t *testing.T) {
		_, err := loadConfigFile(writeConfig(t, base+statsBlock(validStats...)))
		if err == nil || !strings.Contains(err.Error(), "stats requires dns.relay.local_records") {
			t.Fatalf("error = %v, want missing stats local DNS record", err)
		}
	})

	t.Run("requires the fixed VPN client pool", func(t *testing.T) {
		poolBase := strings.ReplaceAll(vpnConfigBase, "10.77.0.0/24", "10.78.0.0/24")
		poolBase = strings.ReplaceAll(poolBase, "10.77.0.1", "10.78.0.1")
		poolAnchor := `    listen: ["10.78.0.1:53"]
    allowed_clients: ["10.78.0.0/24"]
`
		poolBase = strings.Replace(poolBase, poolAnchor, poolAnchor+`    local_records:
      - name: "stats.niakrisn.ru"
        ipv4: "10.78.0.1"
`, 1)
		poolVPN := strings.Replace(vpnBlock(vpnEntries...), "10.77.0.0/24", "10.78.0.0/24", 1)
		poolVPN = strings.Replace(poolVPN, "[10.77.0.1]", "[10.78.0.1]", 1)
		_, err := loadConfigFile(writeConfig(t, poolBase+poolVPN+statsBlock(validStats...)))
		if err == nil || !strings.Contains(err.Error(), "stats requires vpn.ikev2.pool") {
			t.Fatalf("error = %v, want fixed stats VPN pool error", err)
		}
	})

	for _, tc := range []struct {
		name    string
		entries []string
		wantErr string
	}{
		{"missing listen", []string{validStats[1], validStats[2], validStats[3]}, "stats.listen"},
		{"wildcard listen", []string{`listen: "0.0.0.0:443"`, validStats[1], validStats[2], validStats[3]}, "stats.listen"},
		{"wrong port", []string{`listen: "10.77.0.1:8443"`, validStats[1], validStats[2], validStats[3]}, "stats.listen"},
		{"missing certificate", []string{validStats[0], validStats[2], validStats[3]}, "stats.cert_file"},
		{"missing key", []string{validStats[0], validStats[1], validStats[3]}, "stats.key_file"},
		{"invalid client ID", []string{validStats[0], validStats[1], validStats[2], `admin_client_ids: ["../admin"]`}, "stats.admin_client_ids"},
		{"client ID includes certificate suffix", []string{validStats[0], validStats[1], validStats[2], `admin_client_ids: ["admin.vpn.ssh-gate"]`}, "stats.admin_client_ids"},
		{"duplicate client IDs", []string{validStats[0], validStats[1], validStats[2], `admin_client_ids: ["admin", "admin"]`}, "duplicate"},
	} {
		t.Run("rejects "+tc.name, func(t *testing.T) {
			_, err := loadConfigFile(writeConfig(t, statsBase+statsBlock(tc.entries...)))
			if err == nil || strings.Contains(err.Error(), "field stats not found") || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error = %v, want a stats validation error containing %q", err, tc.wantErr)
			}
		})
	}
	t.Run("service passes the separate web key as a credential", func(t *testing.T) {
		unit, err := os.ReadFile("deploy/vpn/transparent/ssh-gate-transparent.service")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(unit), "LoadCredential=web.key:/etc/ssh-gate/vpn/web.key") {
			t.Fatal("stats HTTPS key is not passed through a systemd credential")
		}
	})
}

func TestStatsConfigFromEnvironment(t *testing.T) {
	path := os.Getenv("SSH_GATE_VALIDATE_CONFIG")
	if path == "" {
		t.Skip("set SSH_GATE_VALIDATE_CONFIG to parse an app config before restart")
	}
	cfg, err := loadConfigFile(path)
	if err != nil {
		t.Fatalf("load candidate config: %v", err)
	}
	if cfg.vpn == nil || cfg.stats == nil {
		t.Fatal("candidate must enable both the VPN and stats service")
	}
	if cfg.vpn.id != "sg.niakrisn.ru" || cfg.vpn.listen != netip.MustParseAddr("201.24.123.145") || cfg.vpn.pool != statsVPNPrefix {
		t.Fatalf("candidate VPN settings are unexpected: id=%q listen=%s pool=%s", cfg.vpn.id, cfg.vpn.listen, cfg.vpn.pool)
	}
	if cfg.stats.listen != statsListenAddress || cfg.stats.certFile != "/etc/ssh-gate/vpn/web.crt" || cfg.stats.keyFile != "/run/credentials/ssh-gate-transparent.service/web.key" || cfg.stats.clientCAFile != cfg.vpn.clientCAFile {
		t.Fatalf("candidate stats settings are unexpected: %+v", cfg.stats)
	}
	if cfg.dnsRelay == nil || len(cfg.dnsRelay.LocalRecords) != 1 || cfg.dnsRelay.LocalRecords[0].Name != "stats.niakrisn.ru." || cfg.dnsRelay.LocalRecords[0].IPv4 != statsVPNAddress {
		t.Fatalf("candidate local DNS record is unexpected: %+v", cfg.dnsRelay)
	}
	wantAdmins := []string{}
	if id := os.Getenv("SSH_GATE_EXPECT_ADMIN_ID"); id != "" {
		wantAdmins = []string{id}
	}
	if !slices.Equal(cfg.stats.adminClientIDs, wantAdmins) {
		t.Fatalf("candidate admin allowlist = %v, want %v", cfg.stats.adminClientIDs, wantAdmins)
	}
}

// The UDS lease socket served the external-veepin mode; the embedded
// responder reports lease events through direct calls, so the block left the
// config model with the transport and the strict decoder refuses the key.
func TestVPNConfigRejectsLegacyAddressRelease(t *testing.T) {
	_, err := loadConfigFile(writeConfig(t, vpnBaseWithRelease+vpnBlock(vpnEntries...)))
	if err == nil {
		t.Fatal("dns.relay.address_release accepted")
	}
	if !strings.Contains(err.Error(), "address_release") {
		t.Fatalf("error %q must name address_release", err)
	}
}
