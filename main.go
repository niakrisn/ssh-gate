package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/netip"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"
	"github.com/xen0bit/veepin/dataplane"
	"go.yaml.in/yaml/v3"
)

type config struct {
	sshServers             []sshServerConfig
	sshHost                string
	sshPort                int
	sshUser                string
	dataDir                string
	proxyModes             []string
	socks5Addrs            []string
	httpAddrs              []string
	directRules            []string
	directIPFamily         IPFamily
	dohHost                string
	tunnelDNS              []string
	dnsCacheTTL            time.Duration
	dnsNegativeTTL         time.Duration
	dnsRelay               *DNSRelayConfig
	transparent            *TransparentConfig
	vpn                    *vpnIKEv2Config
	stats                  *statsConfig
	healthAddr             string
	sshKeepalivePeriod     time.Duration
	sshKeepaliveInterval   int
	sshKeepaliveProbes     int
	dialTimeout            time.Duration
	uiAllowedHosts         []string
	logLevel               string
	accessLog              bool
	balancingHashKey       string
	retryMaxAttempts       int
	passiveMaxFails        int
	passiveFailTimeout     time.Duration
	passiveUnhealthyPeriod time.Duration
	healthURL              string
	healthInterval         time.Duration
	healthTimeout          time.Duration
	healthMaxFails         int
	healthSuccesses        int
}

type sshServerConfig struct {
	id                     string
	host                   string
	port                   int
	user                   string
	transports             int
	maxClientTunnels       int
	maxPendingOpens        int
	maxPendingServiceOpens int
}

// ruleList is routing.direct.rules. It takes the documented YAML sequence and a
// single comma-separated string, which is the form DIRECT_RULES held before the
// config file existed. The string form exists because Compose can only
// interpolate .env as text: rules routinely contain "[" and "]", and those are
// flow-sequence indicators in YAML, so a list spelled `[${DIRECT_RULES}]`
// fails to parse. Only the string form splits on commas - it is defined by them
// - so a rule containing a comma has to be its own sequence entry.
type ruleList []string

func (l *ruleList) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode || node.Tag == "!!null" {
		var entries []string
		if err := node.Decode(&entries); err != nil {
			return err
		}
		*l = entries
		return nil
	}
	var raw string
	if err := node.Decode(&raw); err != nil {
		return err
	}
	var entries []string
	for _, entry := range strings.Split(raw, ",") {
		if entry = strings.TrimSpace(entry); entry != "" {
			entries = append(entries, entry)
		}
	}
	*l = entries
	return nil
}

// dnsRelayFile is the optional dns.relay block: the client-facing DNS endpoints
// and the only sources they answer for. The resolvers are not repeated here,
// they stay in dns.tunnel.servers.
type dnsLocalRecordFile struct {
	Name string `yaml:"name"`
	IPv4 string `yaml:"ipv4"`
}

type dnsRelayFile struct {
	Listen         []string             `yaml:"listen"`
	AllowedClients []string             `yaml:"allowed_clients"`
	LocalRecords   []dnsLocalRecordFile `yaml:"local_records"`
}

// transparentFile is the optional proxy.transparent block: the intercepted
// TCP entry, the client networks it serves and the destination networks the
// operator denies. Like dns.relay it is nil unless the block is present, so
// every file written before it keeps its exact former listeners.
type transparentFile struct {
	Listen             []string `yaml:"listen"`
	AllowedClients     []string `yaml:"allowed_clients"`
	DeniedDestinations []string `yaml:"denied_destinations"`
}

// vpnIKEv2File is the optional vpn.ikev2 block: the IKEv2 responder embedded
// in this process. Like the two entry points it is nil unless the block is
// present, so every file written before it starts no responder.
type vpnIKEv2File struct {
	Listen       string   `yaml:"listen"`
	PublicIP     string   `yaml:"public_ip"`
	ID           string   `yaml:"id"`
	CertFile     string   `yaml:"cert_file"`
	KeyFile      string   `yaml:"key_file"`
	ClientCAFile string   `yaml:"client_ca_file"`
	Pool         string   `yaml:"pool"`
	DNS          []string `yaml:"dns"`
	Tun          string   `yaml:"tun"`
	Mark         *uint32  `yaml:"mark"`
	Table        *uint32  `yaml:"table"`
	Pref         *uint32  `yaml:"pref"`
}

// vpnIKEv2Config is the validated vpn.ikev2 block, ready for the responder's
// constructor.
type vpnIKEv2Config struct {
	listen       netip.Addr
	publicIP     netip.Addr // optional: unset leaves veepin's NAT detection to self-report
	id           string
	certFile     string
	keyFile      string
	clientCAFile string // optional: without it only the PSK would authenticate peers, and this mode has none
	pool         netip.Prefix
	dns          []netip.Addr
	tun          string
	tunDevice    *dataplane.TUN
	network      *vpnNetwork
	rule         policyRuleSpec
}

type statsFile struct {
	Listen         string   `yaml:"listen"`
	CertFile       string   `yaml:"cert_file"`
	KeyFile        string   `yaml:"key_file"`
	AdminClientIDs []string `yaml:"admin_client_ids"`
}

type statsConfig struct {
	listen         string
	certFile       string
	keyFile        string
	clientCAFile   string
	adminClientIDs []string
}

type fileConfig struct {
	Proxy struct {
		SOCKS5 *struct {
			Listen []string `yaml:"listen"`
		} `yaml:"socks5"`
		HTTP *struct {
			Listen []string `yaml:"listen"`
		} `yaml:"http"`
		// Transparent is nil unless the block is present: the intercepted
		// TCP entry stays off for every file written before it.
		Transparent *transparentFile `yaml:"transparent"`
	} `yaml:"proxy"`
	Routing struct {
		Direct struct {
			Rules    ruleList `yaml:"rules"`
			IPFamily string   `yaml:"ip_family"`
		} `yaml:"direct"`
	} `yaml:"routing"`
	SSH struct {
		Keepalive struct {
			Period   string `yaml:"period"`
			Interval string `yaml:"interval"`
			Probes   int    `yaml:"probes"`
		} `yaml:"keepalive"`
		Servers []struct {
			ID         string `yaml:"id"`
			Host       string `yaml:"host"`
			Port       int    `yaml:"port"`
			User       string `yaml:"user"`
			Transports int    `yaml:"transports"`
			Limits     struct {
				MaxClientTunnels       int `yaml:"max_client_tunnels"`
				MaxPendingOpens        int `yaml:"max_pending_opens"`
				MaxPendingServiceOpens int `yaml:"max_pending_service_opens"`
			} `yaml:"limits"`
		} `yaml:"servers"`
	} `yaml:"ssh"`
	DNS struct {
		Cache struct {
			Positive string `yaml:"positive"`
			Negative string `yaml:"negative"`
		} `yaml:"cache"`
		Tunnel struct {
			Servers []string `yaml:"servers"`
			DOHHost string   `yaml:"doh_host"`
		} `yaml:"tunnel"`
		// Relay is nil unless the block is present, which is what keeps
		// the DNS entry point off for every file written before it.
		Relay *dnsRelayFile `yaml:"relay"`
	} `yaml:"dns"`
	VPN struct {
		// IKEv2 is nil unless the block is present: no file written
		// before it gains an embedded responder.
		IKEv2 *vpnIKEv2File `yaml:"ikev2"`
	} `yaml:"vpn"`
	Stats     *statsFile `yaml:"stats"`
	Balancing struct {
		HashKey string `yaml:"hash_key"`
		Retry   struct {
			MaxAttempts int    `yaml:"max_attempts"`
			Timeout     string `yaml:"timeout"`
		} `yaml:"retry"`
		Passive struct {
			MaxFails        int    `yaml:"max_fails"`
			FailTimeout     string `yaml:"fail_timeout"`
			UnhealthyPeriod string `yaml:"unhealthy_period"`
		} `yaml:"passive"`
	} `yaml:"balancing"`
	Health struct {
		Listen    string `yaml:"listen"`
		URL       string `yaml:"url"`
		Interval  string `yaml:"interval"`
		Timeout   string `yaml:"timeout"`
		MaxFails  int    `yaml:"max_fails"`
		Successes int    `yaml:"successes"`
	} `yaml:"health"`
	UI struct {
		AllowedHosts []string `yaml:"allowed_hosts"`
	} `yaml:"ui"`
	Logging struct {
		Level  string `yaml:"level"`
		Access bool   `yaml:"access"`
	} `yaml:"logging"`
	Storage struct {
		Directory string `yaml:"directory"`
	} `yaml:"storage"`
}

type server struct {
	Name       string
	StopAccept func() error
	Drain      func(context.Context) error
	ForceClose func()
}

// connHistoryMaxAge bounds the in-memory connection history window.
// balancing.retry.timeout must stay below it: dropStalled moves dialing records
// older than this window to history, so a dial in flight past it would lose
// its record.
const connHistoryMaxAge = 10 * time.Minute

// exitConfig is the exit status of every startup error (EX_CONFIG from
// sysexits.h): a bad value, an unreadable key, a busy port. A restart does
// not fix any of them, so the unit lists it in RestartPreventExitStatus and
// the service stays failed with the error in the journal instead of
// restarting in a loop.
const exitConfig = 78

// missing lists absent SSH configuration. Proxy listeners still run so
// direct routes remain available when the server list is empty.
func (c config) missing() []string {
	if c.sshHost == "" || c.sshUser == "" {
		return []string{"ssh.servers"}
	}
	return nil
}

// loadStartupConfig validates the daemon YAML before startup touches state or opens listeners.
func loadStartupConfig(configPath, vpnNetworkPath string) (config, error) {
	cfg, err := loadConfigFile(configPath)
	if err != nil {
		return config{}, fmt.Errorf("load config: %w", err)
	}
	if vpnNetworkPath != "" {
		return config{}, errors.New("separate VPN network config is not supported; configure vpn.ikev2 in YAML")
	}
	if cfg.vpn != nil {
		if _, err := buildVPNNetworkSpec(cfg); err != nil {
			return config{}, fmt.Errorf("VPN network config: %w", err)
		}
	}
	return cfg, nil
}

func main() {
	zerolog.TimeFieldFormat = zerolog.TimeFormatUnix
	configPath := flag.String("config", "/etc/ssh-gate/config.yaml", "YAML configuration file")
	vpnNetworkPath := flag.String("vpn-network-config", "", "unsupported; configure vpn.ikev2 in the main YAML")
	flag.Parse()
	cfg, err := loadStartupConfig(*configPath, *vpnNetworkPath)
	if err != nil {
		// Logging cannot be set up yet: its level comes from this file. The
		// status still has to be the one the unit lists in
		// RestartPreventExitStatus, and zerolog's Fatal would exit 1 here,
		// making systemd restart a broken config forever.
		fmt.Fprintln(os.Stderr, err)
		os.Exit(exitConfig)
	}
	// log.Fatal is used only for startup errors.
	logs := setupLogging(parseLogLevel(cfg.logLevel), cfg.accessLog)
	defer logs.stop()
	zerolog.FatalExitFunc = logs.exitFatal

	if err := os.MkdirAll(cfg.dataDir, 0700); err != nil {
		log.Fatal().Err(err).Str("dir", cfg.dataDir).Msg("create data dir")
	}

	pubKey, err := EnsureSSHKeyPair(cfg.dataDir)
	if err != nil {
		log.Fatal().Err(err).Msg("ensure SSH key")
	}

	if _, err := os.Stat(filepath.Join(cfg.dataDir, firstRunDoneFile)); os.IsNotExist(err) {
		printFirstRun(pubKey, cfg)
		if err := os.WriteFile(filepath.Join(cfg.dataDir, firstRunDoneFile), nil, 0644); err != nil {
			log.Warn().Err(err).Msg("save first-run marker; the hint prints again on next start")
		}
	}

	status := newSDStatus()

	// Connection history is in-memory only: last 1000 connections / 10 minutes.
	tracker := NewConnTracker(1000, connHistoryMaxAge)

	// Buffered 1: the responder reports its death once, and the reporter
	// must never block even if the process is already winding down.
	vpnFatal := make(chan error, 1)
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	network, err := startManagedVPNNetwork(ctx, &cfg, vpnFatal)
	if err != nil {
		log.Fatal().Err(err).Msg("VPN network startup")
	}
	d, rules, servers, vpn, err := startServices(ctx, cfg, tracker, status, vpnFatal)
	if err != nil {
		if network != nil {
			cancel()
			err = errors.Join(err, network.Close())
		}
		if errors.Is(err, context.Canceled) && ctx.Err() != nil {
			log.Info().Err(err).Msg("startup stopped")
			return
		}
		if errors.Is(err, context.DeadlineExceeded) {
			log.Error().Err(err).Msg("start proxies")
			logs.stop()
			os.Exit(1)
		}
		log.Fatal().Err(err).Msg("start proxies")
	}
	stats, err := startStatsServer(cfg, d, tracker, vpn)
	if err != nil {
		for _, srv := range servers {
			_ = srv.StopAccept()
			srv.ForceClose()
		}
		d.stop()
		if network != nil {
			cancel()
			err = errors.Join(err, network.Close())
		}
		log.Fatal().Err(err).Msg("stats server")
	}
	if stats != nil {
		servers = append(servers, stats.server())
	}
	if len(cfg.sshServers) == 0 {
		log.Warn().Msg("no SSH servers configured; proxy listeners only serve direct routes")
		status.set(notConfiguredText([]string{"ssh.servers"}))
	}

	// Health/ready endpoint + Web UI.
	hs, err := NewHealthServer(cfg.healthAddr, d, tracker)
	if err != nil {
		for _, srv := range servers {
			_ = srv.StopAccept()
			srv.ForceClose()
		}
		d.stop()
		if network != nil {
			cancel()
			err = errors.Join(err, network.Close())
		}
		log.Fatal().Err(err).Msg("health server")
	}
	if network != nil {
		hs.SetPolicyRuleReady(network.Ready)
	}
	hs.AllowHosts(cfg.uiAllowedHosts)
	if rules != nil {
		hs.SetDNSStatus(rules.DNSStatus)
	}
	hs.Start()
	hs.SetReady(len(servers) > 0)
	servers = append(servers, server{Name: "health", StopAccept: hs.StopAccept, Drain: hs.Drain, ForceClose: hs.ForceClose})

	if rules != nil {
		rules.Start(ctx)
		if set, ok := d.(*sshDialerSet); ok {
			set.startHealthChecks(ctx, rules, cfg.healthURL, cfg.healthInterval, cfg.healthTimeout)
		}
	}
	readyCtx, cancelReady := context.WithTimeout(ctx, 3*time.Second)
	readyErr := waitVPNNetworkReady(readyCtx, network)
	cancelReady()
	var startupErr error
	if readyErr == nil && ctx.Err() == nil {
		status.ready()
	} else if ctx.Err() == nil {
		log.Error().Err(readyErr).Msg("VPN network not ready during startup")
		startupErr = readyErr
		cancel()
	}

	// A VPN serve loop that dies mid-run leaves clients connected to
	// nothing; keep running with half the product is worse than restarting.
	// Cancel as a signal would, drain through the same path, and let the
	// exit below carry the failure.
	var vpnErr error
	select {
	case <-ctx.Done():
	case vpnErr = <-vpnFatal:
		log.Error().Err(vpnErr).Msg("VPN stopped unexpectedly; shutting down")
		cancel()
	}
	log.Info().Msg("shutting down...")
	status.stop("Stopping, draining connections")
	hs.SetReady(false)
	// The signal ctx is already canceled; passing it to the servers would
	// skip the relay drain entirely. Give the drain its own deadline,
	// comfortably below compose's stop_grace_period (10 s).
	const shutdownDrainTimeout = 5 * time.Second
	drainCtx, cancelDrain := context.WithTimeout(context.Background(), shutdownDrainTimeout)
	defer cancelDrain()
	if err := shutdownServers(drainCtx, servers, rules, d); err != nil {
		log.Warn().Err(err).Msg("shutdown")
	}
	if network != nil {
		if err := network.Close(); err != nil {
			log.Warn().Err(err).Msg("VPN network shutdown")
		}
	}
	if vpnErr != nil || startupErr != nil {
		// A runtime failure, not a config one: exit 1 so systemd may
		// restart, where the unit treats exitConfig as terminal. os.Exit
		// skips the deferred logs.stop, so flush here; stop is idempotent.
		logs.stop()
		os.Exit(1)
	}
}

// configureDNS routes tunnel-destination resolution through the configured
// resolvers, inside the SSH tunnel. Direct destinations keep local DNS.
func configureDNS(rules *RuleEngine, cfg config, d dialer) {
	rules.SetCacheTTLs(cfg.dnsCacheTTL, cfg.dnsNegativeTTL)
	if cfg.dohHost != "" {
		rules.SetDOH(cfg.dohHost, d)
		return
	}
	rules.SetTunnelDNS(cfg.tunnelDNS, d)
}

// startDNSRelay binds and starts the client-facing DNS entry point that
// cfg.dnsRelay describes, or reports a nil relay when dns.relay is absent. It
// gets the SSH set directly, not the rule engine: this entry point must not
// borrow the proxy resolver, its cache or its local-fallback behaviour, and it
// never looks anything up on this host. NewDNSRelay binds every endpoint
// before this returns. observations carries DNS hints only in embedded VPN
// mode, where the responder reports which client owns which address; without
// the responder it stays nil and hints off.
func startDNSRelay(cfg config, set *sshDialerSet, observations *DNSObservations) (*DNSRelay, error) {
	if cfg.dnsRelay == nil {
		return nil, nil
	}
	relay, err := NewDNSRelay(*cfg.dnsRelay, set, observations)
	if err != nil {
		return nil, err
	}
	relay.Start()
	return relay, nil
}

func waitVPNNetworkReady(ctx context.Context, network *vpnNetwork) error {
	if network == nil {
		return ctx.Err()
	}
	ticker := time.NewTicker(20 * time.Millisecond)
	defer ticker.Stop()
	for {
		if network.Ready() {
			return ctx.Err()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
		}
	}
}

func startServices(ctx context.Context, cfg config, tracker *ConnTracker, status *sdStatus, vpnFatal chan<- error) (dialer, *RuleEngine, []server, *vpnServer, error) {
	if err := ctx.Err(); err != nil {
		return nil, nil, nil, nil, err
	}
	return startProxies(ctx, cfg, tracker, status, vpnFatal)
}

// startProxies starts the SSH dialer and proxy listeners. vpnFatal carries an
// unexpected IKEv2 serve-loop failure to main when the channel is non-nil.
func startProxies(ctx context.Context, cfg config, tracker *ConnTracker, status *sdStatus, vpnFatal chan<- error) (dialer, *RuleEngine, []server, *vpnServer, error) {
	// One observer tracks which VPN client owns which address. The embedded
	// responder reports lease events directly, so relay and transparent
	// resolve a client's name only to the address that client holds.
	var leaseObserver *DNSObservations
	leasePool := netip.Prefix{}
	if cfg.vpn != nil {
		leasePool = cfg.vpn.pool
	}
	if leasePool.IsValid() {
		var err error
		leaseObserver, err = openAddressReleaseState(cfg.dataDir, cfg.dnsCacheTTL, leasePool)
		if err != nil {
			return nil, nil, nil, nil, fmt.Errorf("load VPN address state: %w", err)
		}
	}
	var entryObserver *DNSObservations
	if cfg.vpn != nil {
		entryObserver = leaseObserver
	}
	set := &sshDialerSet{}
	hostKeys := &hostKeyStore{path: filepath.Join(cfg.dataDir, sshKnownHostsFile)}
	var monitors []*sshDialer
	for _, serverCfg := range cfg.sshServers {
		quota := newServerQuota(serverCfg.maxClientTunnels, serverCfg.maxPendingOpens, serverCfg.maxPendingServiceOpens)
		pool := &sshTransportPool{id: serverCfg.id, host: serverCfg.host, port: serverCfg.port, user: serverCfg.user, healthURL: cfg.healthURL, quota: quota, health: newServerHealth(cfg.passiveMaxFails, cfg.passiveFailTimeout, cfg.passiveUnhealthyPeriod, cfg.healthMaxFails, cfg.healthSuccesses)}
		for slot := 0; slot < serverCfg.transports; slot++ {
			dcfg := sshDialerCfg{
				host: serverCfg.host, port: serverCfg.port, user: serverCfg.user,
				keyPath: filepath.Join(cfg.dataDir, sshKeyFile), serverID: serverCfg.id, transportSlot: slot, hostKeys: hostKeys,
				openQuota:       quota,
				keepalivePeriod: cfg.sshKeepalivePeriod, keepaliveInterval: cfg.sshKeepaliveInterval,
				keepaliveProbes: cfg.sshKeepaliveProbes, tracker: tracker, dialTimeout: cfg.dialTimeout,
			}
			slotID := slot
			dcfg.onStatus = func(st tunnelStatus) {
				status.set(fmt.Sprintf("%s slot %d: %s", dcfg.serverID, dcfg.transportSlot, statusText(dcfg, st)))
				event := log.Info().Str("server_id", dcfg.serverID).Int("slot", dcfg.transportSlot).Str("state", st.State)
				if st.Err != nil {
					event = event.Err(st.Err)
				}
				event.Msg("SSH transport state changed")
				if st.State == stateReconnecting {
					pool.transportFailed(slotID)
				}
			}
			d, err := newSSHDialer(dcfg)
			if err != nil {
				for _, slot := range pool.slots {
					slot.dialer.stop()
				}
				set.stop()
				return nil, nil, nil, nil, fmt.Errorf("SSH transport %s: %w", serverCfg.id, err)
			}
			pool.slots = append(pool.slots, &transportSlot{dialer: d, index: slot})
			monitors = append(monitors, d)
		}
		set.pools = append(set.pools, pool)
	}
	rules, err := NewRuleEngine(cfg.directRules)
	if err != nil {
		set.stop()
		return nil, nil, nil, nil, fmt.Errorf("rule engine: %w", err)
	}
	configureDNS(rules, cfg, set)
	for _, d := range monitors {
		d.start()
	}
	log.Info().Str("mode", rules.DNSStatus().Mode).Strs("tunnel_dns", cfg.tunnelDNS).Msg("DNS resolvers configured")
	opener := &Opener{rules: rules, d: set, family: cfg.directIPFamily, dialTimeout: cfg.dialTimeout, hashKey: cfg.balancingHashKey, maxAttempts: cfg.retryMaxAttempts}
	var servers []server
	cleanup := func() {
		for _, srv := range servers {
			_ = srv.StopAccept()
			srv.ForceClose()
		}
		rules.Stop()
		set.stop()
	}
	if contains(cfg.proxyModes, "socks5") {
		for _, addr := range cfg.socks5Addrs {
			s5, err := NewSOCKS5Server(addr, opener)
			if err != nil {
				cleanup()
				return nil, nil, nil, nil, fmt.Errorf("SOCKS5 server %s: %w", addr, err)
			}
			s5.Start()
			servers = append(servers, server{Name: "SOCKS5 " + addr, StopAccept: s5.StopAccept, Drain: s5.Drain, ForceClose: s5.ForceClose})
		}
	}
	if contains(cfg.proxyModes, "http") {
		for _, addr := range cfg.httpAddrs {
			hp, err := NewHTTPProxyServer(addr, opener)
			if err != nil {
				cleanup()
				return nil, nil, nil, nil, fmt.Errorf("HTTP proxy %s: %w", addr, err)
			}
			hp.Start()
			servers = append(servers, server{Name: "HTTP " + addr, StopAccept: hp.StopAccept, Drain: hp.Drain, ForceClose: hp.ForceClose})
		}
	}
	// The DNS entry point stays off without dns.relay. With it the relay is an
	// ordinary member of the shutdown list: StopAccept, Drain, ForceClose, so the
	// common shutdown keeps SSH up until the queries it accepted are answered.
	relay, err := startDNSRelay(cfg, set, entryObserver)
	if err != nil {
		cleanup()
		return nil, nil, nil, nil, fmt.Errorf("DNS relay: %w", err)
	}
	if relay != nil {
		servers = append(servers, server{Name: "DNS relay " + strings.Join(relay.Addrs(), ", "), StopAccept: relay.StopAccept, Drain: relay.Drain, ForceClose: relay.ForceClose})
	}
	// The transparent entry is opt-in like dns.relay and independent of it.
	// Start opens every listener synchronously before this process
	// reports readiness - a refusal, whether the platform has no
	// IP_TRANSPARENT, the privilege is missing or only part of the list
	// opened, is a startup error with the sockets it opened already closed,
	// never a warning next to a ready process.
	if cfg.transparent != nil {
		tsrv, err := NewTransparentServer(*cfg.transparent, opener, entryObserver)
		if err != nil {
			cleanup()
			return nil, nil, nil, nil, fmt.Errorf("transparent TCP entry: %w", err)
		}
		if err := tsrv.Start(); err != nil {
			cleanup()
			return nil, nil, nil, nil, fmt.Errorf("transparent TCP entry: %w", err)
		}
		servers = append(servers, server{Name: "transparent TCP " + strings.Join(cfg.transparent.Listen, ", "), StopAccept: tsrv.StopAccept, Drain: tsrv.Drain, ForceClose: tsrv.ForceClose})
	}
	var vpn *vpnServer
	readyCtx, cancelReady := context.WithTimeout(ctx, 3*time.Second)
	if cfg.vpn != nil {
		err = waitVPNNetworkReady(readyCtx, cfg.vpn.network)
	}
	cancelReady()
	if err != nil {
		cleanup()
		return nil, nil, nil, nil, fmt.Errorf("VPN network not ready: %w", err)
	}
	if cfg.vpn != nil {
		// The responder joins the shutdown list first: its IKE sockets and
		// TUN close at StopAccept, before any Drain runs, so the entry
		// points keep draining accepted flows over transports SSH still
		// holds open. Construction is synchronous - TUN open and IKE bind
		// happen inside the factory - so a failure here is a startup error
		// and this process never reports ready without its VPN.
		vpn, err = startVPNServer(*cfg.vpn, leaseObserver, vpnFactory, func(err error) {
			if vpnFatal != nil {
				vpnFatal <- err
			}
		})
		if err != nil {
			cleanup()
			return nil, nil, nil, nil, fmt.Errorf("IKEv2 VPN server: %w", err)
		}
		servers = append([]server{vpn.server()}, servers...)
	}
	return set, rules, servers, vpn, nil
}

func shutdownServers(ctx context.Context, servers []server, rules *RuleEngine, d dialer) error {
	var errs []error
	for _, s := range servers {
		if err := s.StopAccept(); err != nil {
			errs = append(errs, fmt.Errorf("%s stop: %w", s.Name, err))
		}
	}
	if err := drainServers(ctx, servers); err != nil {
		errs = append(errs, err)
		for _, s := range servers {
			s.ForceClose()
		}
	}
	// Accepted work keeps DNS and SSH alive until drain completes or the
	// common deadline forces every client closed.
	if rules != nil {
		rules.Stop()
	}
	d.stop()
	cleanup, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	if err := drainServers(cleanup, servers); err != nil {
		errs = append(errs, err)
	}
	if rules != nil {
		if err := rules.dns.waitStopped(cleanup); err != nil {
			errs = append(errs, fmt.Errorf("DNS cleanup: %w", err))
		}
	}
	if owner, ok := d.(interface{ waitStopped(context.Context) error }); ok {
		if err := owner.waitStopped(cleanup); err != nil {
			errs = append(errs, fmt.Errorf("SSH cleanup: %w", err))
		}
	}
	return errors.Join(errs...)
}

func drainServers(ctx context.Context, servers []server) error {
	results := make(chan error, len(servers))
	for _, s := range servers {
		go func() {
			err := s.Drain(ctx)
			if err != nil {
				err = fmt.Errorf("%s drain: %w", s.Name, err)
			}
			results <- err
		}()
	}
	var errs []error
	for range servers {
		if err := <-results; err != nil {
			errs = append(errs, err)
		}
	}
	return errors.Join(errs...)
}

func loadConfigFile(path string) (config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return config{}, fmt.Errorf("read %s: %w", path, err)
	}
	var raw fileConfig
	raw.SSH.Keepalive.Period = "10s"
	raw.SSH.Keepalive.Interval = "1s"
	raw.SSH.Keepalive.Probes = 5
	raw.Routing.Direct.IPFamily = "both"
	raw.Balancing.Retry.Timeout = "30s"
	raw.Balancing.HashKey = "client_ip_destination"
	raw.Balancing.Retry.MaxAttempts = 3
	raw.Balancing.Passive.MaxFails = 3
	raw.Balancing.Passive.FailTimeout = "30s"
	raw.Balancing.Passive.UnhealthyPeriod = "30s"
	raw.Health.Listen = "127.0.0.1:9090"
	raw.Health.URL = "https://www.youtube.com"
	raw.Health.Interval = "10s"
	raw.Health.Timeout = "5s"
	raw.Health.MaxFails = 3
	raw.Health.Successes = 2
	raw.DNS.Cache.Positive = "30s"
	raw.DNS.Cache.Negative = "10s"
	raw.Logging.Level = "info"
	raw.Logging.Access = true
	raw.Storage.Directory = "/data"
	dec := yaml.NewDecoder(strings.NewReader(string(data)))
	dec.KnownFields(true)
	if err := dec.Decode(&raw); err != nil {
		return config{}, fmt.Errorf("parse %s: %w", path, err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		if err == nil {
			return config{}, fmt.Errorf("parse %s: multiple YAML documents are not supported", path)
		}
		return config{}, fmt.Errorf("parse %s: %w", path, err)
	}

	if raw.Proxy.SOCKS5 == nil && raw.Proxy.HTTP == nil && raw.DNS.Relay == nil && raw.Proxy.Transparent == nil {
		// dns.relay and proxy.transparent are entry points in their own right:
		// a host that only carries DNS or intercepted TCP for a tunnel has no
		// proxy listener to configure.
		return config{}, errors.New("at least one of proxy.socks5, proxy.http, proxy.transparent or dns.relay must be configured")
	}
	var modes, socks, httpAddrs []string
	if raw.Proxy.SOCKS5 != nil {
		modes = append(modes, "socks5")
		socks = raw.Proxy.SOCKS5.Listen
	}
	if raw.Proxy.HTTP != nil {
		modes = append(modes, "http")
		httpAddrs = raw.Proxy.HTTP.Listen
	}
	validateAddrs := func(name string, addrs []string) error {
		if len(addrs) == 0 {
			return fmt.Errorf("%s.listen must contain at least one address", name)
		}
		for _, a := range addrs {
			if err := validateHostPort(a); err != nil {
				return fmt.Errorf("invalid %s.listen address %q: %w", name, a, err)
			}
		}
		return nil
	}
	if raw.Proxy.SOCKS5 != nil {
		if err := validateAddrs("proxy.socks5", socks); err != nil {
			return config{}, err
		}
	}
	if raw.Proxy.HTTP != nil {
		if err := validateAddrs("proxy.http", httpAddrs); err != nil {
			return config{}, err
		}
	}
	family, err := parseIPFamily(raw.Routing.Direct.IPFamily)
	if err != nil {
		return config{}, fmt.Errorf("routing.direct.ip_family: %w", err)
	}
	period, err := parseKeepalivePeriod(raw.SSH.Keepalive.Period)
	if err != nil {
		return config{}, fmt.Errorf("ssh.keepalive.period: %w", err)
	}
	interval, err := parseKeepaliveInterval(raw.SSH.Keepalive.Interval)
	if err != nil {
		return config{}, fmt.Errorf("ssh.keepalive.interval: %w", err)
	}
	if raw.SSH.Keepalive.Probes < 0 {
		return config{}, errors.New("ssh.keepalive.probes must be non-negative")
	}
	dialTimeout, err := parseDialTimeout(raw.Balancing.Retry.Timeout)
	if err != nil {
		return config{}, fmt.Errorf("balancing.retry.timeout: %w", err)
	}
	if dialTimeout >= connHistoryMaxAge {
		return config{}, fmt.Errorf("balancing.retry.timeout %s: must be below %s (connection history window)", dialTimeout, connHistoryMaxAge)
	}
	if raw.Balancing.Retry.MaxAttempts < 1 || raw.Balancing.Retry.MaxAttempts > 3 {
		return config{}, errors.New("balancing.retry.max_attempts must be between 1 and 3")
	}
	if raw.Balancing.HashKey != "client_ip_destination" && raw.Balancing.HashKey != "client_ip" {
		return config{}, errors.New("balancing.hash_key must be client_ip_destination or client_ip")
	}
	for name, value := range map[string]string{"balancing.passive.fail_timeout": raw.Balancing.Passive.FailTimeout, "balancing.passive.unhealthy_period": raw.Balancing.Passive.UnhealthyPeriod, "health.interval": raw.Health.Interval, "health.timeout": raw.Health.Timeout} {
		d, e := time.ParseDuration(value)
		if e != nil || d <= 0 {
			return config{}, fmt.Errorf("%s must be a positive duration", name)
		}
	}
	passiveFailTimeout, _ := time.ParseDuration(raw.Balancing.Passive.FailTimeout)
	passiveUnhealthyPeriod, _ := time.ParseDuration(raw.Balancing.Passive.UnhealthyPeriod)
	healthInterval, _ := time.ParseDuration(raw.Health.Interval)
	healthTimeout, _ := time.ParseDuration(raw.Health.Timeout)
	if raw.Balancing.Passive.MaxFails < 1 || raw.Health.MaxFails < 1 || raw.Health.Successes < 1 {
		return config{}, errors.New("balancing.passive.max_fails, health.max_fails, and health.successes must be positive")
	}
	if raw.Storage.Directory == "" {
		return config{}, errors.New("storage.directory cannot be empty")
	}
	if err := validateHostPort(raw.Health.Listen); err != nil {
		return config{}, fmt.Errorf("health.listen: %w", err)
	}
	if raw.Health.URL == "" {
		return config{}, errors.New("health.url cannot be empty")
	}
	probeURL, err := url.ParseRequestURI(raw.Health.URL)
	if err != nil {
		return config{}, fmt.Errorf("health.url: %w", err)
	}
	if probeURL.Scheme != "https" || probeURL.Host == "" {
		return config{}, errors.New("health.url must be an absolute HTTPS URL")
	}
	if raw.Logging.Level != "debug" && raw.Logging.Level != "info" && raw.Logging.Level != "warn" && raw.Logging.Level != "error" {
		return config{}, fmt.Errorf("logging.level %q is invalid", raw.Logging.Level)
	}
	seen := map[string]bool{}
	for i, srv := range raw.SSH.Servers {
		if srv.ID == "" || srv.Host == "" || srv.User == "" {
			return config{}, fmt.Errorf("ssh.servers[%d] requires id, host, and user", i)
		}
		if strings.TrimSpace(srv.ID) != srv.ID || strings.ContainsAny(srv.ID, " \t\r\n#") {
			return config{}, fmt.Errorf("ssh.servers[%d].id cannot contain whitespace or #", i)
		}
		if seen[srv.ID] {
			return config{}, fmt.Errorf("duplicate ssh server id %q", srv.ID)
		}
		seen[srv.ID] = true
		if srv.Port == 0 {
			raw.SSH.Servers[i].Port = 22
		} else if err := validatePort(srv.Port); err != nil {
			return config{}, fmt.Errorf("ssh.servers[%d].port: %w", i, err)
		}
		if ip := net.ParseIP(strings.Trim(srv.Host, "[]")); ip != nil && ip.To4() == nil {
			return config{}, fmt.Errorf("ssh.servers[%d].host: IPv4 only; use IPv4 or a name with an A record", i)
		}
		if srv.Transports == 0 {
			raw.SSH.Servers[i].Transports = 4
		} else if srv.Transports < 1 {
			return config{}, fmt.Errorf("ssh.servers[%d].transports must be positive", i)
		}
		limits := &raw.SSH.Servers[i].Limits
		if limits.MaxClientTunnels == 0 {
			limits.MaxClientTunnels = 4096
		}
		if limits.MaxPendingOpens == 0 {
			limits.MaxPendingOpens = 256
		}
		if limits.MaxPendingServiceOpens == 0 {
			limits.MaxPendingServiceOpens = 256
		}
		if limits.MaxClientTunnels < 1 || limits.MaxPendingOpens < 1 || limits.MaxPendingServiceOpens < 1 {
			return config{}, fmt.Errorf("ssh.servers[%d].limits must be positive", i)
		}
	}
	var host, user string
	port := 22
	serverConfigs := make([]sshServerConfig, 0, len(raw.SSH.Servers))
	if len(raw.SSH.Servers) > 0 {
		host = raw.SSH.Servers[0].Host
		user = raw.SSH.Servers[0].User
		port = raw.SSH.Servers[0].Port
	}
	for _, srv := range raw.SSH.Servers {
		serverConfigs = append(serverConfigs, sshServerConfig{
			id: srv.ID, host: srv.Host, port: srv.Port, user: srv.User,
			transports: srv.Transports, maxClientTunnels: srv.Limits.MaxClientTunnels,
			maxPendingOpens: srv.Limits.MaxPendingOpens, maxPendingServiceOpens: srv.Limits.MaxPendingServiceOpens,
		})
	}
	dnsCacheTTL, err := time.ParseDuration(raw.DNS.Cache.Positive)
	if err != nil || dnsCacheTTL <= 0 {
		return config{}, errors.New("dns.cache.positive must be a positive duration")
	}
	dnsNegativeTTL, err := time.ParseDuration(raw.DNS.Cache.Negative)
	if err != nil || dnsNegativeTTL <= 0 {
		return config{}, errors.New("dns.cache.negative must be a positive duration")
	}
	var tunnelDNS []string
	dohHost := raw.DNS.Tunnel.DOHHost
	if err := validateDOHHost(dohHost); err != nil {
		return config{}, fmt.Errorf("dns.tunnel.doh_host: %w", err)
	}
	if dohHost != "" && len(raw.DNS.Tunnel.Servers) > 0 {
		return config{}, errors.New("dns.tunnel.doh_host and dns.tunnel.servers are mutually exclusive")
	}
	if dohHost == "" {
		rawServers := raw.DNS.Tunnel.Servers
		if len(rawServers) == 0 {
			rawServers = []string{"1.1.1.1", "8.8.8.8"}
		}
		tunnelDNS, err = parseTunnelDNS(strings.Join(rawServers, ","))
		if err != nil {
			return config{}, fmt.Errorf("dns.tunnel.servers: %w", err)
		}
	}
	var dnsRelay *DNSRelayConfig
	if raw.DNS.Relay != nil {
		dnsRelay, err = parseDNSRelay(*raw.DNS.Relay, dohHost, tunnelDNS, raw.Balancing.HashKey, raw.Balancing.Retry.MaxAttempts)
		if err != nil {
			return config{}, err
		}
	}
	var transparent *TransparentConfig
	if raw.Proxy.Transparent != nil {
		transparent, err = parseTransparent(*raw.Proxy.Transparent)
		if err != nil {
			return config{}, err
		}
	}
	var vpnCfg *vpnIKEv2Config
	if raw.VPN.IKEv2 != nil {
		vpnCfg, err = parseVPNIKEv2(*raw.VPN.IKEv2)
		if err != nil {
			return config{}, err
		}
		if dnsRelay == nil || transparent == nil {
			return config{}, errors.New("vpn.ikev2 requires dns.relay and proxy.transparent: VPN clients reach this host only through them")
		}
		// One managed observer keys leases and DNS hints by the pool address,
		// so all three names of the client network must be one prefix.
		if len(dnsRelay.AllowedClients) != 1 || dnsRelay.AllowedClients[0].Masked() != vpnCfg.pool {
			return config{}, fmt.Errorf("vpn.ikev2.pool %s must be the single dns.relay.allowed_clients prefix", vpnCfg.pool)
		}
		if len(transparent.AllowedClients) != 1 || transparent.AllowedClients[0].Masked() != vpnCfg.pool {
			return config{}, fmt.Errorf("vpn.ikev2.pool %s must be the single proxy.transparent.allowed_clients prefix", vpnCfg.pool)
		}
	}
	var statsCfg *statsConfig
	if raw.Stats != nil {
		if vpnCfg == nil {
			return config{}, errors.New("stats requires vpn.ikev2")
		}
		if raw.Stats.Listen != statsListenAddress {
			return config{}, fmt.Errorf("stats.listen must be %s", statsListenAddress)
		}
		if vpnCfg.pool != statsVPNPrefix {
			return config{}, fmt.Errorf("stats requires vpn.ikev2.pool %s", statsVPNPrefix)
		}
		hasStatsDNSRecord := false
		for _, record := range dnsRelay.LocalRecords {
			if record.Name == statsHostName+"." && record.IPv4 == statsVPNAddress {
				hasStatsDNSRecord = true
				break
			}
		}
		if !hasStatsDNSRecord {
			return config{}, fmt.Errorf("stats requires dns.relay.local_records %s -> %s", statsHostName, statsVPNAddress)
		}
		if raw.Stats.CertFile == "" {
			return config{}, errors.New("stats.cert_file is required")
		}
		if raw.Stats.KeyFile == "" {
			return config{}, errors.New("stats.key_file is required")
		}
		seen := make(map[string]struct{}, len(raw.Stats.AdminClientIDs))
		adminIDs := append([]string(nil), raw.Stats.AdminClientIDs...)
		for _, id := range adminIDs {
			if err := validateStatsClientID(id); err != nil {
				return config{}, fmt.Errorf("stats.admin_client_ids: %w", err)
			}
			if _, ok := seen[id]; ok {
				return config{}, fmt.Errorf("stats.admin_client_ids: duplicate client ID %q", id)
			}
			seen[id] = struct{}{}
		}
		statsCfg = &statsConfig{
			listen: raw.Stats.Listen, certFile: raw.Stats.CertFile,
			keyFile: raw.Stats.KeyFile, clientCAFile: vpnCfg.clientCAFile,
			adminClientIDs: adminIDs,
		}
	}
	return config{sshServers: serverConfigs, sshHost: host, sshPort: port, sshUser: user, dataDir: raw.Storage.Directory, proxyModes: modes, socks5Addrs: socks, httpAddrs: httpAddrs, directRules: raw.Routing.Direct.Rules, directIPFamily: family, dohHost: dohHost, tunnelDNS: tunnelDNS, dnsCacheTTL: dnsCacheTTL, dnsNegativeTTL: dnsNegativeTTL, dnsRelay: dnsRelay, transparent: transparent, vpn: vpnCfg, stats: statsCfg, healthAddr: raw.Health.Listen, sshKeepalivePeriod: period, sshKeepaliveInterval: interval, sshKeepaliveProbes: raw.SSH.Keepalive.Probes, dialTimeout: dialTimeout, uiAllowedHosts: raw.UI.AllowedHosts, logLevel: raw.Logging.Level, accessLog: raw.Logging.Access, balancingHashKey: raw.Balancing.HashKey, retryMaxAttempts: raw.Balancing.Retry.MaxAttempts, passiveMaxFails: raw.Balancing.Passive.MaxFails, passiveFailTimeout: passiveFailTimeout, passiveUnhealthyPeriod: passiveUnhealthyPeriod, healthURL: raw.Health.URL, healthInterval: healthInterval, healthTimeout: healthTimeout, healthMaxFails: raw.Health.MaxFails, healthSuccesses: raw.Health.Successes}, nil
}

func validateStatsClientID(id string) error {
	if len(id) < 2 {
		return errors.New("client-id is too short")
	}
	if len(id) > 51 {
		return errors.New("client-id is too long for the VPN certificate common name")
	}
	for i := 0; i < len(id); i++ {
		c := id[i]
		valid := c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-'
		if !valid {
			return errors.New("client-id contains a disallowed character")
		}
	}
	isAlphaNumeric := func(c byte) bool {
		return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
	}
	if !isAlphaNumeric(id[0]) || !isAlphaNumeric(id[len(id)-1]) {
		return errors.New("client-id must start and end with a letter or digit")
	}
	if strings.Contains(id, "..") || strings.Contains(id, "--") {
		return errors.New("client-id contains a repeated separator")
	}
	if strings.HasSuffix(id, ".vpn.ssh-gate") {
		return errors.New("client-id must not include the .vpn.ssh-gate certificate suffix")
	}
	return nil
}

// parseDNSRelay turns the optional dns.relay block into the relay configuration.
// The resolvers are not a second list here: they stay in dns.tunnel.servers, the
// addresses the proxies already ask, so one list cannot drift away from the
// other. Everything that would leave this entry point with nothing to ask, or
// with no reason to refuse a stranger, is rejected while the file is read -
// before a port is opened, and with the usual EX_CONFIG status.
func parseDNSRelay(raw dnsRelayFile, dohHost string, tunnelDNS []string, hashKey string, maxAttempts int) (*DNSRelayConfig, error) {
	if dohHost != "" {
		// DoH replaces the IP:port resolvers this entry point dials through SSH, so
		// there would be nothing for it to dial. The two are refused together instead
		// of one of them being silently preferred.
		return nil, errors.New("dns.relay cannot be combined with dns.tunnel.doh_host in this version")
	}
	if len(raw.Listen) == 0 {
		return nil, errors.New("dns.relay.listen must contain at least one ip:port")
	}
	if len(raw.AllowedClients) == 0 {
		return nil, errors.New("dns.relay.allowed_clients must contain at least one restricted IPv4 prefix")
	}
	cfg := DNSRelayConfig{Listen: append([]string(nil), raw.Listen...), HashKey: hashKey, MaxAttempts: maxAttempts}
	for _, listen := range raw.Listen {
		// The constructor's own rule, applied here: a name would put the system
		// resolver in front of a service meant to keep DNS off this host, and a
		// wildcard endpoint would serve every address the machine has.
		ap, err := dnsRelayListenEndpoint(listen)
		if err != nil {
			return nil, fmt.Errorf("dns.relay.listen: %w", err)
		}
		if ap.Port() == 0 {
			return nil, fmt.Errorf("dns.relay.listen %s: port 0 only names an ephemeral port for a test", ap)
		}
	}
	for _, entry := range raw.AllowedClients {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("dns.relay.allowed_clients %q: want an IPv4 prefix such as 10.77.0.0/24", entry)
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("dns.relay.allowed_clients %s: this release lists IPv4 clients only", p)
		}
		if p.Bits() == 0 || p.Addr().IsUnspecified() {
			return nil, fmt.Errorf("dns.relay.allowed_clients %s: a prefix covering every address makes this an open resolver", p)
		}
		cfg.AllowedClients = append(cfg.AllowedClients, p)
	}
	localRecords := make([]DNSLocalRecord, 0, len(raw.LocalRecords))
	for i, record := range raw.LocalRecords {
		addr, err := netip.ParseAddr(record.IPv4)
		if err != nil {
			return nil, fmt.Errorf("dns.relay.local_records[%d].ipv4: %w", i, err)
		}
		localRecords = append(localRecords, DNSLocalRecord{Name: record.Name, IPv4: addr})
	}
	normalizedRecords, err := normalizeDNSLocalRecords(localRecords, cfg.AllowedClients)
	if err != nil {
		return nil, err
	}
	cfg.LocalRecords = normalizedRecords
	for _, server := range tunnelDNS {
		// parseTunnelDNS has already refused names and bad ports; the relay also
		// needs IPv4, the family this entry point listens and allows in.
		ap, err := netip.ParseAddrPort(server)
		if err != nil || !ap.Addr().Is4() || ap.Addr().IsUnspecified() || ap.Port() == 0 {
			return nil, fmt.Errorf("dns.relay needs dns.tunnel.servers as IPv4 endpoints, %q is not one", server)
		}
		cfg.Upstreams = append(cfg.Upstreams, ap)
	}
	if len(cfg.Upstreams) == 0 {
		return nil, errors.New("dns.relay needs a resolver: dns.tunnel.servers is empty")
	}
	return &cfg, nil
}

// parseTransparent turns the optional proxy.transparent block into the entry
// configuration. Everything that would leave the entry serving more than the
// operator meant, or unable to serve anything, is refused while the file is
// read - before a socket is opened and with the usual EX_CONFIG status.
//
// The bind is deliberately the IPv4 wildcard with a fixed port: the kernel
// matches a transparent socket by its bound address, and this entry receives
// flows whose original destination is any IPv4 address, so a concrete bind
// would silently serve only flows for that one address (the plan's first
// draft spelled it "10.77.0.1:15001", which cannot intercept arbitrary
// destinations). The wildcard is not a public port: unmarked traffic never
// reaches this socket (see the marking rule in deploy/vpn/transparent/
// README.md), the firewall has to drop direct access to it from every other
// interface, and allowed_clients still refuses every wrong source. DNS keeps
// the opposite rule - dns.relay.listen must stay a concrete address, because
// a wildcard there really would answer on every interface.
func parseTransparent(raw transparentFile) (*TransparentConfig, error) {
	if len(raw.Listen) == 0 {
		return nil, errors.New("proxy.transparent.listen must contain at least one 0.0.0.0:<port>")
	}
	cfg := TransparentConfig{}
	for _, listen := range raw.Listen {
		host, port, err := net.SplitHostPort(listen)
		if err != nil {
			return nil, fmt.Errorf("proxy.transparent.listen %q: %w (want 0.0.0.0:<port>)", listen, err)
		}
		if host != "0.0.0.0" {
			return nil, fmt.Errorf("proxy.transparent.listen %q: a transparent entry intercepts arbitrary destinations, so the bind has to be the IPv4 wildcard 0.0.0.0 with a fixed port; access stays restricted by the firewall rules and allowed_clients, not by this address", listen)
		}
		n, err := strconv.Atoi(port)
		if err != nil || validatePort(n) != nil {
			return nil, fmt.Errorf("proxy.transparent.listen %q: port must be numeric, between 1 and 65535", listen)
		}
		cfg.Listen = append(cfg.Listen, listen)
	}
	if len(raw.AllowedClients) == 0 {
		return nil, errors.New("proxy.transparent.allowed_clients must contain at least one restricted IPv4 prefix")
	}
	for _, entry := range raw.AllowedClients {
		p, err := netip.ParsePrefix(entry)
		if err != nil {
			return nil, fmt.Errorf("proxy.transparent.allowed_clients %q: want an IPv4 prefix such as 10.77.0.0/24", entry)
		}
		if !p.Addr().Is4() {
			return nil, fmt.Errorf("proxy.transparent.allowed_clients %s: this release lists IPv4 clients only", p)
		}
		if p.Bits() == 0 || p.Addr().IsUnspecified() {
			return nil, fmt.Errorf("proxy.transparent.allowed_clients %s: a prefix covering every address opens the entry to the world", p)
		}
		cfg.AllowedClients = append(cfg.AllowedClients, p)
	}
	for _, entry := range raw.DeniedDestinations {
		// The entry already refuses private, loopback, multicast, reserved and
		// own-interface destinations; this list adds the networks only the
		// operator knows about, and a typo there must not widen access.
		p, err := netip.ParsePrefix(entry)
		if err != nil || !p.Addr().Is4() {
			return nil, fmt.Errorf("proxy.transparent.denied_destinations %q: want an IPv4 network such as 198.19.0.0/24", entry)
		}
		cfg.DeniedDestinations = append(cfg.DeniedDestinations, p)
	}
	return &cfg, nil
}

// parseVPNIKEv2 turns the optional vpn.ikev2 block into the responder
// configuration. The values are checked where the file is read - before any
// TUN is opened or socket bound - so a typo costs a startup error, not a
// half-running VPN. The match with the two entry points' client prefixes runs
// in the caller because it needs their parsed forms.
func parseVPNIKEv2(raw vpnIKEv2File) (*vpnIKEv2Config, error) {
	cfg := &vpnIKEv2Config{
		id:           strings.TrimSpace(raw.ID),
		certFile:     strings.TrimSpace(raw.CertFile),
		keyFile:      strings.TrimSpace(raw.KeyFile),
		clientCAFile: strings.TrimSpace(raw.ClientCAFile),
		tun:          strings.TrimSpace(raw.Tun),
	}
	cfg.rule = policyRuleSpec{mark: 1, table: 100, pref: 100}
	if raw.Mark != nil {
		cfg.rule.mark = *raw.Mark
	}
	if raw.Table != nil {
		cfg.rule.table = *raw.Table
	}
	if raw.Pref != nil {
		cfg.rule.pref = *raw.Pref
	}
	if cfg.rule.mark == 0 {
		return nil, errors.New("vpn.ikev2.mark must be nonzero")
	}
	if cfg.rule.table == 0 || cfg.rule.table > 252 {
		return nil, errors.New("vpn.ikev2.table must be in 1..252")
	}
	if cfg.rule.pref >= 32766 {
		return nil, errors.New("vpn.ikev2.pref must precede the main routing rule (less than 32766)")
	}
	if raw.Listen == "" {
		return nil, errors.New("vpn.ikev2.listen is required: the numeric address IKEv2 binds (500/4500 UDP)")
	}
	listen, err := netip.ParseAddr(raw.Listen)
	if err != nil || listen.Zone() != "" {
		return nil, fmt.Errorf("vpn.ikev2.listen %q: want a numeric IP address, not a name", raw.Listen)
	}
	cfg.listen = listen
	if raw.PublicIP != "" {
		public, perr := netip.ParseAddr(raw.PublicIP)
		if perr != nil || public.Zone() != "" || public.IsUnspecified() {
			return nil, fmt.Errorf("vpn.ikev2.public_ip %q: want the numeric address clients reach this server on", raw.PublicIP)
		}
		cfg.publicIP = public
	}
	if cfg.id == "" {
		return nil, errors.New("vpn.ikev2.id is required: the identity presented to clients, normally the certificate's name")
	}
	// This mode has no PSK key: peers authenticate with certificates, so the
	// server needs its certificate and key, and refusing their absence here
	// keeps veepin's own constructor check unreachable from a parsed file.
	if cfg.certFile == "" || cfg.keyFile == "" {
		return nil, errors.New("vpn.ikev2.cert_file and vpn.ikev2.key_file are required: embedded clients authenticate with certificates")
	}
	// The client CA belongs to the same requirement: without it the
	// responder starts, trusts no client certificate chain, and rejects
	// every client - a ready process serving nobody.
	if cfg.clientCAFile == "" {
		return nil, errors.New("vpn.ikev2.client_ca_file is required: the responder verifies client certificates against this CA; without it every client is rejected")
	}
	if raw.Pool == "" {
		return nil, errors.New("vpn.ikev2.pool is required: the IPv4 client pool in CIDR form, for example 10.77.0.0/24")
	}
	pool, err := netip.ParsePrefix(raw.Pool)
	if err != nil {
		return nil, fmt.Errorf("vpn.ikev2.pool %q: want an IPv4 prefix in CIDR form", raw.Pool)
	}
	if !pool.Addr().Is4() {
		return nil, fmt.Errorf("vpn.ikev2.pool %s: this release assigns IPv4 clients only", pool)
	}
	if pool.Bits() == 0 || pool.Addr().IsUnspecified() {
		return nil, fmt.Errorf("vpn.ikev2.pool %s: a pool covering every address cannot name VPN clients", pool)
	}
	if pool.Addr() != pool.Masked().Addr() {
		return nil, fmt.Errorf("vpn.ikev2.pool %s: use the network address of the pool, %s", pool, pool.Masked())
	}
	cfg.pool = pool.Masked()
	if len(raw.DNS) == 0 {
		return nil, errors.New("vpn.ikev2.dns is required: the resolvers handed to clients, normally this server's address in the pool")
	}
	for _, entry := range raw.DNS {
		addr, aerr := netip.ParseAddr(entry)
		if aerr != nil || !addr.Is4() || addr.IsUnspecified() {
			return nil, fmt.Errorf("vpn.ikev2.dns %q: want a numeric IPv4 address", entry)
		}
		cfg.dns = append(cfg.dns, addr)
	}
	// The TUN name is not a detail: networkd creates the interface, the DNS
	// relay binds its first pool address, and the firewall rules name it -
	// a kernel-chosen name would silently break all three.
	if cfg.tun == "" {
		return nil, errors.New("vpn.ikev2.tun is required: the TUN interface prepared for the VPN, for example veepvpn")
	}
	if len(cfg.tun) > 15 || strings.ContainsAny(cfg.tun, " /\t") || strings.HasPrefix(cfg.tun, "-") {
		return nil, fmt.Errorf("vpn.ikev2.tun %q: want an interface name of at most 15 characters without spaces, slashes or a leading dash", cfg.tun)
	}
	return cfg, nil
}

// parseTunnelDNS parses a comma-separated list of DNS server IPs with an
// optional port into host:port addresses. Names are refused: resolving the
// resolver would need a resolver.
func parseTunnelDNS(raw string) ([]string, error) {
	var servers []string
	for _, entry := range strings.Split(raw, ",") {
		entry = strings.TrimSpace(entry)
		if entry == "" {
			continue
		}
		host, port := entry, "53"
		if _, err := netip.ParseAddr(entry); err != nil {
			if host, port, err = net.SplitHostPort(entry); err != nil {
				return nil, fmt.Errorf("invalid DNS server %q: use an IP address with an optional port", entry)
			}
		}
		if _, err := netip.ParseAddr(host); err != nil {
			return nil, fmt.Errorf("invalid DNS server %q: use an IP address, not a name", entry)
		}
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return nil, fmt.Errorf("invalid DNS server %q: bad port", entry)
		}
		servers = append(servers, net.JoinHostPort(host, port))
	}
	if len(servers) == 0 {
		return nil, fmt.Errorf("DNS tunnel resolver list is empty")
	}
	return servers, nil
}

// validateDOHHost checks the DoH endpoint is a bare host name or address with
// an optional port. The client builds "https://<host>/dns-query" itself, so a
// scheme, a path or a stray space becomes a request to a nonsense host: the
// proxy would start fine and only break on the first tunnel lookup. An empty
// value means "no DoH" and is the caller's business.
func validateDOHHost(raw string) error {
	const want = `want a host name or address with an optional port, for example dns.google or dns.example:8443`
	if raw == "" {
		return nil
	}
	if strings.Contains(raw, "://") {
		return fmt.Errorf("invalid %q: no scheme allowed, %s", raw, want)
	}
	host, port, err := net.SplitHostPort(raw)
	switch {
	case err == nil:
		if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			return fmt.Errorf("invalid %q: bad port, %s", raw, want)
		}
	case strings.HasSuffix(err.Error(), "missing port in address"):
		host = raw
	default:
		return fmt.Errorf("invalid %q: %s", raw, want)
	}
	if host == "" || strings.ContainsAny(host, " \t/\\?#@%") {
		return fmt.Errorf("invalid %q: %s", raw, want)
	}
	return nil
}

// parseHostList parses a comma-separated list of host names or IP
// addresses without ports. Whitespace is trimmed, empty items skipped.
func parseHostList(name, raw string) ([]string, error) {
	var hosts []string
	for _, h := range strings.Split(raw, ",") {
		h = strings.TrimSpace(h)
		if h == "" {
			continue
		}
		if _, _, err := net.SplitHostPort(h); err == nil || strings.ContainsAny(h, "/[] ") {
			return nil, fmt.Errorf("invalid %s entry %q: want a host name or IP address without port", name, h)
		}
		hosts = append(hosts, h)
	}
	return hosts, nil
}

// accessLog gets one line per proxied connection. It is separate from the
// service log so that LOG_LEVEL does not hide it and, under systemd, it has
// its own SYSLOG_IDENTIFIER.
var accessLog = zerolog.New(os.Stderr).With().Timestamp().Logger()

const (
	journalIdent       = "ssh-gate"
	journalAccessIdent = "ssh-gate-access"
)

// setupLogging builds the service and access loggers. Levels are set per
// logger, not globally, so the access log stays on at logging.level=warn. Under
// systemd the lines go to journald natively (priority and identifier per
// line); elsewhere (Docker, a terminal) both loggers write JSON to stderr.
func setupLogging(level zerolog.Level, access bool) *logging {
	var conn *net.UnixConn
	if stderrIsJournal() {
		conn, _ = dialJournal()
	}
	owner := newLogging(conn, os.Stderr)
	appOut := &journalWriter{owner: owner, ident: journalIdent}
	accessOut := &journalWriter{owner: owner, ident: journalAccessIdent}

	log.Logger = zerolog.New(appOut).Level(level).With().Timestamp().Caller().Logger()
	if access {
		accessLog = zerolog.New(accessOut).With().Timestamp().Logger()
	} else {
		accessLog = zerolog.Nop()
	}
	return owner
}

func parseLogLevel(level string) zerolog.Level {
	switch strings.ToLower(level) {
	case "debug":
		return zerolog.DebugLevel
	case "warn":
		return zerolog.WarnLevel
	case "error":
		return zerolog.ErrorLevel
	default:
		return zerolog.InfoLevel
	}
}

func parseKeepalivePeriod(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid keepalive period %q (Go duration, e.g. 90s): %w", raw, err)
	}
	if d <= 0 {
		return 0, nil
	}
	return d, nil
}

// parseKeepaliveInterval parses keepalive interval as a Go duration and
// returns whole seconds for TCP_KEEPINTVL. Zero keeps the kernel default
// (returned as 0); sub-second values round up to 1 s. Empty input is a hard
// error: loadConfig always supplies a non-empty default.
func parseKeepaliveInterval(raw string) (int, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid keepalive interval %q (Go duration, e.g. 1s): %w", raw, err)
	}
	if d < 0 {
		return 0, fmt.Errorf("keepalive interval must be non-negative, got %s", raw)
	}
	if d == 0 {
		return 0, nil
	}
	s := int(d / time.Second)
	if s < 1 {
		s = 1
	}
	return s, nil
}

// parseKeepaliveProbes parses keepalive probes as an integer for
// TCP_KEEPCNT. Zero keeps the kernel default (returned as 0). Empty input is
// a hard error: loadConfig always supplies a non-empty default.
func parseKeepaliveProbes(raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid keepalive probes %q (integer, e.g. 5): %w", raw, err)
	}
	if n < 0 {
		return 0, fmt.Errorf("keepalive probes must be non-negative, got %d", n)
	}
	return n, nil
}

// parseDialTimeout parses tunnel attempt timeout as a Go duration.
// A non-positive value is rejected: an unbounded destination dial can
// hang forever on a blackholed host.
func parseDialTimeout(raw string) (time.Duration, error) {
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("invalid tunnel attempt timeout %q (Go duration, e.g. 30s): %w", raw, err)
	}
	if d <= 0 {
		return 0, fmt.Errorf("tunnel attempt timeout must be positive, got %s", raw)
	}
	return d, nil
}

func firstRunPorts(addrs []string, defaultPort string) []string {
	seen := map[string]bool{}
	var ports []string
	for _, addr := range addrs {
		_, port, _ := net.SplitHostPort(addr)
		if port == "" {
			port = defaultPort
		}
		if !seen[port] {
			seen[port] = true
			ports = append(ports, port)
		}
	}
	return ports
}

func printFirstRun(pubKey string, cfg config) {
	fmt.Println()
	fmt.Println("=== ssh-gate first run ===")
	fmt.Println()
	fmt.Println("Add to VPS ~/.ssh/authorized_keys:")
	fmt.Println()
	fmt.Printf("   command=\"echo 'tunnel only'\",no-pty,no-agent-forwarding,no-X11-forwarding,no-user-rc %s\n", pubKey)
	fmt.Println()

	if contains(cfg.proxyModes, "socks5") {
		for _, port := range firstRunPorts(cfg.socks5Addrs, "1080") {
			fmt.Printf("SOCKS5 proxy: localhost:%s\n", port)
		}
	}

	if contains(cfg.proxyModes, "http") {
		for _, port := range firstRunPorts(cfg.httpAddrs, "3128") {
			fmt.Printf("HTTP proxy:  localhost:%s\n", port)
		}
	}
	fmt.Println()
}
