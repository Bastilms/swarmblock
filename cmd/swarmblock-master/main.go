// Command swarmblock-master runs a swarmblock master: init, run, scenario sign|verify, token create and peer export.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/master/api"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// version is set at build time with -X main.version=<packaging/VERSION>.
var version = "dev"

const usage = `usage: swarmblock-master <command> -config master.toml [flags]

commands:
  init                       create CA, signing key and database
  run                        run the master
  scenario sign -in SRC -out PKG -version N
  scenario verify -in PKG
  token create -zone ZONE -kind client|bouncer -ttl DURATION   enrollment token, printed once
  api-token create -name NAME -ttl DURATION  admin API token, printed once
  peer export -out FILE                     signed peer offer
  version                                   print the version (also --version, -version)
`

func main() {
	if err := run(os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "swarmblock-master:", err)
		os.Exit(1)
	}
}

// run executes one command. Version needs no configuration file.
func run(args []string, w io.Writer) error {
	if len(args) == 0 {
		return errors.New(usage)
	}
	switch args[0] {
	case "--version", "-version", "version":
		fmt.Fprintf(w, "swarmblock-master %s\n", version)
		return nil
	}
	cmd, rest := args[0], args[1:]
	fs := flag.NewFlagSet(cmd, flag.ContinueOnError)
	cfgPath := fs.String("config", "", "path of master.toml")
	in := fs.String("in", "", "input file")
	out := fs.String("out", "", "output file")
	version := fs.Uint64("version", 0, "scenario package version")
	name := fs.String("name", "", "token name")
	ttl := fs.Duration("ttl", 24*time.Hour, "token lifetime, at most 7 days for enrollment tokens")
	sub := ""
	kind := fs.String("kind", "client", "kind of the enrolled participant: client or bouncer")
	zone := fs.String("zone", "", "zone of the enrollment token")
	if (cmd == "scenario" || cmd == "token" || cmd == "api-token" || cmd == "peer") && len(rest) > 0 {
		sub, rest = rest[0], rest[1:]
	}
	if err := fs.Parse(rest); err != nil {
		return err
	}
	if *cfgPath == "" {
		return errors.New("-config is required")
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	log := slog.New(slog.NewTextHandler(os.Stderr, nil))

	switch strings.TrimSpace(cmd + " " + sub) {
	case "init":
		cfg, pass, err := load(*cfgPath)
		if err != nil {
			return err
		}
		return master.Init(ctx, cfg, pass)
	case "run":
		cfg, pass, err := load(*cfgPath)
		if err != nil {
			return err
		}
		return serve(ctx, cfg, pass, log)
	case "scenario sign":
		return scenarioSign(ctx, *cfgPath, *in, *out, *version)
	case "scenario verify":
		return scenarioVerify(ctx, *cfgPath, *in)
	case "token create":
		return tokenCreate(ctx, *cfgPath, *zone, *kind, *ttl)
	case "api-token create":
		return apiTokenCreate(ctx, *cfgPath, *name, *ttl)
	case "peer export":
		return peerExport(ctx, *cfgPath, *out)
	}
	return errors.New(usage)
}

// load reads master.toml and its passphrase.
func load(path string) (master.Config, []byte, error) {
	cfg, err := master.LoadConfig(path)
	if err != nil {
		return master.Config{}, nil, err
	}
	pass, err := cfg.Passphrase()
	if err != nil {
		return master.Config{}, nil, err
	}
	return cfg, pass, nil
}

// serve runs the listeners and the jobs until a signal ends the process.
func serve(ctx context.Context, cfg master.Config, pass []byte, log *slog.Logger) error {
	m, err := master.Open(ctx, cfg, pass, func() {
		log.Info("standby: another master holds the leader lock", "master", cfg.MasterID)
	})
	if err != nil {
		return err
	}
	if m == nil {
		return nil // stopped while on standby
	}
	defer m.Close()
	log.Info("leader", "master", cfg.MasterID)
	// Deferred calls run in reverse order: this cancel runs before m.Close, so the listeners and jobs stop before the
	// store is closed. A lost leader lock ends them at once, not after the next period.
	ctx, stop := context.WithCancel(ctx)
	defer stop()
	cl, err := net.Listen("tcp", cfg.ClientListen)
	if err != nil {
		return err
	}
	el, err := net.Listen("tcp", cfg.EnrollListen)
	if err != nil {
		_ = cl.Close()
		return err
	}
	ml, err := net.Listen("tcp", cfg.MetricsListen)
	if err != nil {
		_ = cl.Close()
		_ = el.Close()
		return err
	}
	var pl net.Listener
	if cfg.PeerListen != "" {
		if pl, err = net.Listen("tcp", cfg.PeerListen); err != nil {
			_ = cl.Close()
			_ = el.Close()
			_ = ml.Close()
			return err
		}
	}
	log.Info("master running", "master", cfg.MasterID, "clients", cfg.ClientListen, "enroll", cfg.EnrollListen)
	// The access master mounts its join path before the enrollment listener serves.
	ks, err := master.KeyStore(cfg, pass, m.Store())
	if err != nil {
		return err
	}
	if err := m.StartCommunity(ctx, ks); err != nil {
		return err
	}
	var acc *master.Access
	if cfg.Access.Enabled {
		if acc, err = m.StartAccess(ctx, ks, cfg.Access); err != nil {
			return err
		}
	}
	errs := make(chan error, 6)
	if acc != nil {
		go acc.Run(ctx)
		if acc.Portal != nil {
			go func() { errs <- acc.ServePortal(ctx) }()
		}
	}
	go func() { errs <- m.ServeClients(ctx, cl) }()
	go func() { errs <- m.ServeEnroll(ctx, el) }()
	go func() { errs <- m.ServeMetrics(ctx, ml) }()
	if cfg.AdminListen != "" {
		go func() { errs <- serveAdmin(ctx, cfg, pass, m) }()
	}
	if pl != nil {
		go func() { errs <- m.ServePeers(ctx, pl) }()
	}
	go m.RunJobs(ctx)
	go m.RunPeers(ctx)
	select {
	case <-ctx.Done():
		return nil
	case <-m.LeaseLost():
		return errors.New("leader lock lost: exiting so that a standby takes over")
	case err := <-errs:
		return err
	}
}

// adminLimits are the budgets of the admin API: failed logins and writes per minute, with a burst.
var adminLimits = api.Limits{AuthFailPerMinute: 10, AuthFailBurst: 5, NameFailPerMinute: 10, NameFailBurst: 5,
	WritePerMinute: 60, WriteBurst: 20}

// serveAdmin runs the admin API on admin_listen until ctx ends.
func serveAdmin(ctx context.Context, cfg master.Config, pass []byte, m *master.Master) error {
	addr, err := netip.ParseAddrPort(cfg.AdminListen)
	if err != nil {
		return fmt.Errorf("admin_listen: %w", err)
	}
	ks, err := master.KeyStore(cfg, pass, m.Store())
	if err != nil {
		return err
	}
	networks, err := parsePrefixes(cfg.AdminAllowedNetworks)
	if err != nil {
		return fmt.Errorf("admin_allowed_networks: %w", err)
	}
	sources, err := parsePrefixes(cfg.AdminAllowedSources)
	if err != nil {
		return fmt.Errorf("admin_allowed_sources: %w", err)
	}
	proxies, err := parsePrefixes(cfg.AdminTrustedProxies)
	if err != nil {
		return fmt.Errorf("admin_trusted_proxies: %w", err)
	}
	s, err := api.New(ctx, api.Options{Store: m.Store(), Master: m, Keys: ks, MasterID: cfg.MasterID, Listen: addr,
		CertFile: cfg.AdminCertFile, KeyFile: cfg.AdminKeyFile, AllowedNetworks: networks,
		AllowedOrigins: cfg.AdminAllowedOrigins, TrustedProxies: proxies, AllowedSources: sources,
		PanelDir: cfg.AdminPanelDir, Limits: adminLimits})
	if err != nil {
		return err
	}
	return s.Serve(ctx)
}

// parsePrefixes parses a list of CIDR prefixes from the configuration.
func parsePrefixes(list []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(list))
	for _, s := range list {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, nil
}

func scenarioSign(ctx context.Context, cfgPath, in, out string, version uint64) error {
	if in == "" || out == "" {
		return errors.New("scenario sign needs -in and -out")
	}
	cfg, pass, err := load(cfgPath)
	if err != nil {
		return err
	}
	kp, err := signingKey(ctx, cfg, pass)
	if err != nil {
		return err
	}
	if version == 0 {
		// As the reference: the Unix time in seconds, so every new package is newer than the last one.
		version = uint64(time.Now().Unix())
	}
	if err := checkNewerThanOutput(kp, out, version); err != nil {
		return err
	}
	src, err := fsutil.ReadLimited(in, 1<<20, 0)
	if err != nil {
		return err
	}
	signed, err := master.SignScenarioSource(kp, src, version, time.Now().UnixMilli())
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(signed, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(out, b, 0o644)
}

// checkNewerThanOutput refuses a version that is not newer than the package already in out, if there is one.
func checkNewerThanOutput(kp *sign.KeyPair, out string, version uint64) error {
	if _, err := os.Stat(out); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	b, err := fsutil.ReadLimited(out, 1<<20, 0)
	if err != nil {
		return err
	}
	var old wire.Signed
	if err := json.Unmarshal(b, &old); err != nil {
		return fmt.Errorf("%s holds no scenario package: %w", out, err)
	}
	set, err := master.VerifyScenarioPackage(kp.Public(), old)
	if err != nil {
		return fmt.Errorf("%s: existing package does not verify: %w", out, err)
	}
	if version <= set.Version {
		return fmt.Errorf("version %d is not newer than the version %d in %s", version, set.Version, out)
	}
	return nil
}

func scenarioVerify(ctx context.Context, cfgPath, in string) error {
	if in == "" {
		return errors.New("scenario verify needs -in")
	}
	cfg, pass, err := load(cfgPath)
	if err != nil {
		return err
	}
	kp, err := signingKey(ctx, cfg, pass)
	if err != nil {
		return err
	}
	b, err := fsutil.ReadLimited(in, wire.MaxPackageBytes+4096, 0)
	if err != nil {
		return err
	}
	var s wire.Signed
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	set, err := master.VerifyScenarioPackage(kp.Public(), s)
	if err != nil {
		return err
	}
	fmt.Printf("ok: version %d, %d scenarios\n", set.Version, len(set.Scenarios))
	return nil
}

// tokenCreate prints a one-time enrollment token for a zone. It opens the master without starting it, so the
// token is issued as the master would issue it.
func tokenCreate(ctx context.Context, cfgPath, zone, kind string, ttl time.Duration) error {
	if zone == "" {
		return errors.New("token create needs -zone")
	}
	var k store.ClientKind
	switch kind {
	case "client":
		k = store.KindClient
	case "bouncer":
		k = store.KindBouncer
	default:
		return errors.New("token create: -kind must be client or bouncer")
	}
	cfg, pass, err := load(cfgPath)
	if err != nil {
		return err
	}
	ca, kp, err := master.OpenKeys(ctx, cfg, pass)
	if err != nil {
		return err
	}
	st, err := master.OpenOffline(ctx, cfg, pass)
	if err != nil {
		return err
	}
	m, err := master.New(master.Options{Config: cfg, Store: st, Keys: kp, CA: ca})
	if err != nil {
		_ = st.Close()
		return err
	}
	defer m.Close()
	text, err := m.CreateEnrollmentToken(ctx, master.Actor{Name: "cli", Role: store.RoleOperator}, zone, k, ttl)
	if err != nil {
		return err
	}
	fmt.Println(text)
	return nil
}

func apiTokenCreate(ctx context.Context, cfgPath, name string, ttl time.Duration) error {
	if name == "" {
		return errors.New("api-token create needs -name")
	}
	cfg, pass, err := load(cfgPath)
	if err != nil {
		return err
	}
	st, err := master.OpenOffline(ctx, cfg, pass)
	if err != nil {
		return err
	}
	defer st.Close()
	secret, err := master.CreateAdminToken(ctx, st, name, ttl)
	if err != nil {
		return err
	}
	fmt.Println(secret)
	return nil
}

func peerExport(ctx context.Context, cfgPath, out string) error {
	if out == "" {
		return errors.New("peer export needs -out")
	}
	cfg, pass, err := load(cfgPath)
	if err != nil {
		return err
	}
	ca, kp, err := master.OpenKeys(ctx, cfg, pass)
	if err != nil {
		return err
	}
	offer, err := master.ExportPeerOffer(kp, ca, cfg)
	if err != nil {
		return err
	}
	b, err := json.MarshalIndent(offer, "", "  ")
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(out, b, 0o644)
}

// signingKey loads the master signing key for offline commands.
func signingKey(ctx context.Context, cfg master.Config, pass []byte) (*sign.KeyPair, error) {
	_, kp, err := master.OpenKeys(ctx, cfg, pass)
	return kp, err
}
