// Package client is the unprivileged daemon of a swarmblock client: it reads log sources, detects attacks,
// queues signals in an outbox, talks to the master over mutual TLS and passes signed lists to the enforcer.
package client

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"sync/atomic"
	"syscall"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/client/detect"
	"git.ar21.de/sebleh/swarmblock/internal/client/source"
	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	scenarioFile     = "scenarios.pkg" // the package last received from the master, in state_dir
	outboxMax        = 100_000         // signals kept; the oldest are evicted beyond that
	lineQueue        = 4096
	scenarioPollSecs = 2
	protectOKEvery   = 10 * time.Minute
	protectRetry     = 10 * time.Second
)

// daemon holds what the goroutines share. The store is safe for concurrent use.
type daemon struct {
	cfg       Config
	root      context.Context // lives as long as the daemon; hand-offs to the detector use it
	st        *Store
	lines     chan source.Line
	scen      chan []scenario.Scenario
	flush     chan struct{}
	masterPub *sign.PublicKey
	// signals the master refused as invalid (400) and that were dropped; logged with the batch.
	droppedInvalid atomic.Int64
	loaded         [sha256.Size]byte // hash of the configured package as loaded at start
	syslog         *source.Syslog    // nil without a syslog source
	classicalSeen  atomic.Uint64     // classical syslog connections at the last heartbeat
	// the master's address from its last session that passed mutual TLS; protectKick asks for a new protection
	remote      atomic.Pointer[netip.Addr]
	protectKick chan struct{}
	version     string // program version, sent with each heartbeat
}

// Run starts the daemon and returns when ctx ends or a component fails. version is the program version.
func Run(ctx context.Context, cfg Config, version string) error {
	st, err := OpenStore(ctx, filepath.Join(cfg.StateDir, "state.db"))
	if err != nil {
		return err
	}
	defer st.Close()
	id, err := session.Load(ctx, keysDir(cfg), st)
	if err != nil {
		return err
	}
	d := &daemon{cfg: cfg, st: st, root: ctx, lines: make(chan source.Line, lineQueue),
		scen: make(chan []scenario.Scenario, 4), flush: make(chan struct{}, 1), masterPub: id.Master,
		protectKick: make(chan struct{}, 1), version: version}

	scs, err := d.initialScenarios(ctx)
	if err != nil {
		return err
	}
	trusted, err := parsePrefixes(cfg.TrustedProxies)
	if err != nil {
		return err
	}
	allow, err := parsePrefixes(cfg.Allowlist)
	if err != nil {
		return err
	}
	det := detect.New(scs, detect.Config{
		TrustedProxies:       trusted,
		Allowlist:            allow,
		ImmediateBlockLimit:  cfg.Immediate.Limit,
		ImmediateBlockPeriod: time.Duration(cfg.Immediate.PeriodSecs) * time.Second,
	})
	period := time.Duration(cfg.Immediate.PeriodSecs) * time.Second
	blocks, err := st.LocalBlocksSince(ctx, time.Now().Add(-period).UnixMilli())
	if err != nil {
		return err
	}
	for p, ats := range blocks {
		for _, at := range ats {
			det.PreloadBlock(p, time.UnixMilli(at))
		}
	}

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, 16)
	start := func(name string, f func(context.Context) error) {
		go func() {
			if err := f(ctx); err != nil && ctx.Err() == nil {
				errs <- fmt.Errorf("%s: %w", name, err)
			}
		}()
	}
	if err := d.startSources(ctx, start); err != nil {
		return err
	}
	start("detection", func(ctx context.Context) error { return d.detect(ctx, det) })
	start("scenario reload", d.reloadLoop)
	start("master protection", d.protectLoop)
	link := session.Link{Dir: keysDir(cfg), Pins: st, URL: cfg.Master.URL, Addr: cfg.Master.Addr,
		ReconnectMin:  time.Duration(cfg.Master.ReconnectMinSecs) * time.Second,
		ReconnectMax:  time.Duration(cfg.Master.ReconnectMaxSecs) * time.Second,
		Heartbeat:     time.Duration(cfg.Master.HeartbeatSecs) * time.Second,
		RenewFraction: cfg.Master.RenewFraction, Beat: d.heartbeat,
		Tasks: []func(context.Context, *http.Client) error{d.pushLoop, d.streamSync}, Connected: d.masterConnected}
	start("network", link.Keep)

	select {
	case <-ctx.Done():
		slog.Info("daemon stopped")
		return nil
	case err := <-errs:
		cancel()
		return err
	}
}

// startSources starts the configured log sources; each writes lines to d.lines.
func (d *daemon) startSources(ctx context.Context, start func(string, func(context.Context) error)) error {
	s := d.cfg.Sources
	for _, p := range s.Files {
		t := source.NewFileTailer(source.FileConfig{Path: p}, d.st)
		start("file "+p, func(ctx context.Context) error { t.Run(ctx, d.lines); return nil })
	}
	if len(s.JournaldUnits) > 0 {
		jc := source.JournaldConfig{Program: s.JournalctlPath, Units: s.JournaldUnits}
		start("journald", func(ctx context.Context) error { return source.RunJournald(ctx, jc, d.st, d.lines) })
	}
	if dk := s.Docker; dk != nil {
		uid, err := uidOf(dk.ReaderUser)
		if err != nil {
			return err
		}
		dc := source.DockerSourceConfig{Socket: dk.ReaderSocket, ReaderUID: uid,
			Sources: map[string]bool{}, MaxLineAge: time.Duration(dk.MaxLineAgeSecs) * time.Second}
		for _, c := range dk.Containers {
			dc.Sources[sourceName(c.SourceName, c.Name)] = true
		}
		start("docker", func(ctx context.Context) error { source.RunDocker(ctx, dc, d.lines); return nil })
	}
	if k := s.Kubernetes; k != nil {
		kc := source.KubernetesConfig{BaseDir: k.BasePath, MaxFilesPerSelector: k.MaxFilesPerSelector,
			MaxLineAge: time.Duration(k.MaxLineAgeSecs) * time.Second}
		for _, p := range k.Pods {
			kc.Selectors = append(kc.Selectors, source.PodSelector{Namespace: p.Namespace, Pod: p.Pod,
				Container: p.Container, Source: sourceName(p.SourceName, p.Container)})
		}
		start("kubernetes", func(ctx context.Context) error { return source.RunKubernetes(ctx, kc, d.st, d.lines) })
	}
	if sy := s.Syslog; sy != nil {
		sc, err := syslogConfig(sy)
		if err != nil {
			return err
		}
		sys, err := source.NewSyslog(sc)
		if err != nil {
			return err
		}
		d.syslog = sys
		ln, err := net.Listen("tcp", sy.Listen)
		if err != nil {
			return fmt.Errorf("syslog listener: %w", err)
		}
		start("syslog", func(ctx context.Context) error {
			go func() { <-ctx.Done(); _ = ln.Close() }()
			return sys.Run(ctx, ln, d.lines)
		})
	}
	return nil
}

func sourceName(explicit, fallback string) string {
	if explicit != "" {
		return explicit
	}
	return fallback
}

func syslogConfig(sy *SyslogConfig) (source.SyslogConfig, error) {
	var sc source.SyslogConfig
	for _, s := range sy.AllowedSenders {
		a, err := netip.ParseAddr(s)
		if err != nil {
			return sc, fmt.Errorf("syslog sender %q: %w", s, err)
		}
		sc.Allowed = append(sc.Allowed, a)
	}
	sc.PQOnly = sy.PQOnly
	if sy.TLSCertFile == "" {
		return sc, nil
	}
	cert, err := tls.LoadX509KeyPair(sy.TLSCertFile, sy.TLSKeyFile)
	if err != nil {
		return sc, fmt.Errorf("syslog certificate: %w", err)
	}
	tc := &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	if sy.PQOnly {
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
	}
	if sy.TLSClientCA != "" {
		pem, err := os.ReadFile(sy.TLSClientCA)
		if err != nil {
			return sc, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return sc, errors.New("syslog client CA: no certificate")
		}
		tc.ClientAuth, tc.ClientCAs = tls.RequireAndVerifyClientCert, pool
	}
	sc.TLS = tc
	return sc, nil
}

func uidOf(name string) (uint32, error) {
	u, err := user.Lookup(name)
	if err != nil {
		return 0, fmt.Errorf("user %s: %w", name, err)
	}
	id, err := strconv.ParseUint(u.Uid, 10, 32)
	return uint32(id), err
}

// detect runs the detector over the lines and handles its detections.
func (d *daemon) detect(ctx context.Context, det *detect.Detector) error {
	for {
		select {
		case <-ctx.Done():
			return nil
		case l := <-d.lines:
			for _, dd := range det.Process(l) {
				d.handleDetection(ctx, dd)
			}
		case scs := <-d.scen:
			det.ReplaceScenarios(scs)
		}
	}
}

func (d *daemon) handleDetection(ctx context.Context, dd detect.Detection) {
	nowMs := time.Now().UnixMilli()
	evicted, err := d.st.Enqueue(ctx, dd.Signal, nowMs, outboxMax)
	if err != nil {
		slog.Error("cannot queue signal", "aggregate", dd.Aggregate, "err", err)
	} else {
		if evicted > 0 {
			slog.Warn("outbox full: dropped oldest signals, not sent to the master", "evicted", evicted)
		}
		if n, err := d.st.OutboxLen(ctx); err == nil && n >= d.cfg.BatchMax {
			select {
			case d.flush <- struct{}{}:
			default:
			}
		}
	}
	if !dd.ImmediateBlock {
		return
	}
	scope := ipc.ScopeAddress
	if dd.Signal.IP.Is6() && dd.Aggregate.Bits() == 64 {
		scope = ipc.ScopeSlash64
	}
	resp, err := ipc.Call(ctx, d.cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindImmediate, Immediate: &ipc.Immediate{
		IP: dd.Signal.IP, Scope: scope, Scenario: dd.Signal.Scenario, TTLSecs: uint32(d.cfg.Immediate.TTLSecs)}}, maxFrame)
	if err != nil {
		slog.Error("immediate block failed", "aggregate", dd.Aggregate, "err", err)
		return
	}
	switch resp.Outcome {
	case ipc.Blocked, ipc.AlreadyBlocked:
		if err := d.st.RecordLocalBlock(ctx, dd.Aggregate, dd.Signal.Scenario, nowMs); err != nil {
			slog.Error("cannot record local block", "err", err)
		}
	default:
		slog.Warn("enforcer did not block", "aggregate", dd.Aggregate, "outcome", resp.Outcome, "detail", resp.Detail)
	}
}

// initialScenarios loads the package at start: the configured file, or the one stored from the master.
func (d *daemon) initialScenarios(ctx context.Context) ([]scenario.Scenario, error) {
	path := d.cfg.ScenarioPackage
	if path == "" {
		path = filepath.Join(d.cfg.StateDir, scenarioFile)
	}
	data, err := fsutil.ReadLimited(path, 2*wire.MaxPackageBytes, fsutil.ForbidTrust)
	if errors.Is(err, fs.ErrNotExist) && d.cfg.ScenarioPackage == "" {
		return nil, nil // no package yet: the master sends one through the stream
	}
	if err != nil {
		return nil, fmt.Errorf("scenario package: %w", err)
	}
	var s wire.Signed
	if err := json.Unmarshal(data, &s); err != nil {
		return nil, fmt.Errorf("scenario package %s: %w", path, err)
	}
	set, err := d.verifyPackage(ctx, s)
	if err != nil {
		return nil, fmt.Errorf("scenario package %s: %w", path, err)
	}
	if err := d.st.setPinnedU64(ctx, pinScenarioVersion, set.Version); err != nil {
		return nil, err
	}
	d.loaded = sha256.Sum256(data)
	slog.Info("loaded scenarios", "count", len(set.Scenarios), "version", set.Version)
	return set.Scenarios, nil
}

// verifyPackage checks a signed package: the master's signature, the content and the rollback floor.
func (d *daemon) verifyPackage(ctx context.Context, s wire.Signed) (scenario.Set, error) {
	var raw json.RawMessage
	ks := sign.KeySet{d.masterPub.KeyID(): d.masterPub}
	if err := ks.Verify(sign.ContextScenarios, s, wire.MaxPackageBytes, &raw); err != nil {
		return scenario.Set{}, err
	}
	set, err := scenario.Decode(raw)
	if err != nil {
		return scenario.Set{}, err
	}
	floor, err := d.st.pinnedU64(ctx, pinScenarioVersion)
	if err != nil {
		return scenario.Set{}, err
	}
	if set.Version < floor {
		return scenario.Set{}, fmt.Errorf("scenario version %d is older than the stored %d", set.Version, floor)
	}
	return set, nil
}

// reloadLoop reloads the configured package on SIGHUP and when the file changes (polled, ADR-0029).
func (d *daemon) reloadLoop(ctx context.Context) error {
	if d.cfg.ScenarioPackage == "" {
		<-ctx.Done()
		return nil
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	defer signal.Stop(hup)
	ticker := time.NewTicker(scenarioPollSecs * time.Second)
	defer ticker.Stop()
	last := d.loaded
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-hup:
		case <-ticker.C:
		}
		data, err := fsutil.ReadLimited(d.cfg.ScenarioPackage, 2*wire.MaxPackageBytes, fsutil.ForbidTrust)
		if err != nil {
			slog.Error("scenario reload rejected, keeping the current scenarios", "err", err)
			continue
		}
		if sum := sha256.Sum256(data); sum == last {
			continue
		} else {
			var s wire.Signed
			if err := json.Unmarshal(data, &s); err != nil {
				slog.Error("scenario reload rejected, keeping the current scenarios", "err", err)
				continue
			}
			set, err := d.verifyPackage(ctx, s)
			if err != nil {
				slog.Error("scenario reload rejected, keeping the current scenarios", "err", err)
				continue
			}
			if err := d.st.setPinnedU64(ctx, pinScenarioVersion, set.Version); err != nil {
				return err
			}
			last = sum
			d.scen <- set.Scenarios
			slog.Info("reloaded scenarios", "count", len(set.Scenarios), "version", set.Version)
		}
	}
}

// acceptStreamPackage takes a package sent by the master: it is stored in state_dir before its version is raised.
func (d *daemon) acceptStreamPackage(ctx context.Context, s wire.Signed) error {
	set, err := d.verifyPackage(ctx, s)
	if err != nil {
		return err
	}
	data, err := json.Marshal(s)
	if err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(filepath.Join(d.cfg.StateDir, scenarioFile), data, 0o600); err != nil {
		return err
	}
	if err := d.st.setPinnedU64(ctx, pinScenarioVersion, set.Version); err != nil {
		return err
	}
	select {
	case d.scen <- set.Scenarios:
	case <-d.root.Done():
		return d.root.Err()
	}
	slog.Info("received scenarios", "count", len(set.Scenarios), "version", set.Version)
	return nil
}

// masterConnected records the master's address from a session that passed mutual TLS, and asks protectLoop to
// protect it at once. Names in the configuration or DNS answers are not taken: a forged answer must not exempt
// addresses.
func (d *daemon) masterConnected(a netip.Addr) {
	d.remote.Store(&a)
	select {
	case d.protectKick <- struct{}{}:
	default:
	}
}

// protectLoop reports the master's addresses to the enforcer as protected (ADR-0010, never-block set): the IP
// literals of the configuration and the address of the authenticated session.
func (d *daemon) protectLoop(ctx context.Context) error {
	literals, err := masterLiterals(d.cfg.Master.Addr)
	if err != nil {
		return err
	}
	for {
		accepted := d.protectOnce(ctx, literals)
		select {
		case <-ctx.Done():
			return nil
		case <-d.protectKick:
		case <-time.After(protectDelay(accepted)):
		}
	}
}

// masterLiterals returns the master address of the configuration if it is an IP literal; a host name is not
// resolved here (a DNS answer must not exempt addresses).
func masterLiterals(addr string) ([]netip.Addr, error) {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return nil, nil
	}
	return []netip.Addr{a}, nil
}

// protectDelay is the wait before the next protection attempt: a retry after protectRetry until the enforcer
// accepts the addresses, then one attempt per protectOKEvery.
func protectDelay(accepted bool) time.Duration {
	if accepted {
		return protectOKEvery
	}
	return protectRetry
}

func (d *daemon) protectOnce(ctx context.Context, literals []netip.Addr) bool {
	addrs := slices.Clone(literals)
	if a := d.remote.Load(); a != nil {
		addrs = append(addrs, *a)
	}
	if len(addrs) == 0 {
		return false // no literal and no session yet
	}
	resp, err := ipc.Call(ctx, d.cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindExtraProtected, Addrs: addrs}, maxFrame)
	if err != nil || resp.Outcome != ipc.Applied {
		slog.Warn("master protection: enforcer did not accept the addresses", "outcome", resp.Outcome, "err", err)
		return false
	}
	return true
}
