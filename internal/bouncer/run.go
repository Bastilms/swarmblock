package bouncer

import (
	"context"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/list"
	"git.ar21.de/sebleh/swarmblock/internal/liststore"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Names of the files in the state directory.
const (
	keysSubdir   = "keys"
	pinsSubdir   = "pinned"
	stateFile    = "state.json"
	pullTokens   = "pull-tokens.json"
	agentTokens  = "agents.json"
	agentCASub   = "agents"
	pinCursor    = "cursor"
	syncTimeout  = 5 * time.Minute
	dnsRefresh   = 10 * time.Minute
	dnsTimeout   = 10 * time.Second
	logNewBlocks = 20 // dry-run prefixes named per reconciliation
)

// Bouncer is the running remote bouncer: the session to the master, the engine, the targets and the own
// listeners.
type Bouncer struct {
	cfg       Config
	stateDir  string
	pins      FilePins
	eng       *Engine
	targets   []Target
	hosts     []string // host names of the master and the target APIs, resolved for the never-block set
	metrics   *Metrics
	text      *textList
	reachable atomic.Bool
	kick      chan struct{} // a list or control frame was accepted: reconcile now
	wouldSeen map[string]map[netip.Prefix]bool
	seenMu    sync.Mutex
	lastDry   atomic.Bool
	staticNet []netip.Prefix
}

// Run serves until ctx ends: it keeps the master session, reconciles the targets and serves the own listeners.
// version is the program version, sent with each heartbeat.
func Run(ctx context.Context, cfg Config, version string) error {
	if err := fsutil.EnsurePrivateDir(cfg.StateDir); err != nil {
		return err
	}
	b := &Bouncer{cfg: cfg, stateDir: cfg.StateDir, pins: FilePins{Dir: filepath.Join(cfg.StateDir, pinsSubdir)},
		metrics: NewMetrics(), text: &textList{}, kick: make(chan struct{}, 1), wouldSeen: map[string]map[netip.Prefix]bool{}}
	id, err := session.LoadAs(ctx, pki.RoleBouncer, filepath.Join(cfg.StateDir, keysSubdir), b.pins)
	if err != nil {
		return err
	}
	if err := b.buildStatic(); err != nil {
		return err
	}
	b.eng, err = NewEngine(EngineConfig{Zone: id.Zone, BouncerID: id.ID, Master: id.Master, LocalDry: cfg.DryRun,
		MaxParts: cfg.MaxParts, MaxWide: cfg.MaxWideBlocks, StateFile: filepath.Join(cfg.StateDir, stateFile),
		Base: b.staticNet, MaxEntries: maxListEntries})
	if err != nil {
		return err
	}
	if b.targets, b.hosts, err = buildTargets(cfg, b.metrics); err != nil {
		return err
	}
	b.refreshResolved(ctx)
	if err := b.startListeners(ctx, id); err != nil {
		return err
	}
	slog.Info("remote bouncer started", "zone", id.Zone, "id", id.ID, "targets", len(b.targets))
	link := session.Link{Role: pki.RoleBouncer, Dir: filepath.Join(cfg.StateDir, keysSubdir), Pins: b.pins,
		URL: cfg.Master.URL, Addr: cfg.Master.Addr,
		ReconnectMin: secs(cfg.Master.ReconnectMinSecs), ReconnectMax: secs(cfg.Master.ReconnectMaxSecs),
		Heartbeat: secs(cfg.Master.HeartbeatSecs), RenewFraction: cfg.Master.RenewRemainingFrac,
		Beat:  func(context.Context) wire.Heartbeat { return wire.Heartbeat{Version: version} },
		Tasks: []func(context.Context, *http.Client) error{b.stream}}
	go b.dnsLoop(ctx)
	go b.reconcileLoop(ctx)
	if err := link.Keep(ctx); err != nil {
		return err
	}
	return nil
}

func secs(n int) time.Duration { return time.Duration(n) * time.Second }

// buildStatic sets the static protection: the built-in set, the local allowlist and never_block (ADR-0016).
func (b *Bouncer) buildStatic() error {
	b.staticNet = netset.Builtin().Prefixes()
	for _, s := range append(append([]string{}, b.cfg.Allowlist...), b.cfg.NeverBlock...) {
		p, valid := parseEntry(s)
		if !valid {
			return fmt.Errorf("invalid network %q", s)
		}
		b.staticNet = append(b.staticNet, p)
	}
	return nil
}

// stream reads the master's stream from the cursor; the bouncer is reachable while the stream is open.
func (b *Bouncer) stream(ctx context.Context, cl *http.Client) error {
	b.reachable.Store(true)
	defer b.reachable.Store(false)
	return session.StreamLoop(ctx, cl, b.cfg.Master.URL, b.cursor, b.handle)
}

// cursor is the version of the last accepted list, from which the stream resumes. Without a valid list in this run
// (after a restart only the restored blocks are held) it is 0, so that the master sends a snapshot.
func (b *Bouncer) cursor(ctx context.Context) (uint64, error) {
	if !b.eng.ListValid(time.Now()) {
		return 0, nil
	}
	v, found, err := b.pins.Pinned(ctx, pinCursor)
	if err != nil || !found {
		return 0, err
	}
	return strconv.ParseUint(string(v), 10, 64)
}

// handle takes one stream message. A rejected message is logged and skipped; a state file that cannot be
// written ends the stream, so that nothing is taken as stored that is not.
func (b *Bouncer) handle(ctx context.Context, sm wire.SyncMessage) (bool, error) {
	now := time.Now()
	needSnap, err := b.eng.Handle(sm, now, now)
	if err != nil {
		if errors.Is(err, ErrPersist) {
			return false, err
		}
		slog.Warn("signed message rejected", "err", err)
		return false, nil
	}
	// A stream of deltas never brings a new snapshot: restart from version 0 to get one (see SnapshotStale).
	if sm.Delta != nil && b.eng.SnapshotStale(now) {
		needSnap = true
	}
	if sm.Snapshot != nil || sm.Delta != nil {
		if err := b.pins.SetPinned(ctx, pinCursor, []byte(strconv.FormatUint(b.eng.Version(), 10))); err != nil {
			return false, err
		}
	}
	if sm.Snapshot != nil || sm.Delta != nil || sm.Control != nil {
		select {
		case b.kick <- struct{}{}:
		default:
		}
	}
	return needSnap, nil
}

func (b *Bouncer) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(secs(b.cfg.SyncIntervalSecs))
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-b.kick:
		}
		b.reconcile(ctx)
	}
}

// reconcile brings every target to the desired set; dry run writes nothing new.
func (b *Bouncer) reconcile(ctx context.Context) {
	now := time.Now()
	d := b.eng.DesiredBlocks(now)
	dry := b.eng.DryStatus(now, b.reachable.Load())
	if err := b.eng.Persist(now); err != nil {
		slog.Error("cannot persist the bouncer state", "err", err)
	}
	m := b.metrics
	m.Set("swarmblock_bouncer_dry_run", boolf(dry.Active))
	m.Set("swarmblock_bouncer_list_valid", boolf(d.Status == list.Valid))
	m.Set("swarmblock_bouncer_list_version", float64(b.eng.Version()))
	if dry.Active != b.lastDry.Swap(dry.Active) {
		slog.Warn("dry run changed", "active", dry.Active, "sources", dry.Sources)
	}
	if dry.ControlExpired {
		slog.Error("ALARM: control frame expired and the master is unreachable; staying in the last valid state")
	}
	if !d.Known {
		return
	}
	nets := make([]netip.Prefix, 0, len(d.Blocks))
	for _, blk := range d.Blocks {
		nets = append(nets, blk.Net)
	}
	for _, t := range b.targets {
		b.syncTarget(ctx, t, d.Blocks, dry.Active)
	}
	b.publish(nets, dry.Active)
}

func boolf(v bool) float64 {
	if v {
		return 1
	}
	return 0
}

// syncTarget reconciles one target. Blocks the target does not accept are skipped; more than its limit are
// evicted, lowest score first (ALARM in the log).
func (b *Bouncer) syncTarget(ctx context.Context, t Target, blocks []list.Block, dry bool) {
	name := t.Name()
	var accepted []list.Block
	for _, blk := range blocks {
		if t.Accepts(blk.Net) {
			accepted = append(accepted, blk)
		}
	}
	capped := capBlocks(accepted, t.Max(), func(x list.Block) float64 { return x.Score },
		func(x list.Block) int64 { return x.ExpiresMs })
	if len(capped) < len(accepted) {
		slog.Error("ALARM: target limit reached, lowest-score entries evicted", "target", name,
			"limit", t.Max(), "evicted", len(accepted)-len(capped))
	}
	want := make([]netip.Prefix, 0, len(capped))
	for _, blk := range capped {
		want = append(want, blk.Net)
	}
	sctx, cancel := context.WithTimeout(ctx, syncTimeout)
	defer cancel()
	rep, err := Reconcile(sctx, t, want, dry)
	key := func(s string) string { return fmt.Sprintf("%s{target=%q}", s, name) }
	b.metrics.Set(key("swarmblock_bouncer_foreign_entries"), float64(t.Foreign()))
	if err != nil {
		slog.Warn("target sync failed", "target", name, "err", err)
		b.metrics.Add(key("swarmblock_bouncer_sync_errors_total"), 1)
		return
	}
	b.metrics.Add(key("swarmblock_bouncer_added_total"), float64(rep.Added))
	b.metrics.Add(key("swarmblock_bouncer_removed_total"), float64(rep.Removed))
	b.metrics.Set(key("swarmblock_bouncer_entries"), float64(rep.Total))
	if rep.Failed > 0 || rep.Deferred > 0 {
		slog.Warn("target changes failed or deferred", "target", name, "failed", rep.Failed, "deferred", rep.Deferred)
	}
	if rep.Added+rep.Removed > 0 {
		slog.Info("target updated", "target", name, "added", rep.Added, "removed", rep.Removed, "now", rep.Total)
	}
	b.logWouldBlock(name, rep.WouldBlock)
}

// logWouldBlock names the prefixes a dry run would block that were not named before.
func (b *Bouncer) logWouldBlock(name string, now []netip.Prefix) {
	b.seenMu.Lock()
	prev := b.wouldSeen[name]
	next := make(map[netip.Prefix]bool, len(now))
	var fresh []netip.Prefix
	for _, p := range now {
		next[p] = true
		if !prev[p] {
			fresh = append(fresh, p)
		}
	}
	b.wouldSeen[name] = next
	b.seenMu.Unlock()
	for i, p := range fresh {
		if i == logNewBlocks {
			slog.Info("dry run: more would-block entries", "target", name, "count", len(fresh)-logNewBlocks)
			break
		}
		slog.Info("dry run: would block", "target", name, "prefix", p.String())
	}
	b.metrics.Set(fmt.Sprintf("swarmblock_bouncer_would_block{target=%q}", name), float64(len(now)))
}

// publish sets the plain list of the pull endpoints. In dry run it only shrinks (ADR-0017).
func (b *Bouncer) publish(nets []netip.Prefix, dry bool) {
	prev := map[string]bool{}
	for _, l := range strings.Split(b.text.get(), "\n") {
		prev[l] = true
	}
	var sb strings.Builder
	for _, p := range nets {
		line := entryText(p)
		if dry && !prev[line] {
			continue
		}
		sb.WriteString(line + "\n")
	}
	b.text.set(sb.String())
}

// dnsLoop refreshes the never-block addresses of the hosts the bouncer talks to (ADR-0016).
func (b *Bouncer) dnsLoop(ctx context.Context) {
	t := time.NewTicker(dnsRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			b.refreshResolved(ctx)
		}
	}
}

// refreshResolved resolves the hosts; a host that does not resolve is skipped and logged.
func (b *Bouncer) refreshResolved(ctx context.Context) {
	var nets []netip.Prefix
	for _, h := range b.hosts {
		if a, err := netip.ParseAddr(h); err == nil {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
			continue
		}
		rctx, cancel := context.WithTimeout(ctx, dnsTimeout)
		addrs, err := net.DefaultResolver.LookupNetIP(rctx, "ip", h)
		cancel()
		if err != nil {
			slog.Warn("cannot resolve host for the never-block set", "host", h, "err", err)
			continue
		}
		for _, a := range addrs {
			nets = append(nets, netip.PrefixFrom(a, a.BitLen()))
		}
	}
	b.eng.SetResolved(nets)
}

// startListeners starts the pull endpoint, the agent endpoints and the loopback metrics, when configured.
func (b *Bouncer) startListeners(ctx context.Context, id session.Identity) error {
	cfg := b.cfg
	if p := cfg.Pull; p != nil {
		cert, err := loadPullCert(p.CertFile, p.KeyFile)
		if err != nil {
			return err
		}
		allowed := mustPrefixes(p.AllowedNets)
		h := NewPull(id.Zone, filepath.Join(b.stateDir, pullTokens), allowed, p.RatePerMin, b.eng, b.text)
		go func() { logServe(serveTLS(ctx, p.Listen, pki.PullServerConfig(cert), p.ConnsPerIP, allowed, h)) }()
	}
	if a := cfg.AgentPull; a != nil {
		l, err := NewAgentListeners(ctx, b.stateDir, id.Zone, id.ID, b.eng, *a)
		if err != nil {
			return err
		}
		l.Serve(ctx)
	}
	if m := cfg.Metrics; m != nil {
		go func() { logServe(serveMetrics(ctx, m.Listen, b.metrics)) }()
	}
	return nil
}

func logServe(err error) {
	if err != nil {
		slog.Error("listener stopped", "err", err)
	}
}

func mustPrefixes(ss []string) []netip.Prefix {
	var out []netip.Prefix
	for _, s := range ss {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// loadPullCert reads the server certificate (PEM, an ordinary certificate of any key type the consumers accept)
// and its private key. Both files are read with the checks of fsutil: no symlink, owner root or the bouncer's
// user, and the key not readable by others.
func loadPullCert(certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := fsutil.ReadLimited(certFile, 1<<20, fsutil.ForbidTrust)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pull certificate: %w", err)
	}
	keyPEM, err := fsutil.ReadLimited(keyFile, 4096, fsutil.ForbidSecret)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pull key: %w", err)
	}
	cert, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("pull certificate and key: %w", err)
	}
	return cert, nil
}

// serveMetrics serves the counters on a loopback address only (plain HTTP; see the report).
func serveMetrics(ctx context.Context, addr string, m *Metrics) error {
	srv := &http.Server{Addr: addr, ReadHeaderTimeout: headerTimeout,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/plain; version=0.0.4")
			_ = m.Write(w)
		})}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// buildTargets creates the configured targets and the host names they talk to.
func buildTargets(cfg Config, m *Metrics) ([]Target, []string, error) {
	hosts := []string{hostOf(cfg.Master.Addr)}
	var out []Target
	seen := map[string]bool{}
	for _, tc := range cfg.Targets {
		var t Target
		var err error
		switch tc.Type {
		case targetCloudflare:
			hosts = append(hosts, "api.cloudflare.com")
			t, err = NewCloudflare(tc.Name, tc.AccountID, tc.ListID, tc.APITokenFile, tc.MaxEntries, m)
		case targetAWSWAF:
			ep := tc.Endpoint
			if ep == "" {
				ep = fmt.Sprintf("https://wafv2.%s.amazonaws.com/", tc.Region)
			}
			hosts = append(hosts, hostOf(ep))
			v6 := (*ipSetRef)(nil)
			if tc.IPSetV6 != nil {
				v6 = &ipSetRef{Name: tc.IPSetV6.Name, ID: tc.IPSetV6.ID}
			}
			t, err = NewAWSWAF(tc.Name, tc.Region, tc.Scope, tc.CredentialsFile, tc.Endpoint,
				&ipSetRef{Name: tc.IPSetV4.Name, ID: tc.IPSetV4.ID}, v6, tc.TakeOwnership, tc.MaxEntries, m)
		case targetOPNsense:
			hosts = append(hosts, hostOf(tc.BaseURL))
			t, err = NewOPNsense(tc.Name, tc.BaseURL, tc.Alias, tc.APICredentials, tc.CAFile, tc.MaxEntries, m)
		}
		if err != nil {
			return nil, nil, err
		}
		if seen[tc.Name] {
			return nil, nil, fmt.Errorf("target name %q used twice", tc.Name)
		}
		seen[tc.Name] = true
		out = append(out, t)
	}
	return out, hosts, nil
}

// hostOf returns the host name of a URL or host:port without the port.
func hostOf(s string) string {
	if u, err := url.Parse(s); err == nil && u.Host != "" {
		return u.Hostname()
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return s
}

// Compile-time checks of the types the daemon uses.
var (
	_ Target = (*Cloudflare)(nil)
	_ Target = (*AWSWAF)(nil)
	_ Target = (*OPNsense)(nil)
)

// serviceUserRE is the syntax of a user name (as in the client configuration).
var serviceUserRE = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)

// Enroll registers the bouncer with its master using a one-time token (session.EnrollAs, role bouncer). The state
// directory must belong to the user that runs it; a root process uses EnrollAsRoot.
func Enroll(ctx context.Context, stateDir, tokenText string) (zone, id string, err error) {
	return enroll(ctx, stateDir, tokenText, nil)
}

func enroll(ctx context.Context, stateDir, tokenText string, persist func([]byte) error) (zone, id string, err error) {
	if err := fsutil.EnsurePrivateDir(stateDir); err != nil {
		return "", "", err
	}
	pins := FilePins{Dir: filepath.Join(stateDir, pinsSubdir)}
	return session.EnrollAs(ctx, pki.RoleBouncer, filepath.Join(stateDir, keysSubdir), pins, tokenText, persist)
}

// EnrollHandover is the enrollment that EnrollAsRoot starts as the service user: it writes the result to w. The
// master key is kept in the state directory of the service user; the handover carries it to root for checks only.
func EnrollHandover(ctx context.Context, stateDir, tokenText string, w io.Writer) error {
	var mk []byte
	zone, id, err := enroll(ctx, stateDir, tokenText, func(k []byte) error {
		mk = k
		return nil
	})
	if err != nil {
		return err
	}
	return session.WriteHandover(w, session.Enrolled{Zone: zone, ID: id, MasterKey: mk})
}

// EnrollAsRoot enrolls as the service user, started from root: the token goes on stdin and the state directory is
// handled by the service user only. configPath must be absolute: the child runs in another directory.
func EnrollAsRoot(ctx context.Context, configPath string, cfg Config, tokenText string) (zone, id string, err error) {
	tok, err := enrolltoken.Parse(strings.TrimSpace(tokenText))
	if err != nil {
		return "", "", err
	}
	args := []string{"enroll", "-config", configPath, "-token-file", "-", "-handover"}
	e, err := session.EnrollAsUser(ctx, cfg.ServiceUser, args, tokenText)
	if err != nil {
		return "", "", err
	}
	if err := e.CheckAnswer(cfg.ServiceUser, tok, true); err != nil {
		return "", "", err
	}
	return e.Zone, e.ID, nil
}

// StatusInfo is the offline view of the state file, for the status command.
type StatusInfo struct {
	Zone, ID     string
	Version      uint64
	ValidUntilMs int64
	Blocks       int
	MasterDryRun *bool
}

// Status reads the enrollment and the state file without starting anything.
func Status(ctx context.Context, stateDir string) (StatusInfo, error) {
	pins := FilePins{Dir: filepath.Join(stateDir, pinsSubdir)}
	id, err := session.LoadAs(ctx, pki.RoleBouncer, filepath.Join(stateDir, keysSubdir), pins)
	if err != nil {
		return StatusInfo{}, err
	}
	info := StatusInfo{Zone: id.Zone, ID: id.ID}
	r, err := liststore.New(filepath.Join(stateDir, stateFile), maxListEntries).Load(id.Zone)
	if err != nil {
		return info, err
	}
	if r.HaveFloor {
		info.Version, info.ValidUntilMs, info.Blocks, info.MasterDryRun = r.Floor.Version, r.Floor.ValidUntilMs, len(r.Entries), r.Floor.MasterDryRun
	}
	return info, nil
}

// PullTokensPath is the file of the pull tokens (hashes only).
func PullTokensPath(cfg Config) string { return filepath.Join(cfg.StateDir, pullTokens) }

// CreateAgentToken creates a one-time enrollment token for a new bouncer agent in the zone of this bouncer. The
// token names the enrollment endpoint and pins the agent CA, as the agent expects.
func CreateAgentToken(cfg Config, name string, ttl time.Duration, now time.Time) (string, error) {
	if cfg.AgentPull == nil {
		return "", errors.New("agent_pull is not configured")
	}
	ctx := context.Background()
	info, err := Status(ctx, cfg.StateDir)
	if err != nil {
		return "", err
	}
	passphrase, err := readSecret(cfg.AgentPull.CAPassphrase)
	if err != nil {
		return "", err
	}
	ca, err := loadOrCreateCA(ctx, filepath.Join(cfg.StateDir, agentCASub), []byte(passphrase), info.ID)
	if err != nil {
		return "", err
	}
	st := &agentStore{path: filepath.Join(cfg.StateDir, agentTokens)}
	secret, err := st.CreateAgentToken(name, info.Zone, ttl, now)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil {
		return "", err
	}
	tok := enrolltoken.Token{Zone: info.Zone, Endpoint: cfg.AgentPull.Endpoint, CAFingerprint: pki.Fingerprint(ca.DER())}
	copy(tok.Secret[:], raw)
	return tok.Encode()
}
