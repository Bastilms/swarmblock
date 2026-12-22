//go:build unix

package agent

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestAgentFollowsItsBouncerEndToEnd runs a simulated master, a real bouncer listener and a real agent (fetch over
// mutual TLS, apply over the local socket). The master's messages reach the bouncer's engine; the agent sets the
// block of its fake firewall, goes to dry run when the master asks for it, and sets blocks again when it is live.
func TestAgentFollowsItsBouncerEndToEnd(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const zone, bouncerID = "z1", "b1"
	dir := t.TempDir()
	master, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	beng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: zone, BouncerID: bouncerID, Master: master.Public(),
		MaxParts: 1000, MaxWide: 4})
	if err != nil {
		t.Fatal(err)
	}

	// The bouncer's agent listeners.
	passFile := filepath.Join(dir, "ca.pass")
	if err := os.WriteFile(passFile, []byte("passphrase-of-the-test-agent-ca\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	bdir := filepath.Join(dir, "bouncer")
	if err := os.Mkdir(bdir, 0o700); err != nil {
		t.Fatal(err)
	}
	mtls, enroll := freeLocalAddr(t), freeLocalAddr(t)
	l, err := bouncer.NewAgentListeners(ctx, bdir, zone, bouncerID, beng, bouncer.AgentConfig{Listen: mtls,
		EnrollListen: enroll, CAPassphrase: passFile, ServerNames: []string{"127.0.0.1"}, Endpoint: enroll,
		CertValidity: 3600, AllowedNets: []string{"127.0.0.0/8"}, RatePerMin: 1000, ConnsPerIP: 100})
	if err != nil {
		t.Fatal(err)
	}
	l.Serve(ctx)
	waitTCP(t, mtls)
	waitTCP(t, enroll)
	token, err := l.Token("agent1", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}

	// The real agent enrolls, then runs its fetch and apply parts.
	adir := filepath.Join(dir, "agent")
	keyFile := filepath.Join(adir, "master.pub")
	if err := os.MkdirAll(adir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, master.Public().Bytes(), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg := Config{Zone: zone, StateDir: filepath.Join(adir, "fetch"), ApplyStateDir: filepath.Join(adir, "apply"),
		BouncerURL: "https://" + mtls, MasterKeyFile: keyFile, IntervalSecs: 1,
		SocketPath: filepath.Join(adir, "apply.sock"), PeerUID: os.Geteuid(), MaxParts: 1000, MaxWideBlocks: 4}
	cfg.applyDefaults()
	if _, err := Enroll(ctx, cfg, token); err != nil {
		t.Fatal(err)
	}
	ident, err := readIdentity(cfg.ApplyStateDir)
	if err != nil {
		t.Fatal(err)
	}
	if ident.Bouncer != bouncerID {
		t.Fatalf("apply identity names bouncer %q, want %q", ident.Bouncer, bouncerID)
	}

	target := &fakeTarget{set: map[netip.Prefix]bool{}}
	aeng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: zone, BouncerID: ident.Bouncer, Master: master.Public(),
		MaxParts: 1000, MaxWide: 4, StateFile: filepath.Join(cfg.ApplyStateDir, stateFile),
		Base: staticProtection(cfg), MaxEntries: 1000})
	if err != nil {
		t.Fatal(err)
	}
	a := &applier{cfg: cfg, eng: aeng, backend: target, kick: make(chan struct{}, 1),
		readGW: func(context.Context) ([]netip.Addr, error) { return nil, nil }}
	ln, err := listenLocal(cfg.SocketPath)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() { _ = a.serveLocal(ctx, ln, uint32(cfg.PeerUID)) }()
	f, err := newFetcher(cfg, socketSender(cfg.SocketPath))
	if err != nil {
		t.Fatal(err)
	}

	// The simulated master: its messages go to the bouncer's engine, as the bouncer's stream delivers them.
	now := time.Now()
	toBouncer := func(m wire.SyncMessage) {
		t.Helper()
		if _, err := beng.Handle(m, time.Now(), time.Now()); err != nil {
			t.Fatal(err)
		}
	}
	control := func(version uint64, dry bool) wire.SyncMessage {
		t.Helper()
		c := wire.Control{Zone: zone, Target: bouncerID, Version: version,
			ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: time.Now().UnixMilli(),
			Master: wire.DryRun{Enabled: dry}}
		s, err := master.Sign(sign.ContextControl, c)
		if err != nil {
			t.Fatal(err)
		}
		return wire.SyncMessage{Control: &s}
	}
	list := func(from, version uint64, ups ...wire.Decision) wire.SyncMessage {
		t.Helper()
		l := wire.List{Zone: zone, From: from, Version: version, ValidUntilMs: now.Add(time.Hour).UnixMilli(),
			MasterTimeMs: time.Now().UnixMilli(), Upserts: ups}
		s, err := master.Sign(sign.ContextList, l)
		if err != nil {
			t.Fatal(err)
		}
		if from == 0 {
			return wire.SyncMessage{Snapshot: &s}
		}
		return wire.SyncMessage{Delta: &s}
	}
	blk := func(id byte, target string) wire.Decision { return block(id, target, now.Add(time.Hour)) }
	round := func() {
		t.Helper()
		if err := f.round(ctx); err != nil {
			t.Fatal(err)
		}
		a.reconcile(ctx)
	}

	// Live: the snapshot's block is set.
	toBouncer(control(1, false))
	toBouncer(list(0, 1, blk(1, "1.1.1.1/32")))
	round()
	if got := target.addrs(); !slices.Equal(got, []string{"1.1.1.1/32"}) {
		t.Fatalf("live: target = %v", got)
	}

	// The master goes to dry run; a new block must not be set, the old one stays.
	toBouncer(control(2, true))
	toBouncer(list(1, 2, blk(2, "2.2.2.2/32")))
	round()
	if got := target.addrs(); !slices.Equal(got, []string{"1.1.1.1/32"}) {
		t.Fatalf("master dry run: target = %v, want only the old block", got)
	}

	// Live again: the block of the dry run is set.
	toBouncer(control(3, false))
	round()
	if got := target.addrs(); !slices.Equal(got, []string{"1.1.1.1/32", "2.2.2.2/32"}) {
		t.Fatalf("live again: target = %v", got)
	}
}

// freeLocalAddr returns a loopback address that was free a moment ago.
func freeLocalAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	return ln.Addr().String()
}

// waitTCP waits until addr accepts connections.
func waitTCP(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatalf("%s not listening", addr)
}
