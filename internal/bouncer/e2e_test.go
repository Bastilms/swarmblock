package bouncer

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// memTarget holds its entries in memory and records the writes.
type memTarget struct {
	mu      sync.Mutex
	entries map[netip.Prefix]bool
}

func (f *memTarget) Name() string              { return "fake" }
func (f *memTarget) Kind() string              { return "fake" }
func (f *memTarget) Max() int                  { return 100 }
func (f *memTarget) Accepts(netip.Prefix) bool { return true }
func (f *memTarget) Foreign() int              { return 0 }

func (f *memTarget) List(context.Context) ([]netip.Prefix, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []netip.Prefix
	for p := range f.entries {
		out = append(out, p)
	}
	return out, nil
}

func (f *memTarget) Apply(_ context.Context, add, remove []netip.Prefix) (Applied, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, p := range remove {
		delete(f.entries, p)
	}
	for _, p := range add {
		f.entries[p] = true
	}
	return Applied{Added: len(add), Removed: len(remove)}, nil
}

func (f *memTarget) has(p netip.Prefix) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.entries[p]
}

// freeAddr returns a loopback address with a free port.
func freeAddr(t *testing.T) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	_ = l.Close()
	return addr
}

// TestBouncerReceivesListOverMutualTLS runs the bouncer's master session against a simulated master on a real
// mutual TLS listener (ML-DSA-65 certificates, X25519MLKEM768), and checks that the list reaches the target.
func TestBouncerReceivesListOverMutualTLS(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	const masterID, zone, bouncerID = "master1", "z1", "b1"

	ca, err := pki.NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	dec := wire.Decision{ID: hexID(1), Zone: zone, Target: netip.MustParsePrefix("1.1.1.1/32"), Action: wire.Block,
		Source: wire.Local, Score: 1, Confidence: 0.5, CreatedAtMs: now.UnixMilli(),
		ExpiresAtMs: now.Add(time.Hour).UnixMilli(), Origin: masterID}
	snap, err := kp.Sign(sign.ContextList, wire.List{Zone: zone, Version: 1,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli(), Upserts: []wire.Decision{dec}})
	if err != nil {
		t.Fatal(err)
	}
	ctl, err := kp.Sign(sign.ContextControl, wire.Control{Zone: zone, Target: bouncerID, Version: 1,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli()})
	if err != nil {
		t.Fatal(err)
	}

	// Master: server certificate and the mutual TLS listener.
	leaf, key, err := ca.IssueServer(pki.Identity{Master: masterID, Role: pki.RoleMaster, Zone: "-", ID: masterID},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := &pki.ServerCert{}
	if err := srvCert.Set(leaf, key); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	caCert, _ := x509.ParseCertificate(ca.DER())
	pool.AddCert(caCert)

	// Bouncer identity, issued by the master's CA.
	bKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(bKey)
	if err != nil {
		t.Fatal(err)
	}
	bCert, err := ca.IssueLeaf(csr, pki.Identity{Master: masterID, Role: pki.RoleBouncer, Zone: zone, ID: bouncerID}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathHeartbeat, func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"server_time_ms":0}`))
	})
	mux.HandleFunc(wire.PathStream, func(w http.ResponseWriter, r *http.Request) {
		enc := json.NewEncoder(w)
		_ = enc.Encode(wire.SyncMessage{Snapshot: &snap})
		_ = enc.Encode(wire.SyncMessage{Control: &ctl})
		w.(http.Flusher).Flush()
		<-r.Context().Done()
	})
	addr := freeAddr(t)
	go func() { _ = serveTLS(ctx, addr, pki.StrictServerConfig(srvCert, pool), 16, nil, mux) }()

	// Bouncer: pinned values and identity files, as enrollment leaves them.
	state := t.TempDir()
	pins := FilePins{Dir: filepath.Join(state, pinsSubdir)}
	keys := filepath.Join(state, keysSubdir)
	for name, v := range map[string][]byte{"master_key": kp.Public().Bytes(), "ca": ca.DER(), "zone": []byte(zone), "client_id": []byte(bouncerID)} {
		if err := pins.SetPinned(ctx, name, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeTestIdentity(keys, bKey, bCert); err != nil {
		t.Fatal(err)
	}
	eng, err := NewEngine(EngineConfig{Zone: zone, BouncerID: bouncerID, Master: kp.Public(), MaxParts: 100,
		MaxWide: 4, StateFile: filepath.Join(state, stateFile), Base: netset.Builtin().Prefixes(), MaxEntries: 1000})
	if err != nil {
		t.Fatal(err)
	}
	target := &memTarget{entries: map[netip.Prefix]bool{}}
	b := &Bouncer{cfg: Config{SyncIntervalSecs: 1, Master: MasterConfig{URL: "https://localhost:" + portOf(addr)}}, stateDir: state, pins: pins, eng: eng,
		targets: []Target{target}, metrics: NewMetrics(), text: &textList{}, kick: make(chan struct{}, 1),
		wouldSeen: map[string]map[netip.Prefix]bool{}}
	link := session.Link{Role: pki.RoleBouncer, Dir: keys, Pins: pins, URL: "https://localhost:" + portOf(addr),
		Addr: addr, ReconnectMin: 10 * time.Millisecond, ReconnectMax: 100 * time.Millisecond,
		Heartbeat: time.Second, RenewFraction: 1.0 / 3.0,
		Beat:  func(context.Context) wire.Heartbeat { return wire.Heartbeat{} },
		Tasks: []func(context.Context, *http.Client) error{b.stream}}
	go func() { _ = link.Keep(ctx) }()
	go b.reconcileLoop(ctx)

	want := netip.MustParsePrefix("1.1.1.1/32")
	deadline := time.Now().Add(15 * time.Second)
	for !target.has(want) {
		if time.Now().After(deadline) {
			t.Fatal("list did not reach the target over mutual TLS")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// TestClassicalKeyExchangeIsRefused: a peer that offers only classical key exchange gets no handshake on the
// own listeners (ADR-0026 to ADR-0029; no fallback).
func TestClassicalKeyExchangeIsRefused(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	leaf, key, err := ca.IssueServer(pki.Identity{Master: "m1", Role: pki.RoleMaster, Zone: "-", ID: "m1"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := &pki.ServerCert{}
	if err := cert.Set(leaf, key); err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	caCert, _ := x509.ParseCertificate(ca.DER())
	pool.AddCert(caCert)
	for name, cfg := range map[string]*tls.Config{
		"pull (no client cert)": pki.EnrollServerConfig(cert),
		"agent (mutual TLS)":    pki.StrictServerConfig(cert, pool),
	} {
		addr := freeAddr(t)
		go func() { _ = serveTLS(ctx, addr, cfg, 4, nil, http.NotFoundHandler()) }()
		time.Sleep(100 * time.Millisecond)
		classical := &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519}, RootCAs: pool, ServerName: "localhost", NextProtos: []string{"h2"}}
		conn, err := tls.Dial("tcp", addr, classical)
		if err == nil {
			_ = conn.Close()
			t.Errorf("%s: classical key exchange accepted", name)
		}
	}
}

func portOf(addr string) string {
	_, p, _ := net.SplitHostPort(addr)
	return p
}

// writeTestIdentity writes the key seed and the certificate where session.LoadAs reads them.
func writeTestIdentity(dir string, key *mldsa.PrivateKey, certDER []byte) error {
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(filepath.Join(dir, "identity.key"), key.Bytes(), 0o600); err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(dir, "identity.crt"), certDER, 0o600)
}
