package master

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Targets are public addresses: the built-in never-block set refuses documentation ranges.

// Federation tests run several masters in one process: each has its own data directory with a SQLite file, its
// own CA and keys, and its peer listener on loopback with real mutual TLS.

const fedPass = "correct horse battery staple"

// fedNode is a running master of a federation test.
type fedNode struct {
	t      *testing.T
	cfg    Config
	m      *Master
	addr   string             // peer listener address, if the node has one
	cancel context.CancelFunc // stops the listener and the dialers
	acks   map[string]int64   // community tests: the outbox position each sub-master acknowledged
}

// newFedNode initialises a master. If endpoint is true, it has a peer listener on loopback that peers dial.
func newFedNode(t *testing.T, id string, endpoint bool) *fedNode {
	t.Helper()
	cfg := DefaultConfig()
	cfg.MasterID = id
	cfg.OperatorID = "op-" + id
	cfg.DataDir = filepath.Join(t.TempDir(), "data")
	n := &fedNode{t: t, cfg: cfg}
	if endpoint {
		ln := listenLoopback(t)
		n.addr = ln.Addr().String()
		n.cfg.PeerEndpoint = n.addr
		ln.Close()
	}
	if err := Init(context.Background(), n.cfg, []byte(fedPass)); err != nil {
		t.Fatal(err)
	}
	n.open()
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = 1
	if err := n.m.CreateZone(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
	return n
}

func listenLoopback(t *testing.T) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

// open opens the master on its data directory; the zone must exist already.
func (n *fedNode) open() {
	n.t.Helper()
	m, err := Open(context.Background(), n.cfg, []byte(fedPass), nil)
	if err != nil {
		n.t.Fatal(err)
	}
	m.fed.retryMax = 300 * time.Millisecond
	m.log = slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn}))
	n.m = m
	n.t.Cleanup(func() {
		if n.cancel != nil {
			n.cancel()
		}
		_ = m.Close()
	})
}

// start runs the peer listener on ln and the dialers.
func (n *fedNode) start(ln net.Listener) {
	ctx, cancel := context.WithCancel(context.Background())
	n.cancel = cancel
	if ln != nil {
		go func() { _ = n.m.ServePeers(ctx, ln) }()
	}
	go n.m.RunPeers(ctx)
}

// stop ends the listener and the dialers, as a crash or an outage does.
func (n *fedNode) stop() {
	n.cancel()
	n.cancel = nil
	time.Sleep(50 * time.Millisecond)
}

// offer returns the signed offer of the node as JSON, for the other side to import.
func (n *fedNode) offer() []byte {
	n.t.Helper()
	s, err := ExportPeerOffer(n.m.keys, n.m.ca, n.cfg)
	if err != nil {
		n.t.Fatal(err)
	}
	b, err := json.Marshal(s)
	if err != nil {
		n.t.Fatal(err)
	}
	return b
}

// peer makes n trust the node to: it receives from and sends to it. forward is the forward policy text.
func (n *fedNode) peer(to *fedNode, receive, forward string) {
	n.t.Helper()
	raw := to.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		n.t.Fatal(err)
	}
	_, err = n.m.AddPeer(context.Background(), admin(), raw, prints, PeerSpec{
		Receive: receive, SendEnabled: true, TrustLevel: "trusted", Trust: 1,
		AcceptPolicy: `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"]}`, ForwardPolicy: forward,
	})
	if err != nil {
		n.t.Fatal(err)
	}
}

// share stores a shareable block of this master, as scoring does, and returns its ID.
func (n *fedNode) share(target string) string {
	n.t.Helper()
	id, err := newID()
	if err != nil {
		n.t.Fatal(err)
	}
	now := time.Now().UnixMilli()
	d := wire.Decision{ID: id, Target: netip.MustParsePrefix(target), Action: wire.Block, Source: wire.Local,
		Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now,
		ExpiresAtMs: now + time.Hour.Milliseconds(), Origin: n.cfg.MasterID}
	if _, err := n.m.st.PutDecision(context.Background(), "zone1", d, nil, nil); err != nil {
		n.t.Fatal(err)
	}
	return id
}

// active reports whether the node holds an active decision with the ID.
func (n *fedNode) active(id string) bool {
	ds, err := n.m.st.ActiveByID(context.Background(), id)
	if err != nil {
		n.t.Fatal(err)
	}
	return len(ds) > 0
}

// fedWait polls cond until it holds or the time is over.
func fedWait(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// pair starts two masters that peer with each other: the endpoint side is the one that dials the smaller ID.
func pair(t *testing.T) (*fedNode, *fedNode) {
	t.Helper()
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	return a, b
}

// listenAgain listens on addr again, for restarts; the test fails if the address is taken.
func listenAgain(t *testing.T, addr string) net.Listener {
	t.Helper()
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	return ln
}

func TestPeersExchangeDecisionsBothWays(t *testing.T) {
	a, b := pair(t)
	fromA := a.share("91.198.174.7/32")
	fedWait(t, "beta to adopt alpha's decision", func() bool { return b.active(fromA) })
	fromB := b.share("91.198.174.8/32")
	fedWait(t, "alpha to adopt beta's decision", func() bool { return a.active(fromB) })
	ds, err := b.m.st.ActiveByID(context.Background(), fromA)
	if err != nil || len(ds) != 1 || ds[0].Source != wire.Peer || ds[0].Origin != "alpha" {
		t.Fatalf("adopted decision = %+v, %v; want source peer from alpha", ds, err)
	}
}

func TestOfflinePeerCatchesUp(t *testing.T) {
	a, b := pair(t)
	first := a.share("91.198.174.7/32")
	fedWait(t, "first decision", func() bool { return b.active(first) })
	// beta is offline while alpha decides; alpha's outbox keeps the changes until beta answers again.
	b.stop()
	var missed []string
	for _, target := range []string{"91.198.174.10/32", "91.198.174.11/32", "185.199.108.0/24"} {
		missed = append(missed, a.share(target))
	}
	time.Sleep(time.Second)
	b.start(listenAgain(t, b.addr))
	for _, id := range missed {
		fedWait(t, "catch-up decision", func() bool { return b.active(id) })
	}
}

func TestCrashAfterCommitLosesNothing(t *testing.T) {
	a, b := pair(t)
	first := a.share("91.198.174.7/32")
	fedWait(t, "first decision", func() bool { return b.active(first) })
	// alpha stops sending, the decision is committed, and then alpha restarts from its files.
	a.stop()
	committed := a.share("91.198.174.12/32")
	if err := a.m.Close(); err != nil {
		t.Fatal(err)
	}
	a.open()
	a.start(listenAgain(t, a.addr))
	fedWait(t, "decision committed before the crash", func() bool { return b.active(committed) })
}

// failingStore fails the first n adoptions with an error, as a disk error would.
type failingStore struct {
	store.Store
	mu    sync.Mutex
	fails int
}

func (s *failingStore) AdoptPeerDecision(ctx context.Context, zone string, d wire.Decision, from string,
	relay []byte, audit store.AuditEvent) (bool, error) {
	s.mu.Lock()
	if s.fails > 0 {
		s.fails--
		s.mu.Unlock()
		return false, errors.New("injected store failure")
	}
	s.mu.Unlock()
	return s.Store.AdoptPeerDecision(context.Background(), zone, d, from, relay, audit)
}

func TestStoreErrorIsRepeatedThenApplied(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	b.m.st = &failingStore{Store: b.m.st, fails: 2}
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	id := a.share("91.198.174.7/32")
	fedWait(t, "decision applied after the store recovered", func() bool { return b.active(id) })
}

func TestCompromisedPeerCannotLiftBlocksOrAddressOthers(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", false)
	g := newFedNode(t, "gamma", false)
	b.peer(a, "apply", "{}")
	b.peer(g, "apply", "{}")
	a.peer(b, "apply", "{}")
	a.start(listenAgain(t, a.addr))
	b.start(nil)
	id := a.share("91.198.174.7/32")
	ctx := context.Background()
	// Let beta adopt alpha's decision with a direct batch first, so there is something to lift.
	stored, err := a.m.st.ActiveByID(ctx, id)
	if err != nil || len(stored) != 1 {
		t.Fatalf("alpha's decision: %v, %v", len(stored), err)
	}
	legit, err := a.m.signOrigin(stored[0])
	if err != nil {
		t.Fatal(err)
	}
	if err := b.m.ReceivePeerBatch(ctx, "alpha", wire.PeerBatch{Messages: []wire.PeerMessage{{Decision: &legit}}}); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "beta holds alpha's decision", func() bool { return b.active(id) })

	now := time.Now().UnixMilli()
	batch := func(msgs ...wire.PeerMessage) wire.PeerBatch { return wire.PeerBatch{Messages: msgs} }
	// 1. A revocation of alpha's decision signed by gamma: gamma is not its origin.
	rev, err := g.m.keys.Sign(sign.ContextRevocation, wire.Revocation{DecisionID: id, Origin: "alpha",
		RevokedAtMs: now, Reason: "lift"})
	if err != nil {
		t.Fatal(err)
	}
	if err := b.m.ReceivePeerBatch(ctx, "gamma", batch(wire.PeerMessage{Revocation: &rev})); err != nil {
		t.Fatal(err)
	}
	if !b.active(id) {
		t.Fatal("a revocation by another master lifted alpha's block")
	}
	// 2. An allow decision of gamma: only block decisions are adopted from peers.
	allowID := newIDOrFail(t)
	allow := signedDecision(t, g, wire.Decision{ID: allowID, Target: netip.MustParsePrefix("185.199.108.0/24"),
		Action: wire.Allow, Source: wire.Local, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now,
		ExpiresAtMs: now + 3600_000, Origin: "gamma"})
	if err := b.m.ReceivePeerBatch(ctx, "gamma", batch(wire.PeerMessage{Decision: &allow})); err != nil {
		t.Fatal(err)
	}
	if b.active(allowID) {
		t.Fatal("an allow decision from a peer was adopted")
	}
	// 3. A decision of gamma that names alpha's address: peer addresses are never blocked.
	peerID := newIDOrFail(t)
	onPeer := signedDecision(t, g, wire.Decision{ID: peerID, Target: netip.MustParsePrefix("127.0.0.1/32"),
		Action: wire.Block, Source: wire.Local, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now,
		ExpiresAtMs: now + 3600_000, Origin: "gamma"})
	if err := b.m.ReceivePeerBatch(ctx, "gamma", batch(wire.PeerMessage{Decision: &onPeer})); err != nil {
		t.Fatal(err)
	}
	if b.active(peerID) {
		t.Fatal("a decision against a peer address was adopted")
	}
	// 4. A decision that claims to be alpha's, signed by gamma.
	forgedID := newIDOrFail(t)
	forged := signedDecision(t, g, wire.Decision{ID: forgedID, Target: netip.MustParsePrefix("91.198.175.9/32"),
		Action: wire.Block, Source: wire.Local, Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now,
		ExpiresAtMs: now + 3600_000, Origin: "alpha"})
	if err := b.m.ReceivePeerBatch(ctx, "gamma", batch(wire.PeerMessage{Decision: &forged})); err != nil {
		t.Fatal(err)
	}
	if b.active(forgedID) {
		t.Fatal("a decision with a forged origin was adopted")
	}
}

func newIDOrFail(t *testing.T) string {
	t.Helper()
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// signedDecision signs d with the key of the node, as its origin, and wraps it as a message payload.
func signedDecision(t *testing.T, n *fedNode, d wire.Decision) wire.RelayedDecision {
	t.Helper()
	s, err := n.m.keys.Sign(sign.ContextDecision, d)
	if err != nil {
		t.Fatal(err)
	}
	return wire.RelayedDecision{Origin: s}
}

func TestPeerListenerRefusesClassicalTLS(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	a.start(listenAgain(t, a.addr))
	// A classical client: X25519 only, no post-quantum key exchange. Own paths refuse it.
	conf := &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		InsecureSkipVerify: true, //nolint:gosec // only the key exchange is under test
	}
	conn, err := tls.Dial("tcp", a.addr, conf)
	if err == nil {
		_ = conn.Close()
		t.Fatal("a classical key exchange was accepted on the peer listener")
	}
}

func TestDecisionRelayedThroughThreeMastersGetsOneHop(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	g := newFedNode(t, "gamma", false)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	// beta forwards adopted decisions to gamma; gamma dials beta. Gamma pins alpha's key, which the chain needs,
	// without receiving from alpha: until the key directory exists, a relayed origin must be a known peer.
	b.peer(g, "none", `{"only_local":false}`)
	g.peer(b, "apply", "{}")
	g.peer(a, "none", "{}")
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	g.start(nil)
	id := a.share("91.198.174.7/32")
	fedWait(t, "gamma to adopt the relayed decision", func() bool { return g.active(id) })
	c, ok, err := g.m.st.PeerChain(context.Background(), "zone1", id)
	if err != nil || !ok {
		t.Fatalf("chain at gamma: %v, %v", ok, err)
	}
	var rd wire.RelayedDecision
	if err := json.Unmarshal(c.Relay, &rd); err != nil {
		t.Fatal(err)
	}
	if c.From != "beta" || len(rd.Hops) != 1 {
		t.Fatalf("gamma got from %s with %d hops; want beta with one hop", c.From, len(rd.Hops))
	}
}

func TestRevocationWithdrawsAtPeers(t *testing.T) {
	a, b := pair(t)
	id := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
	if err := a.m.RemoveDecision(context.Background(), admin(), "zone1", id); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "beta withdraws the revoked decision", func() bool { return !b.active(id) })
	if t2, ok, err := b.m.st.Tombstone(context.Background(), id, a.cfg.MasterID); err != nil || !ok || t2.UntilMs == 0 {
		t.Fatalf("tombstone at beta: %v, %v", ok, err)
	}
}

func TestRemovingPeerWithdrawsItsDecisions(t *testing.T) {
	a, b := pair(t)
	id := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
	if err := b.m.RemovePeer(context.Background(), admin(), "alpha", false); err != nil {
		t.Fatal(err)
	}
	if b.active(id) {
		t.Fatal("decision of a removed peer is still active")
	}
	if _, err := b.m.st.Peer(context.Background(), "alpha"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("removed peer still stored: %v", err)
	}
}
