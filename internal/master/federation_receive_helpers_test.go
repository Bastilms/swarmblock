package master

import (
	"context"
	"errors"
	"math"
	"net/netip"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Receive tests run one receiving master r and origin masters that r pins as peers. Messages are built with real
// signatures and delivered with ReceivePeerBatch, without network. The master clock of r is controlled by the test.

const recvAccept = `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"]}`

// recvBase is the start of the receive clock: a fixed time, so no test depends on the wall clock.
var recvBase = time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)

// recvClock is the clock of a receiving master; it moves only when a test moves it. The peer loops of a running
// master read it from their own goroutines, so a test that runs them moves it with advance.
type recvClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *recvClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *recvClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// recvNode starts a master with a controllable clock.
func recvNode(t *testing.T, id string) (*fedNode, *recvClock) {
	t.Helper()
	n := newFedNode(t, id, false)
	c := &recvClock{t: recvBase}
	n.m.clock = c.Now
	return n, c
}

// addPeer makes r pin origin as a peer with trust 1, trust level "trusted" and the given modes.
func addPeer(t *testing.T, r, origin *fedNode, receive, accept string) {
	t.Helper()
	raw := origin.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	_, err = r.m.AddPeer(context.Background(), admin(), raw, prints, PeerSpec{
		Receive: receive, TrustLevel: "trusted", Trust: 1, AcceptPolicy: accept, ForwardPolicy: "{}",
	})
	if err != nil {
		t.Fatal(err)
	}
}

// blockDecision is a shareable block of origin for target, created at nowMs.
func blockDecision(t *testing.T, origin *fedNode, nowMs int64, target string) wire.Decision {
	t.Helper()
	return wire.Decision{ID: newIDOrFail(t), Target: netip.MustParsePrefix(target), Action: wire.Block,
		Source: wire.Local, Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"ssh-bruteforce"},
		CreatedAtMs: nowMs, ExpiresAtMs: nowMs + time.Hour.Milliseconds(), Origin: origin.cfg.MasterID}
}

// relayed signs d as origin and adds one hop per sender, each binding the payload before it.
func relayed(t *testing.T, origin *fedNode, d wire.Decision, senders ...*fedNode) wire.RelayedDecision {
	t.Helper()
	rd := signedDecision(t, origin, d)
	prev := rd.Origin.Payload
	for _, s := range senders {
		h, err := peer.SignHop(s.m.keys, prev, s.cfg.MasterID)
		if err != nil {
			t.Fatal(err)
		}
		rd.Hops = append(rd.Hops, h)
		prev = h.Payload
	}
	return rd
}

func decMsg(rd wire.RelayedDecision) wire.PeerMessage { return wire.PeerMessage{Decision: &rd} }

// deliver sends messages from the named peer of r as one batch.
func deliver(r *fedNode, from string, msgs ...wire.PeerMessage) error {
	return r.m.ReceivePeerBatch(context.Background(), from, wire.PeerBatch{Messages: msgs})
}

// stored reports whether r has a decision with the ID in zone1, in any state.
func stored(t *testing.T, r *fedNode, id string) bool {
	t.Helper()
	_, ok, err := r.m.st.DecisionAny(context.Background(), "zone1", id)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}

// votes counts the live votes r holds for the target in zone1.
func votes(t *testing.T, r *fedNode, target netip.Prefix) int {
	t.Helper()
	rs, err := r.m.st.Reports(context.Background(), "zone1", target, r.m.Now(), 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(rs)
}

// trustOf returns the trust r holds for the peer.
func trustOf(t *testing.T, r *fedNode, id string) float64 {
	t.Helper()
	p, err := r.m.st.Peer(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return p.Trust
}

func sameTrust(a, b float64) bool { return math.Abs(a-b) < 1e-9 }

// setZoneKPeer sets the peer quorum size of zone1 on r, keeping the other defaults.
func setZoneKPeer(t *testing.T, r *fedNode, k uint32) {
	t.Helper()
	pol := scoring.DefaultPolicy()
	pol.Peer.KPeer = k
	if err := r.m.SetZonePolicy(context.Background(), admin(), "zone1", pol); err != nil {
		t.Fatal(err)
	}
}

// storeStep fails the first call of one store method, as a disk error would, and passes the rest through.
type storeStep struct {
	store.Store
	step   string
	failed bool
}

func (s *storeStep) fail(step string) error {
	if s.step == step && !s.failed {
		s.failed = true
		return errInjected
	}
	return nil
}

var errInjected = errors.New("injected store failure")

func (s *storeStep) ActiveByID(ctx context.Context, id string) ([]wire.Decision, error) {
	if err := s.fail("ActiveByID"); err != nil {
		return nil, err
	}
	return s.Store.ActiveByID(ctx, id)
}

func (s *storeStep) PutTombstone(ctx context.Context, id, origin string, t store.Tombstone, nowMs int64, pendingLimit int) error {
	if err := s.fail("PutTombstone"); err != nil {
		return err
	}
	return s.Store.PutTombstone(ctx, id, origin, t, nowMs, pendingLimit)
}

func (s *storeStep) DeleteReports(ctx context.Context, origin, id string) (int64, error) {
	if err := s.fail("DeleteReports"); err != nil {
		return 0, err
	}
	return s.Store.DeleteReports(ctx, origin, id)
}

func (s *storeStep) WithdrawPeerDecision(ctx context.Context, zone, id string, forward, relayed bool, nowMs int64,
	audit store.AuditEvent) (bool, error) {
	if err := s.fail("WithdrawPeerDecision"); err != nil {
		return false, err
	}
	return s.Store.WithdrawPeerDecision(ctx, zone, id, forward, relayed, nowMs, audit)
}

// revocationOf is the origin-signed revocation of a decision of origin.
func revocationOf(t *testing.T, origin *fedNode, id string, nowMs int64) wire.Signed {
	t.Helper()
	rev, err := origin.m.keys.Sign(sign.ContextRevocation, wire.Revocation{DecisionID: id,
		Origin: origin.cfg.MasterID, RevokedAtMs: nowMs, Reason: "test"})
	if err != nil {
		t.Fatal(err)
	}
	return rev
}

func (s *storeStep) ConfirmPeerDecision(ctx context.Context, zone, id string, peers []string, gain, ceil float64,
	nowMs int64, audit store.AuditEvent) (bool, error) {
	if err := s.fail("ConfirmPeerDecision"); err != nil {
		return false, err
	}
	return s.Store.ConfirmPeerDecision(ctx, zone, id, peers, gain, ceil, nowMs, audit)
}

func (s *storeStep) AdjustPeerTrust(ctx context.Context, masterID string, delta, floor, ceil float64,
	audit store.AuditEvent) (float64, bool, error) {
	if err := s.fail("AdjustPeerTrust"); err != nil {
		return 0, false, err
	}
	return s.Store.AdjustPeerTrust(ctx, masterID, delta, floor, ceil, audit)
}
