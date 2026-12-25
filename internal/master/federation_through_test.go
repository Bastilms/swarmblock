package master

import (
	"context"
	"encoding/json"
	"errors"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// throughWorld is a receiving master r that pins gamma (the origin), alpha and beta as peers. A block of gamma is
// delivered by alpha, so alpha relays it; the cases below vary who is the origin and who the hop.
type throughWorld struct {
	r, gamma, alpha, beta *fedNode
	now                   int64
}

func newThroughWorld(t *testing.T) throughWorld {
	t.Helper()
	r, clk := recvNode(t, "recv")
	alpha, gamma, beta := newFedNode(t, "alpha", false), newFedNode(t, "gamma", false), newFedNode(t, "beta", false)
	addPeer(t, r, alpha, "apply", recvAccept)
	addPeer(t, r, gamma, "apply", recvAccept)
	addPeer(t, r, beta, "apply", recvAccept)
	return throughWorld{r: r, gamma: gamma, alpha: alpha, beta: beta, now: clk.Now().UnixMilli()}
}

// adoptBlock adopts a block of origin for target over the given chain, delivered by the last sender.
func (w throughWorld) adoptBlock(t *testing.T, origin *fedNode, target string, senders ...*fedNode) wire.Decision {
	t.Helper()
	d := blockDecision(t, origin, w.now, target)
	if err := deliver(w.r, senders[len(senders)-1].cfg.MasterID, decMsg(relayed(t, origin, d, senders...))); err != nil {
		t.Fatal(err)
	}
	if !w.r.active(d.ID) {
		t.Fatalf("block for %s was not adopted", target)
	}
	return d
}

// TestDisabledOriginWithdrawsItsRelayedBlock: the block of gamma that alpha relays is withdrawn when gamma is disabled,
// and it does not come back through alpha while gamma is disabled; it does when gamma is enabled again.
func TestDisabledOriginWithdrawsItsRelayedBlock(t *testing.T) {
	w := newThroughWorld(t)
	d := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	updatePeerOrFail(t, w.r, "gamma", PeerChange{Enabled: ptrBool(false)})
	if w.r.active(d.ID) {
		t.Fatal("the relayed block of a disabled origin is still active")
	}
	// The refusal is counted without a penalty, so the delivery itself may return no error.
	_ = deliver(w.r, "alpha", decMsg(relayed(t, w.gamma, d, w.alpha)))
	if w.r.active(d.ID) {
		t.Fatal("the block came back through alpha while its origin is disabled")
	}
	updatePeerOrFail(t, w.r, "gamma", PeerChange{Enabled: ptrBool(true)})
	if err := deliver(w.r, "alpha", decMsg(relayed(t, w.gamma, d, w.alpha))); err != nil {
		t.Fatal(err)
	}
	if !w.r.active(d.ID) {
		t.Fatal("alpha's delivery after the origin was enabled again did not bring the block back")
	}
}

// TestRemovedOriginWithdrawsItsRelayedBlock: removing gamma withdraws the block alpha relays and refuses it again;
// with keep_key the refusal holds too, as the peer row is gone.
func TestRemovedOriginWithdrawsItsRelayedBlock(t *testing.T) {
	for _, keepKey := range []bool{false, true} {
		t.Run(map[bool]string{false: "key revoked", true: "keep key"}[keepKey], func(t *testing.T) {
			w := newThroughWorld(t)
			d := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
			if err := w.r.m.RemovePeer(context.Background(), admin(), "gamma", keepKey); err != nil {
				t.Fatal(err)
			}
			if w.r.active(d.ID) {
				t.Fatal("the relayed block of a removed origin is still active")
			}
			_ = deliver(w.r, "alpha", decMsg(relayed(t, w.gamma, d, w.alpha)))
			if w.r.active(d.ID) {
				t.Fatal("the block came back through alpha after its origin was removed")
			}
		})
	}
}

// TestHopWithdrawsBlocksOfItsChain: gamma's block reaches us as gamma -> alpha -> beta. Disabling or removing alpha,
// the middle hop, withdraws it, although beta delivered it.
func TestHopWithdrawsBlocksOfItsChain(t *testing.T) {
	cases := []struct {
		name string
		do   func(t *testing.T, w throughWorld)
	}{
		{"disabled", func(t *testing.T, w throughWorld) {
			updatePeerOrFail(t, w.r, "alpha", PeerChange{Enabled: ptrBool(false)})
		}},
		{"removed", func(t *testing.T, w throughWorld) {
			if err := w.r.m.RemovePeer(context.Background(), admin(), "alpha", false); err != nil {
				t.Fatal(err)
			}
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newThroughWorld(t)
			d := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha, w.beta)
			c.do(t, w)
			if w.r.active(d.ID) {
				t.Fatalf("the block over the %s hop is still active", c.name)
			}
		})
	}
}

// TestUnrelatedBlockOfTheRelayStays: a block of beta that alpha relays does not involve gamma, so disabling gamma
// leaves it active.
func TestUnrelatedBlockOfTheRelayStays(t *testing.T) {
	w := newThroughWorld(t)
	other := w.adoptBlock(t, w.beta, "91.198.176.0/24", w.alpha)
	mine := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	updatePeerOrFail(t, w.r, "gamma", PeerChange{Enabled: ptrBool(false)})
	if w.r.active(mine.ID) {
		t.Fatal("the block of gamma is still active")
	}
	if !w.r.active(other.ID) {
		t.Fatal("a block of beta relayed by alpha was withdrawn with gamma")
	}
}

// TestCommunityBlockOfTheChainStays: a community block of gamma that the upstream community alpha delivers over the
// hop gamma is not withdrawn when gamma is disabled: only the upstream community withdraws community decisions.
func TestCommunityBlockOfTheChainStays(t *testing.T) {
	r, clk := recvNode(t, "recv")
	com, gamma := newFedNode(t, "alpha", false), newFedNode(t, "gamma", false)
	addUpstream(t, r, com)
	addPeer(t, r, gamma, "apply", recvAccept)
	setCommunityCounts(t, r, true)
	setZonePeerQuorum(t, r, 1, 0.5)
	d := blockDecision(t, gamma, clk.Now().UnixMilli(), "91.198.174.0/24")
	d.Source = wire.Community
	if err := deliver(r, "alpha", decMsg(relayed(t, gamma, d, com))); err != nil {
		t.Fatal(err)
	}
	if !r.active(d.ID) {
		t.Fatal("the community block was not adopted")
	}
	updatePeerOrFail(t, r, "gamma", PeerChange{Enabled: ptrBool(false)})
	if !r.active(d.ID) {
		t.Fatal("a community block was withdrawn with its origin, which is not its upstream")
	}
}

// TestReceiveModeChangeKeepsRelayedBlock: leaving receive mode apply for gamma drops only what gamma delivered (as
// before); a block that gamma originated and alpha relays stays.
func TestReceiveModeChangeKeepsRelayedBlock(t *testing.T) {
	w := newThroughWorld(t)
	d := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	updatePeerOrFail(t, w.r, "gamma", PeerChange{Receive: ptrString("observe")})
	if !w.r.active(d.ID) {
		t.Fatal("a change of the receive mode withdrew a block that gamma did not deliver")
	}
}

// TestRepeatedDisableAfterErrorCompletes: a failed withdrawal leaves the peer enabled and the blocks active; the
// repeated call withdraws what is left.
func TestRepeatedDisableAfterErrorCompletes(t *testing.T) {
	w := newThroughWorld(t)
	d1 := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	d2 := w.adoptBlock(t, w.gamma, "91.198.176.0/24", w.alpha)
	w.r.m.st = &storeStep{Store: w.r.m.st, step: "WithdrawPeerDecision"}
	if _, err := w.r.m.UpdatePeer(context.Background(), admin(), "gamma", PeerChange{Enabled: ptrBool(false)}); err == nil {
		t.Fatal("the injected failure did not reach the disable")
	}
	if p, _ := w.r.m.st.Peer(context.Background(), "gamma"); !p.Enabled {
		t.Fatal("the peer was disabled although its withdrawal failed")
	}
	updatePeerOrFail(t, w.r, "gamma", PeerChange{Enabled: ptrBool(false)})
	if w.r.active(d1.ID) || w.r.active(d2.ID) {
		t.Fatal("the repeated disable left a relayed block active")
	}
}

// stepHook runs hook once, after the first Peers read returned. That read builds the pins that verify the chain, so
// a change made by hook arrives after the verification and before the decide lock is checked.
type stepHook struct {
	store.Store
	hook  func()
	fired bool
}

func (s *stepHook) Peers(ctx context.Context) ([]store.Peer, error) {
	ps, err := s.Store.Peers(ctx)
	if !s.fired {
		s.fired = true
		s.hook()
	}
	return ps, err
}

// TestHopRemovedWhileWaitingIsRefused: gamma -> beta -> alpha reaches us from alpha, which is in observe mode. beta is
// disabled or removed after the chain was verified and before the lock is checked: the decision is refused and not
// adopted, and the refusal costs alpha nothing.
func TestHopRemovedWhileWaitingIsRefused(t *testing.T) {
	cases := []struct {
		name string
		hop  func(s store.Store) error
	}{
		{"disabled", func(s store.Store) error {
			p, err := s.Peer(context.Background(), "beta")
			if err != nil {
				return err
			}
			p.Enabled = false
			return s.UpdatePeer(context.Background(), p, testAudit)
		}},
		{"removed", func(s store.Store) error {
			return s.DeletePeer(context.Background(), "beta", testAudit)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			w := newThroughWorld(t)
			// Observe mode adopts without a vote count, so the check under the lock is the only one left.
			updatePeerOrFail(t, w.r, "alpha", PeerChange{Receive: ptrString("observe")})
			d := blockDecision(t, w.gamma, w.now, "91.198.174.0/24")
			rd := relayed(t, w.gamma, d, w.beta, w.alpha)
			inner := w.r.m.st
			var hopErr error
			w.r.m.st = &stepHook{Store: inner, hook: func() { hopErr = c.hop(inner) }}
			_ = deliver(w.r, "alpha", decMsg(rd))
			if hopErr != nil {
				t.Fatal(hopErr)
			}
			if w.r.active(d.ID) {
				t.Fatalf("a block over a %s hop was adopted", c.name)
			}
		})
	}
}

// TestDisableAgainWithdrawsRelayedBlock: a peer that was disabled before the withdrawal existed keeps its relayed
// blocks; disabling it again withdraws them.
func TestDisableAgainWithdrawsRelayedBlock(t *testing.T) {
	w := newThroughWorld(t)
	d := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	p, err := w.r.m.st.Peer(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	p.Enabled = false
	if err := w.r.m.st.UpdatePeer(context.Background(), p, testAudit); err != nil {
		t.Fatal(err)
	}
	if !w.r.active(d.ID) {
		t.Fatal("the setup did not leave the relayed block active")
	}
	updatePeerOrFail(t, w.r, "alpha", PeerChange{Enabled: ptrBool(false)})
	if w.r.active(d.ID) {
		t.Fatal("disabling an already disabled peer did not withdraw its relayed block")
	}
}

// cancelAfterWithdraw cancels the request after its first withdrawal, as a client that gives up mid-way would.
type cancelAfterWithdraw struct {
	store.Store
	cancel context.CancelFunc
}

func (s *cancelAfterWithdraw) WithdrawPeerDecision(ctx context.Context, zone, id string, forward, relayed bool,
	nowMs int64, audit store.AuditEvent) (bool, error) {
	ok, err := s.Store.WithdrawPeerDecision(ctx, zone, id, forward, relayed, nowMs, audit)
	s.cancel()
	return ok, err
}

// TestCancelledDisableCompletes: the request is cancelled after the first of two withdrawals. The peer is disabled,
// and both blocks are withdrawn.
func TestCancelledDisableCompletes(t *testing.T) {
	w := newThroughWorld(t)
	d1 := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	d2 := w.adoptBlock(t, w.gamma, "91.198.176.0/24", w.alpha)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.r.m.st = &cancelAfterWithdraw{Store: w.r.m.st, cancel: cancel}
	if _, err := w.r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: ptrBool(false)}); err != nil {
		t.Fatalf("the cancelled request failed: %v", err)
	}
	if p, _ := w.r.m.st.Peer(context.Background(), "alpha"); p.Enabled {
		t.Fatal("the peer stayed enabled after its withdrawal was cut off")
	}
	if w.r.active(d1.ID) || w.r.active(d2.ID) {
		t.Fatal("a block of the disabled peer stayed active after the cut-off request")
	}
}

// TestCancelledRemoveCompletes: the same for a removal, which withdraws and then deletes the peer.
func TestCancelledRemoveCompletes(t *testing.T) {
	w := newThroughWorld(t)
	d1 := w.adoptBlock(t, w.gamma, "91.198.174.0/24", w.alpha)
	d2 := w.adoptBlock(t, w.gamma, "91.198.176.0/24", w.alpha)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	w.r.m.st = &cancelAfterWithdraw{Store: w.r.m.st, cancel: cancel}
	if err := w.r.m.RemovePeer(ctx, admin(), "alpha", false); err != nil {
		t.Fatalf("the cancelled request failed: %v", err)
	}
	if _, err := w.r.m.st.Peer(context.Background(), "alpha"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the peer survived a cut-off removal: %v", err)
	}
	if w.r.active(d1.ID) || w.r.active(d2.ID) {
		t.Fatal("a block of the removed peer stayed active after the cut-off request")
	}
}

// testAudit is the audit event of the direct store writes in these tests.
var testAudit = store.AuditEvent{Actor: "test", Action: "test", Details: json.RawMessage("{}")}
