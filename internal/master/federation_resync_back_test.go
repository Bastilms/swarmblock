package master

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A disabled peer gets its decisions back whichever master disabled the other. The disabling master may be the one
// that dials (smaller ID) or the one that is dialled: only the dialled side has no flag of its own to act on, so the
// peer has to be asked for a full resync in the answer to a poll.
func TestDisabledPeerGetsDecisionsBackFromBothSides(t *testing.T) {
	ctx := context.Background()
	off, on := false, true
	for _, disabler := range []string{"alpha", "beta"} {
		t.Run("disabled by "+disabler, func(t *testing.T) {
			a, b := pair(t)
			d, p := a, b
			if disabler == "beta" {
				d, p = b, a
			}
			id := p.share("91.198.174.7/32")
			fedWait(t, "disabler holds the decision", func() bool { return d.active(id) })

			if _, err := d.m.UpdatePeer(ctx, admin(), p.cfg.MasterID, PeerChange{Enabled: &off}); err != nil {
				t.Fatal(err)
			}
			if d.active(id) {
				t.Fatal("decision of a disabled peer is still active")
			}
			if _, err := d.m.UpdatePeer(ctx, admin(), p.cfg.MasterID, PeerChange{Enabled: &on}); err != nil {
				t.Fatal(err)
			}
			fedWaitBack(t, "the decision comes back", func() bool { return d.active(id) })
		})
	}
}

// fedWaitBack is fedWait for a decision that comes back in a resync: a poll that was parked at the cut-off is answered
// at its end, up to peer.PollWait later, and only that answer asks for the resync.
func fedWaitBack(t *testing.T, what string, cond func() bool) {
	t.Helper()
	// Two parked polls can pass before the answer that asks: up to 2 x peer.PollWait, within the 80 s of the docs.
	deadline := time.Now().Add(90 * time.Second)
	for time.Now().Before(deadline) {
		if cond() {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

// countRuns records the resync runs that a master starts as the receiver, per peer.
type countRuns struct {
	store.Store
	mu   sync.Mutex
	runs map[string][]string
}

func (s *countRuns) StartRxRun(ctx context.Context, masterID, run string) error {
	s.mu.Lock()
	s.runs[masterID] = append(s.runs[masterID], run)
	s.mu.Unlock()
	return s.Store.StartRxRun(ctx, masterID, run)
}

func (s *countRuns) started(masterID string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.runs[masterID])
}

// Two new peers that meet for the first time run one full resync per direction, not two.
func TestNewPeersRunOneFullResyncPerDirection(t *testing.T) {
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	ida := a.share("91.198.174.7/32")
	idb := b.share("91.198.174.8/32")
	ca := &countRuns{Store: a.m.st, runs: map[string][]string{}}
	cb := &countRuns{Store: b.m.st, runs: map[string][]string{}}
	a.m.st, b.m.st = ca, cb
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))

	fedWait(t, "both decisions are adopted", func() bool { return a.active(idb) && b.active(ida) })
	time.Sleep(3 * time.Second)
	if n := ca.started("beta"); n != 1 {
		t.Errorf("alpha received %d resync runs from beta, want 1", n)
	}
	if n := cb.started("alpha"); n != 1 {
		t.Errorf("beta received %d resync runs from alpha, want 1", n)
	}
}

// A peer that does not send (send_enabled=false) and is asked for a resync does not poll in a loop: its polls
// are answered after the poll wait, as before.
func TestPeerThatDoesNotSendDoesNotPollInLoop(t *testing.T) {
	ctx := context.Background()
	off, on := false, true
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	if _, err := a.m.UpdatePeer(ctx, admin(), "beta", PeerChange{SendEnabled: &off}); err != nil {
		t.Fatal(err)
	}
	// Beta's cut-off of alpha sets its flag for a full resync, which alpha does not send.
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	calls := &countPeerCalls{Store: a.m.st}
	a.m.st = calls
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))

	time.Sleep(2 * time.Second)
	before := calls.load()
	time.Sleep(3 * time.Second)
	// The send loop reads the row about every 500 ms; a poll loop would read it many times more often.
	if n := calls.load() - before; n > 10 {
		t.Fatalf("%d reads of the peer row in 3 s, want at most 10", n)
	}
}

// countPeerCalls counts the reads of a peer row by its ID, the step of every send and poll loop.
type countPeerCalls struct {
	store.Store
	mu sync.Mutex
	n  int
}

func (s *countPeerCalls) Peer(ctx context.Context, id string) (store.Peer, error) {
	if id == "beta" {
		s.mu.Lock()
		s.n++
		s.mu.Unlock()
	}
	return s.Store.Peer(ctx, id)
}

func (s *countPeerCalls) load() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.n
}

// A peer that was imported with receive none has its messages discarded, and the cursor still moves on. When the
// receive mode is changed to apply, the blocks it sent before must come back in a full resync, whichever master
// switched the mode: the one that dials the peer or the one that is dialled.
func TestSwitchedReceiveModeGetsDecisionsBack(t *testing.T) {
	ctx := context.Background()
	apply := "apply"
	for _, switcher := range []string{"alpha", "beta"} {
		t.Run("switched by "+switcher, func(t *testing.T) {
			a := newFedNode(t, "alpha", true)
			b := newFedNode(t, "beta", true)
			a.peer(b, "none", "{}")
			b.peer(a, "none", "{}")
			a.start(listenAgain(t, a.addr))
			b.start(listenAgain(t, b.addr))
			sw, other := a, b
			if switcher == "beta" {
				sw, other = b, a
			}
			id := other.share("91.198.174.7/32")
			// Sent while the mode is none: discarded, and the cursor moves on.
			time.Sleep(3 * time.Second)
			if sw.active(id) {
				t.Fatal("decision was adopted while the receive mode is none")
			}
			if _, err := sw.m.UpdatePeer(ctx, admin(), other.cfg.MasterID, PeerChange{Receive: &apply}); err != nil {
				t.Fatal(err)
			}
			fedWaitBack(t, "the decision sent before the switch comes back", func() bool { return sw.active(id) })
		})
	}
}

// gapHook runs fn once, when the store method at is first called: fn is a request for a resync that comes after the
// last page was processed and before the step writes its run state. The steps run in the test goroutine, so the
// request is deterministic.
type gapHook struct {
	store.Store
	at    string
	mu    sync.Mutex
	fn    func()
	fired bool
}

func (h *gapHook) SetPeerInCursor(ctx context.Context, masterID string, cursor int64) error {
	h.fire("SetPeerInCursor")
	return h.Store.SetPeerInCursor(ctx, masterID, cursor)
}

func (h *gapHook) ActiveFromUnlisted(ctx context.Context, from string) ([]store.DecisionRef, error) {
	h.fire("ActiveFromUnlisted")
	return h.Store.ActiveFromUnlisted(ctx, from)
}

func (h *gapHook) fire(method string) {
	h.mu.Lock()
	fn := h.fn
	if method != h.at {
		fn = nil
	} else {
		h.fn, h.fired = nil, true
	}
	h.mu.Unlock()
	if fn != nil {
		fn()
	}
}

func (h *gapHook) didFire() bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.fired
}

// A request for a full resync that comes while a run of the peer is being received must survive the end of that run,
// when this master dials the peer: the run's end clears the flag only if no request came after the run was read.
func TestRequestDuringRunSurvivesRunEndWhenDialling(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	// Only the listener of beta runs; alpha, which dials beta, is driven by the test.
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ln := listenAgain(t, b.addr)
	go func() { _ = b.m.ServePeers(sctx, ln) }()
	setIn := func(st store.Store) error { return st.SetPeerInResync(ctx, "beta", nil, true) }
	if err := a.m.fed.requestResync("beta", func() error { return setIn(a.m.st) }); err != nil {
		t.Fatal(err)
	}
	var reqErr error
	h := &gapHook{Store: a.m.st, at: "SetPeerInCursor", fn: func() {
		reqErr = a.m.fed.requestResync("beta", func() error { return setIn(a.m.st) })
	}}
	a.m.st = h
	if err := a.m.receiveOnce(ctx, "beta"); err != nil {
		t.Fatal(err)
	}
	if !h.didFire() || reqErr != nil {
		t.Fatalf("request not made in the gap (fired %v, err %v)", h.didFire(), reqErr)
	}
	p, err := a.m.st.Peer(ctx, "beta")
	if err != nil {
		t.Fatal(err)
	}
	if !p.InDue {
		t.Fatal("the request was undone by the end of the run in progress: in_due is clear")
	}
}

// The same when this master is dialled: the run comes in a POST, and the flag is cleared after its last page was
// processed. A request in that gap must keep the flag.
func TestRequestDuringRunSurvivesRunEndWhenDialled(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	sctx, cancel := context.WithCancel(ctx)
	defer cancel()
	ln := listenAgain(t, b.addr)
	go func() { _ = b.m.ServePeers(sctx, ln) }()
	// Alpha sends a run of its own: its out flag asks for it.
	if err := a.m.fed.requestResync("beta", func() error {
		return a.m.st.SetPeerOutResync(ctx, "beta", nil, true)
	}); err != nil {
		t.Fatal(err)
	}
	var reqErr error
	h := &gapHook{Store: b.m.st, at: "ActiveFromUnlisted", fn: func() {
		reqErr = b.m.fed.requestResync("alpha", func() error {
			return b.m.st.SetPeerInResync(ctx, "alpha", nil, true)
		})
	}}
	b.m.st = h
	if err := a.m.sendOnce(ctx, "beta"); err != nil {
		t.Fatal(err)
	}
	if !h.didFire() || reqErr != nil {
		t.Fatalf("request not made in the gap (fired %v, err %v)", h.didFire(), reqErr)
	}
	p, err := b.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if !p.InDue {
		t.Fatal("the request was undone by the end of the run in progress: in_due is clear")
	}
}

// activeFor counts the active decisions of the action that r holds for the target in zone1.
func activeFor(t *testing.T, r *fedNode, action wire.Action, target string) int {
	t.Helper()
	ds, err := r.m.activeDecisions(context.Background(), "zone1", action)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range ds {
		if d.Target == netip.MustParsePrefix(target) {
			n++
		}
	}
	return n
}

// Decisions observed from a peer are not blocks. When the peer is switched to apply they are withdrawn, so the
// resync that follows adopts them as blocks; a community link is never resynced and keeps them.
func TestObservedDecisionsAreWithdrawnWhenPeerApplies(t *testing.T) {
	ctx := context.Background()
	apply := "apply"
	const target = "91.198.174.7/32"
	const accept = `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"]}`
	for _, asLink := range []bool{false, true} {
		t.Run(fmt.Sprintf("community link %v", asLink), func(t *testing.T) {
			r, _ := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, "observe", accept)
			d := blockDecision(t, a, recvBase.UnixMilli(), target)
			if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
				t.Fatal(err)
			}
			if n := activeFor(t, r, wire.Observe, target); n != 1 {
				t.Fatalf("%d observed decisions before the switch, want 1", n)
			}
			if asLink {
				r.m.link.cur.Store(&communityLink{peerID: "alpha"})
			}
			if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Receive: &apply}); err != nil {
				t.Fatal(err)
			}
			wantObserved := 0
			if asLink {
				wantObserved = 1
			}
			if n := activeFor(t, r, wire.Observe, target); n != wantObserved {
				t.Fatalf("%d observed decisions after the switch, want %d", n, wantObserved)
			}
		})
	}
}

// A master that observed decisions of a peer and is switched to apply ends with one block for the target and no
// observed decision, whichever master made the switch.
func TestSwitchedObserveModeGetsBlocksBack(t *testing.T) {
	ctx := context.Background()
	apply := "apply"
	const target = "91.198.174.7/32"
	for _, switcher := range []string{"alpha", "beta"} {
		t.Run("switched by "+switcher, func(t *testing.T) {
			a := newFedNode(t, "alpha", true)
			b := newFedNode(t, "beta", true)
			a.peer(b, "observe", "{}")
			b.peer(a, "observe", "{}")
			a.start(listenAgain(t, a.addr))
			b.start(listenAgain(t, b.addr))
			sw, other := a, b
			if switcher == "beta" {
				sw, other = b, a
			}
			other.share(target)
			fedWait(t, "the switching master observes the decision", func() bool {
				return activeFor(t, sw, wire.Observe, target) == 1
			})
			if _, err := sw.m.UpdatePeer(ctx, admin(), other.cfg.MasterID, PeerChange{Receive: &apply}); err != nil {
				t.Fatal(err)
			}
			fedWaitBack(t, "the decision comes back as a block", func() bool {
				return activeFor(t, sw, wire.Block, target) == 1
			})
			if n := activeFor(t, sw, wire.Observe, target); n != 0 {
				t.Fatalf("%d observed decisions left after the switch, want 0", n)
			}
			if n := activeFor(t, sw, wire.Block, target); n != 1 {
				t.Fatalf("%d blocks for the target, want exactly 1", n)
			}
		})
	}
}

// cancelAfterUpdate cancels the context of the request once the peer row is written, as a client that disconnects
// in the middle of an update does.
type cancelAfterUpdate struct {
	store.Store
	cancel context.CancelFunc
}

func (s *cancelAfterUpdate) UpdatePeer(ctx context.Context, p store.Peer, audit store.AuditEvent) error {
	err := s.Store.UpdatePeer(ctx, p, audit)
	s.cancel()
	return err
}

// A receive mode that grows asks for a full resync. When the request is cut off after the row was stored, the resync
// is still asked for, and the observed decisions withdrawn for it do not stay away.
func TestGrowingReceiveModeAsksResyncWhenRequestIsCut(t *testing.T) {
	apply := "apply"
	const target = "91.198.174.7/32"
	const accept = `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"]}`
	for _, tc := range []struct {
		name, from string
		observed   bool
	}{
		{"observe to apply", "observe", true},
		{"none to apply", "none", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, _ := recvNode(t, "recv")
			a := newFedNode(t, "alpha", false)
			addPeer(t, r, a, tc.from, accept)
			if tc.observed {
				d := blockDecision(t, a, recvBase.UnixMilli(), target)
				if err := deliver(r, "alpha", decMsg(relayed(t, a, d))); err != nil {
					t.Fatal(err)
				}
				if n := activeFor(t, r, wire.Observe, target); n != 1 {
					t.Fatalf("%d observed decisions before the switch, want 1", n)
				}
			}
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			r.m.st = &cancelAfterUpdate{Store: r.m.st, cancel: cancel}
			if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Receive: &apply}); err != nil {
				t.Fatalf("UpdatePeer with the request cut off: %v", err)
			}
			p, err := r.m.st.Peer(context.Background(), "alpha")
			if err != nil {
				t.Fatal(err)
			}
			if !p.InDue {
				t.Fatal("the resync was not asked for: in_due is clear")
			}
		})
	}
}

// A decision that beta refused, or counted with weight 0, comes back as a block when the trust score, the trust level
// or the accept policy of the peer is raised: the peer resends its run and no new decision is needed.
func TestRaisedTrustOrPolicyBringsRefusedDecisionBack(t *testing.T) {
	ctx := context.Background()
	const target = "91.198.174.7/32"
	zero, one := 0.0, 1.0
	observer, trusted := "observer", "trusted"
	noSSH := `{"scenarios":["http-flood"],"target_zones":["zone1"]}`
	ssh := `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"],"min_trust_level":"trusted"}`
	sshOnly := `{"scenarios":["ssh-bruteforce"],"target_zones":["zone1"]}`
	cases := []struct {
		name          string
		refuse, raise PeerChange
	}{
		{"trust score", PeerChange{Trust: &zero}, PeerChange{Trust: &one}},
		{"trust level", PeerChange{TrustLevel: &observer, AcceptPolicy: &ssh}, PeerChange{TrustLevel: &trusted}},
		{"accept policy", PeerChange{AcceptPolicy: &noSSH}, PeerChange{AcceptPolicy: &sshOnly}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, b := pair(t)
			if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", c.refuse); err != nil {
				t.Fatal(err)
			}
			id := a.share(target)
			time.Sleep(3 * time.Second)
			if b.active(id) {
				t.Fatal("decision is adopted while the peer is refused")
			}
			if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", c.raise); err != nil {
				t.Fatal(err)
			}
			fedWaitBack(t, "the refused decision comes back as a block", func() bool {
				return activeFor(t, b, wire.Block, target) == 1
			})
			if !b.active(id) {
				t.Fatal("the block is not the decision of the origin")
			}
		})
	}
}

// Setting trust score, trust level or accept policy to the value it already has starts no resync. The accept policy
// is compared by content: the same policy with another key order is the same value.
func TestSameTrustOrPolicyStartsNoResync(t *testing.T) {
	ctx := context.Background()
	one := 1.0
	trusted := "trusted"
	sameContent := `{"target_zones":["zone1"],"scenarios":["ssh-bruteforce"]}`
	a := newFedNode(t, "alpha", true)
	b := newFedNode(t, "beta", true)
	a.peer(b, "apply", "{}")
	b.peer(a, "apply", "{}")
	cb := &countRuns{Store: b.m.st, runs: map[string][]string{}}
	b.m.st = cb
	a.start(listenAgain(t, a.addr))
	b.start(listenAgain(t, b.addr))
	time.Sleep(3 * time.Second)
	before := cb.started("alpha")
	changes := []PeerChange{{Trust: &one}, {TrustLevel: &trusted}, {AcceptPolicy: &sameContent}}
	for _, ch := range changes {
		if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", ch); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(3 * time.Second)
	if n := cb.started("alpha") - before; n != 0 {
		t.Errorf("%d resync runs started by setting the same values, want 0", n)
	}
}
