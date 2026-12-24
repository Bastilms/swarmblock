package master

import (
	"context"
	"encoding/json"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// raceStore runs a hook once, before the outbox or its head is read. A change that commits in the hook lands between
// the read of a peer row and the read of the entries, which is the interleaving the batch must survive.
type raceStore struct {
	store.Store
	beforeOutbox func()
	beforeHead   func()
}

func (s *raceStore) Outbox(ctx context.Context, after int64, limit int) ([]store.OutboxEntry, error) {
	if h := s.beforeOutbox; h != nil {
		s.beforeOutbox = nil
		h()
	}
	return s.Store.Outbox(ctx, after, limit)
}

func (s *raceStore) OutboxHead(ctx context.Context) (int64, error) {
	if h := s.beforeHead; h != nil {
		s.beforeHead = nil
		h()
	}
	return s.Store.OutboxHead(ctx)
}

// observeCount counts the messages that carry a version with the action observe.
func observeCount(t *testing.T, msgs []wire.PeerMessage) int {
	t.Helper()
	n := 0
	for _, m := range msgs {
		if m.Decision == nil {
			continue
		}
		var d wire.Decision
		if err := json.Unmarshal(m.Decision.Origin.Payload, &d); err != nil {
			t.Fatal(err)
		}
		if d.Action == wire.Observe {
			n++
		}
	}
	return n
}

// A role change back to downstream_submaster that commits between the peer row read and the outbox read: the
// revocations it targets at the sub-master go out in that poll, not only later.
func TestRoleChangeBetweenReadsDeliversRevocations(t *testing.T) {
	ctx := context.Background()
	com, clock := newCommunityNode(t, "com-race-role")
	subs := newSubmasters(t, "sub-race-a", "sub-race-b", "sub-race-c")
	for i, s := range subs {
		addSubmaster(t, com, s, i == 0)
	}
	rec := distributedDecision(t, com, clock, subs, "45.33.32.0/24")
	const sub = "sub-race-b"
	setRole := func(role string) {
		if _, err := com.m.UpdatePeer(ctx, admin(), sub, PeerChange{Role: &role}); err != nil {
			t.Fatal(err)
		}
	}
	setRole(RolePeer)
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "false positive"); err != nil {
		t.Fatal(err)
	}
	cur, err := com.m.st.OutboxHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	rs := &raceStore{Store: com.m.st}
	com.m.st = rs
	rs.beforeOutbox = func() { setRole(RoleDownstreamSubmaster) }
	b, err := com.m.peerBatch(ctx, p, cur, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := revocationCount(b.Messages); n == 0 {
		t.Fatalf("the racing poll sent no revocation of the withdrawn decision; next=%d", b.Next)
	}
	p, err = com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	b2, err := com.m.peerBatch(ctx, p, b.Next, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := revocationCount(b2.Messages); n != 0 {
		t.Fatalf("the next poll repeated %d revocations", n)
	}
}

// A canary change that commits between the peer row read and the outbox read: the observe version it targets goes
// out in that poll, and the delivery is recorded because it was sent.
func TestCanaryChangeBetweenReadsDeliversObserve(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-race-canary")
	subs := newSubmasters(t, "sub-race-x", "sub-race-y", "sub-race-z")
	for _, s := range subs {
		addSubmaster(t, com, s, false)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")
	const sub = "sub-race-y"
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	b0, err := com.m.peerBatch(ctx, p, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := observeCount(t, b0.Messages); n != 0 {
		t.Fatalf("a non-canary sub-master got %d observe versions before the change", n)
	}
	yes := true
	rs := &raceStore{Store: com.m.st}
	com.m.st = rs
	rs.beforeOutbox = func() {
		if _, err := com.m.UpdatePeer(ctx, admin(), sub, PeerChange{Canary: &yes}); err != nil {
			t.Fatal(err)
		}
	}
	// The row is read before the change, as in the poll; the hook commits the change before the entries are read.
	p, err = com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	b, err := com.m.peerBatch(ctx, p, b0.Next, nil)
	if err != nil {
		t.Fatal(err)
	}
	if n := observeCount(t, b.Messages); n != 1 {
		t.Fatalf("the racing poll sent %d observe versions, want 1", n)
	}
	if err := com.m.st.RecordCommunityAck(ctx, sub, b.Next, com.m.Now()); err != nil {
		t.Fatal(err)
	}
	ds, err := com.m.st.CommunityDeliveries(ctx, rec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !deliveredTo(ds, sub, store.CommunityObserve) {
		t.Fatal("the observe version was sent but no delivery is recorded")
	}
}

// The start of a resync run with a canary change between the peer row read and the head of the outbox: the run lists
// the observe version the sub-master now holds.
func TestCanaryChangeAtResyncStartListsObserve(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-race-resync")
	subs := newSubmasters(t, "sub-race-p", "sub-race-q", "sub-race-r")
	for _, s := range subs {
		addSubmaster(t, com, s, false)
	}
	contributeThree(t, com, subs, "45.33.32.0/24")
	const sub = "sub-race-q"
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	yes := true
	rs := &raceStore{Store: com.m.st}
	com.m.st = rs
	rs.beforeHead = func() {
		if _, err := com.m.UpdatePeer(ctx, admin(), sub, PeerChange{Canary: &yes}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := com.m.peerBatch(ctx, p, 0, &wire.Resync{})
	if err != nil {
		t.Fatal(err)
	}
	if b.Resync == nil {
		t.Fatal("the resync run did not start")
	}
	if n := observeCount(t, b.Messages); n != 1 {
		t.Fatalf("the first page of the run lists %d observe versions, want 1", n)
	}
}

// Sending turned off between the peer row read and the outbox read: nothing goes out and the cursor stays.
func TestSendDisabledBetweenReadsSendsNothing(t *testing.T) {
	ctx := context.Background()
	com, _ := newCommunityNode(t, "com-race-off")
	subs := newSubmasters(t, "sub-race-m", "sub-race-n", "sub-race-o")
	for _, s := range subs {
		addSubmaster(t, com, s, false)
	}
	const sub = "sub-race-m"
	cur, err := com.m.st.OutboxHead(ctx)
	if err != nil {
		t.Fatal(err)
	}
	rec := contributeThree(t, com, subs, "45.33.32.0/24")
	// Entries after the cursor: a withdrawal, which the sub-master would get while sending is enabled.
	if err := com.m.WithdrawCommunity(ctx, admin(), rec.ObserveID, "false positive"); err != nil {
		t.Fatal(err)
	}
	p, err := com.m.st.Peer(ctx, sub)
	if err != nil {
		t.Fatal(err)
	}
	off := false
	rs := &raceStore{Store: com.m.st}
	com.m.st = rs
	rs.beforeOutbox = func() {
		if _, err := com.m.UpdatePeer(ctx, admin(), sub, PeerChange{SendEnabled: &off}); err != nil {
			t.Fatal(err)
		}
	}
	b, err := com.m.peerBatch(ctx, p, cur, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Messages) != 0 || b.Next != cur {
		t.Fatalf("sending was disabled, but the batch has %d messages and next %d (cursor %d)", len(b.Messages), b.Next, cur)
	}
}
