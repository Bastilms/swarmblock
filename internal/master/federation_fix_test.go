package master

import (
	"context"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// aggregatesOf counts the aggregates a peer holds in all zones and targets.
func aggregatesOf(r *fedNode, from string) int {
	f := r.m.fed
	f.mu.Lock()
	defer f.mu.Unlock()
	n := 0
	for _, targets := range f.agg {
		for _, peers := range targets {
			if _, ok := peers[from]; ok {
				n++
			}
		}
	}
	return n
}

// Aggregates of a peer are freed when they expire (periodic prune) and when the peer is disabled.
func TestAggregatesOfPeerAreFreedWhenExpiredOrDisabled(t *testing.T) {
	ctx := context.Background()
	r, clk := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "apply", `{"target_zones":["zone1"],"accept_aggregates":true}`)
	agg := wire.Aggregate{Target: netip.MustParsePrefix("203.0.113.0/24"), Scenario: "ssh-bruteforce",
		FirstSeenMs: clk.Now().UnixMilli(), LastSeenMs: clk.Now().UnixMilli(), Clients: 1, Count: 3}
	if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{agg}}); err != nil {
		t.Fatal(err)
	}
	if n := aggregatesOf(r, "alpha"); n != 1 {
		t.Fatalf("%d aggregates held, want 1", n)
	}
	clk.t = clk.t.Add(time.Duration(aggregateTTLMs)*time.Millisecond + time.Second)
	r.m.pruneFederation(ctx)
	if n := aggregatesOf(r, "alpha"); n != 0 {
		t.Fatalf("%d expired aggregates held after the prune", n)
	}
	if err := deliver(r, "alpha", wire.PeerMessage{Aggregates: []wire.Aggregate{agg}}); err != nil {
		t.Fatal(err)
	}
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: ptrBool(false)}); err != nil {
		t.Fatal(err)
	}
	if n := aggregatesOf(r, "alpha"); n != 0 {
		t.Fatalf("%d aggregates of a disabled peer held", n)
	}
}

// Polls of a peer: one GET at a time per peer, and a rate that a normal run never reaches. Other peers are not
// affected by the GET of one.
func TestPollsOfAPeerRunOneAtATimeAndWithinRate(t *testing.T) {
	f := newFederation(newMetrics())
	now := time.Unix(1000, 0)
	wait, release, ok := f.admitPoll("alpha", now)
	if !ok || wait != 0 {
		t.Fatalf("first GET: ok %v, wait %v", ok, wait)
	}
	if _, _, ok := f.admitPoll("alpha", now); ok {
		t.Fatal("second GET of the same peer admitted while the first runs")
	}
	if _, _, ok := f.admitPoll("beta", now); !ok {
		t.Fatal("the GET of one peer blocked another peer")
	}
	release()
	for i := range pollBurst {
		wait, release, ok := f.admitPoll("alpha", now)
		if !ok {
			t.Fatal("GET refused although none runs")
		}
		if over := i == pollBurst-1; over != (wait > 0) {
			t.Fatalf("GET %d at the same instant waits %v", i+2, wait)
		}
		release()
	}
}

// Every peer read and write of an update happens under the decide lock, so that a penalty or a disable that
// happened since the last read is not overwritten by the write of the whole row.
type lockProbe struct {
	store.Store
	m        *Master
	unlocked []string
}

func (s *lockProbe) check(op string) {
	if s.m.decide.TryLock() {
		s.m.decide.Unlock()
		s.unlocked = append(s.unlocked, op)
	}
}

func (s *lockProbe) Peer(ctx context.Context, id string) (store.Peer, error) {
	s.check("read")
	return s.Store.Peer(ctx, id)
}

func (s *lockProbe) UpdatePeer(ctx context.Context, p store.Peer, audit store.AuditEvent) error {
	s.check("write")
	return s.Store.UpdatePeer(ctx, p, audit)
}

func TestUpdatePeerReadsAndWritesUnderDecideLock(t *testing.T) {
	ctx := context.Background()
	r, _ := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "none", recvAccept)
	probe := &lockProbe{Store: r.m.st, m: r.m}
	r.m.st = probe
	if _, err := r.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{SendEnabled: ptrBool(true)}); err != nil {
		t.Fatal(err)
	}
	if len(probe.unlocked) != 0 {
		t.Fatalf("peer %v without the decide lock", probe.unlocked)
	}
}
