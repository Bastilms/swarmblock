package access

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// countingStore counts the writes of the statistics; everything else goes to the real store.
type countingStore struct {
	store.AccessStore
	writes  int
	counted int // outcomes written in total
}

func (c *countingStore) RecordAccessOutcomes(ctx context.Context, accountID string, outcomes map[string]int, nowMs int64) error {
	c.writes++
	for _, n := range outcomes {
		c.counted += n
	}
	return c.AccessStore.RecordAccessOutcomes(ctx, accountID, outcomes, nowMs)
}

// batchOf builds messages with aggregates of distinct targets, n messages of per aggregates each.
func batchOf(n, per int) wire.PeerBatch {
	now := time.Now().UnixMilli()
	var b wire.PeerBatch
	for i := 0; i < n; i++ {
		var msg wire.PeerMessage
		for j := 0; j < per; j++ {
			k := i*per + j
			msg.Aggregates = append(msg.Aggregates, wire.Aggregate{
				Target:   netip.PrefixFrom(netip.AddrFrom4([4]byte{198, 51, byte(k >> 8), byte(k)}), 32),
				Scenario: "ssh-bruteforce", FirstSeenMs: now, LastSeenMs: now, Clients: 1, Count: 1,
			})
		}
		b.Messages = append(b.Messages, msg)
	}
	return b
}

// enrolledMember enrolls an account with one key and returns its member.
func enrolledMember(t *testing.T, f *fixture, login string) Member {
	t.Helper()
	acc, kp := f.enroll(login)
	m, err := f.svc.Authorize(f.ctx, acc.ID, keyIDOf(t, kp))
	if err != nil {
		t.Fatal(err)
	}
	return m
}

// A full batch (100 messages, 200 aggregates) writes its statistics once, and a second account is served
// meanwhile.
func TestFullBatchWritesStatisticsOnceAndAnotherAccountIsServed(t *testing.T) {
	f := newFixture(t, nil)
	cs := &countingStore{AccessStore: f.svc.st}
	f.svc.st = cs
	a := enrolledMember(t, f, "alice@example.com")
	b := enrolledMember(t, f, "bob@example.com")

	out, err := f.svc.Receive(f.ctx, a, netip.MustParseAddr("192.0.2.1"), batchOf(100, 2))
	if err != nil {
		t.Fatalf("full batch: %v", err)
	}
	if cs.writes != 1 {
		t.Fatalf("statistics written %d times for one batch, want 1", cs.writes)
	}
	if cs.counted != 200 {
		t.Fatalf("outcomes counted %d, want 200", cs.counted)
	}
	if n := 0; len(out) > 0 {
		for _, v := range out {
			n += v
		}
		if n != 200 {
			t.Fatalf("answer holds %d outcomes, want 200", n)
		}
	}
	if _, err := f.svc.Receive(f.ctx, b, netip.MustParseAddr("192.0.2.2"), batchOf(1, 1)); err != nil {
		t.Fatalf("second account not served after the full batch: %v", err)
	}
}

// Aggregates are limited per batch over all messages; an oversized batch is refused before anything is stored.
func TestBatchAboveTheAggregateLimitIsRefused(t *testing.T) {
	f := newFixture(t, nil)
	cs := &countingStore{AccessStore: f.svc.st}
	f.svc.st = cs
	a := enrolledMember(t, f, "alice@example.com")
	if _, err := f.svc.Receive(f.ctx, a, netip.MustParseAddr("192.0.2.1"), batchOf(1, maxAggregatesBatch+1)); !errors.Is(err, ErrInput) {
		t.Fatalf("batch of %d aggregates = %v, want ErrInput", maxAggregatesBatch+1, err)
	}
	if cs.writes != 0 {
		t.Fatalf("refused batch wrote statistics %d times", cs.writes)
	}
}

// Requests are limited per account: a burst is served, then the account is refused while another is not.
func TestRequestLimitIsPerAccount(t *testing.T) {
	f := newFixture(t, nil)
	a := enrolledMember(t, f, "alice@example.com")
	b := enrolledMember(t, f, "bob@example.com")
	empty := wire.PeerBatch{}
	served := 0
	for {
		if _, err := f.svc.Receive(f.ctx, a, netip.MustParseAddr("192.0.2.1"), empty); errors.Is(err, ErrRequestLimit) {
			break
		} else if err != nil {
			t.Fatal(err)
		}
		served++
		if served > 1000 {
			t.Fatal("request limit never reached")
		}
	}
	if served == 0 {
		t.Fatal("no request served before the limit")
	}
	if _, err := f.svc.Receive(f.ctx, b, netip.MustParseAddr("192.0.2.2"), empty); err != nil {
		t.Fatalf("other account refused by the limit of the first: %v", err)
	}
}
