package master

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A subscriber whose cursor was compacted away gets a snapshot, not a delta it cannot apply.
func TestSubscriberBehindCompactionGetsSnapshot(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "r", time.Hour,
		false); err != nil {
		t.Fatal(err)
	}
	zone, err := e.m.st.Zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	cursor := zone.Version
	for i := 0; i < 3; i++ {
		target := netip.MustParsePrefix(fmt.Sprintf("93.185.%d.0/24", i))
		if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", target, "r", time.Hour, false); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := e.m.st.CompactLog(e.ctx, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.st.ChangesSince(e.ctx, "z1", cursor); !errors.Is(err, store.ErrNeedSnapshot) {
		t.Fatalf("cursor after compaction: %v, want ErrNeedSnapshot", err)
	}
	ch, stop, err := e.stream(c, strconv.FormatUint(cursor, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if msg := nextMsg(t, ch); msg.Snapshot == nil {
		t.Fatalf("first message after compaction is not a snapshot: %+v", msg)
	}
}

// snapshotCounter counts the snapshot builds of the store.
type snapshotCounter struct {
	store.Store
	builds atomic.Int64
}

// A build takes a while, as a large snapshot does, so that concurrent subscribers really overlap.
func (s *snapshotCounter) Snapshot(ctx context.Context, zone string, nowMs int64) (store.Snapshot, error) {
	s.builds.Add(1)
	time.Sleep(50 * time.Millisecond)
	return s.Store.Snapshot(ctx, zone, nowMs)
}

// Subscribers that arrive together share one signed snapshot: the build runs once and every subscriber gets its bytes.
func TestConcurrentSubscribersShareOneSnapshotBuild(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "r", time.Hour,
		false); err != nil {
		t.Fatal(err)
	}
	counter := &snapshotCounter{Store: e.m.st}
	e.m.st = counter
	const subscribers = 16
	lines := make([][]byte, subscribers)
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := 0; i < subscribers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			line, _, err := e.m.snapshotLine(e.ctx, "z1")
			if err != nil {
				t.Error(err)
				return
			}
			lines[i] = line
		}(i)
	}
	close(start)
	wg.Wait()
	if n := counter.builds.Load(); n != 1 {
		t.Fatalf("snapshot builds = %d, want 1", n)
	}
	for i := 1; i < subscribers; i++ {
		if !bytes.Equal(lines[i], lines[0]) {
			t.Fatalf("subscriber %d got different snapshot bytes", i)
		}
	}
}

// oversizedSnapshot returns one more block than a snapshot may hold.
type oversizedSnapshot struct {
	store.Store
}

func (o oversizedSnapshot) Snapshot(ctx context.Context, zone string, nowMs int64) (store.Snapshot, error) {
	snap, err := o.Store.Snapshot(ctx, zone, nowMs)
	if err != nil {
		return snap, err
	}
	ds := make([]wire.Decision, maxSnapshotDecisions+1)
	for i := range ds {
		ds[i] = wire.Decision{ID: fmt.Sprintf("%032x", i), Zone: zone, Action: wire.Block, Source: wire.Local,
			Target: netip.PrefixFrom(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}), 32)}
	}
	snap.Decisions = ds
	return snap, nil
}

// A snapshot that has to leave blocks out raises an alarm, so the operator learns that clients miss blocks.
func TestTruncatedSnapshotRaisesAlarm(t *testing.T) {
	e := newEnv(t)
	e.m.st = oversizedSnapshot{Store: e.m.st}
	if _, _, err := e.m.snapshotLine(e.ctx, "z1"); err != nil {
		t.Fatal(err)
	}
	if n := e.auditCount(t, "alarm.snapshot_truncated"); n != 1 {
		t.Fatalf("snapshot_truncated alarms = %d, want 1", n)
	}
}
