package master

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"reflect"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/list"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// storeCounter counts the store reads of the stream path: one ChangesSince per delta built, one Zone per stream
// wake-up and one Client per authentication.
type storeCounter struct {
	store.Store
	changes atomic.Int64
	zones   atomic.Int64
	clients atomic.Int64
}

func (s *storeCounter) ChangesSince(ctx context.Context, zone string, from uint64) (store.Delta, error) {
	s.changes.Add(1)
	return s.Store.ChangesSince(ctx, zone, from)
}

func (s *storeCounter) Zone(ctx context.Context, zone string) (store.Zone, error) {
	s.zones.Add(1)
	return s.Store.Zone(ctx, zone)
}

func (s *storeCounter) Client(ctx context.Context, zone, id string) (store.Client, error) {
	s.clients.Add(1)
	return s.Store.Client(ctx, zone, id)
}

// raiseLimits lifts the enrollment and stream rate limits, which the tests would otherwise hit with many clients.
func raiseLimits(e *env) {
	e.m.lim.cfg.EnrollBurst, e.m.lim.cfg.EnrollPerMinute = 10_000, 10_000
	e.m.lim.cfg.StreamBurst, e.m.lim.cfg.StreamPerMinute = 10_000, 100_000
}

// blockAt blocks a /24 in z1 and returns the zone version after the change.
func blockAt(t *testing.T, e *env, prefix string) uint64 {
	t.Helper()
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix(prefix), "r", time.Hour,
		false); err != nil {
		t.Fatal(err)
	}
	return zoneVersion(t, e, "z1")
}

func zoneVersion(t *testing.T, e *env, zone string) uint64 {
	t.Helper()
	row, err := e.m.st.Zone(e.ctx, zone)
	if err != nil {
		t.Fatal(err)
	}
	return row.Version
}

// nextData returns the next snapshot or delta of a stream, skipping control frames.
func nextData(t *testing.T, ch <-chan wire.SyncMessage) wire.SyncMessage {
	t.Helper()
	for {
		msg := nextMsg(t, ch)
		if msg.Snapshot != nil || msg.Delta != nil {
			return msg
		}
	}
}

// snapshotReceiver opens a stream from 0 with c, applies its snapshot to a new receiver and ends the stream.
func snapshotReceiver(t *testing.T, e *env, c *cred) *list.Receiver {
	t.Helper()
	ch, stop, err := e.stream(c, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	msg := nextData(t, ch)
	if msg.Snapshot == nil {
		t.Fatalf("stream from 0 did not start with a snapshot: %+v", msg)
	}
	r := list.NewReceiver("z1", 1<<20)
	if err := r.Apply(e.verifyList(*msg.Snapshot), e.clock.Now().UnixMilli()); err != nil {
		t.Fatal(err)
	}
	return r
}

// deltaTargets returns the targets a delta carries, removes marked.
func deltaTargets(l wire.List) []string {
	var out []string
	for _, d := range l.Upserts {
		out = append(out, d.Target.String())
	}
	for range l.Removes {
		out = append(out, "remove")
	}
	return out
}

// Streams at one version that go to the next one receive the same signed bytes, and the zone is read and signed once.
func TestSameCursorStreamsGetOneSignedDelta(t *testing.T) {
	const streams = 12
	e := newEnv(t)
	raiseLimits(e)
	cur := blockAt(t, e, "93.184.216.0/24")
	counter := &storeCounter{Store: e.m.st}
	e.m.st = counter

	chans := make([]<-chan wire.SyncMessage, streams)
	for i := range chans {
		c := e.enroll("z1", store.KindClient)
		ch, stop, err := e.stream(c, strconv.FormatUint(cur, 10))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		chans[i] = ch
		if msg := nextMsg(t, ch); msg.Control == nil {
			t.Fatalf("first frame of a stream at the current version is not a control frame: %+v", msg)
		}
	}
	counter.changes.Store(0)

	next := blockAt(t, e, "93.184.217.0/24")
	var first []byte
	for i, ch := range chans {
		msg := nextData(t, ch)
		if msg.Delta == nil {
			t.Fatalf("stream %d: got a snapshot, want a delta", i)
		}
		b, err := json.Marshal(msg.Delta)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			first = b
			l := e.verifyList(*msg.Delta)
			if l.From != cur || l.Version != next {
				t.Fatalf("delta %d -> %d, want %d -> %d", l.From, l.Version, cur, next)
			}
			continue
		}
		if !bytes.Equal(b, first) {
			t.Errorf("stream %d got different delta bytes", i)
		}
	}
	if n := counter.changes.Load(); n != 1 {
		t.Errorf("delta builds = %d for %d streams, want 1", n, streams)
	}
}

// Streams at different cursors each get the changes after their own cursor.
func TestStreamsAtDifferentCursorsGetTheirOwnDelta(t *testing.T) {
	e := newEnv(t)
	raiseLimits(e)
	c1 := e.enroll("z1", store.KindClient)
	c2 := e.enroll("z1", store.KindClient)
	v1 := blockAt(t, e, "93.184.216.0/24")
	r1 := snapshotReceiver(t, e, c1)
	v2 := blockAt(t, e, "93.184.217.0/24")
	r2 := snapshotReceiver(t, e, c2)
	v3 := blockAt(t, e, "93.184.218.0/24")

	ch1, stop1, err := e.stream(c1, strconv.FormatUint(v1, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop1()
	ch2, stop2, err := e.stream(c2, strconv.FormatUint(v2, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()

	for _, tc := range []struct {
		name string
		ch   <-chan wire.SyncMessage
		r    *list.Receiver
		from uint64
		want []string
	}{
		{"from v1", ch1, r1, v1, []string{"93.184.217.0/24", "93.184.218.0/24"}},
		{"from v2", ch2, r2, v2, []string{"93.184.218.0/24"}},
	} {
		msg := nextData(t, tc.ch)
		if msg.Delta == nil {
			t.Fatalf("%s: got a snapshot, want a delta", tc.name)
		}
		l := e.verifyList(*msg.Delta)
		if l.From != tc.from || l.Version != v3 {
			t.Fatalf("%s: delta %d -> %d, want %d -> %d", tc.name, l.From, l.Version, tc.from, v3)
		}
		if got := deltaTargets(l); !reflect.DeepEqual(got, tc.want) {
			t.Fatalf("%s: delta carries %v, want %v", tc.name, got, tc.want)
		}
		if err := tc.r.Apply(l, e.clock.Now().UnixMilli()); err != nil {
			t.Fatalf("%s: apply: %v", tc.name, err)
		}
		if tc.r.Version() != v3 {
			t.Fatalf("%s: receiver at %d, want %d", tc.name, tc.r.Version(), v3)
		}
	}
}

// A delta cached past its valid_until is not served: the next stream gets a new build with the new time.
func TestExpiredDeltaIsRebuilt(t *testing.T) {
	e := newEnv(t)
	raiseLimits(e)
	c1 := e.enroll("z1", store.KindClient)
	c2 := e.enroll("z1", store.KindClient)
	counter := &storeCounter{Store: e.m.st}
	e.m.st = counter
	v1 := blockAt(t, e, "93.184.216.0/24")
	v2 := blockAt(t, e, "93.184.217.0/24")

	ch1, stop1, err := e.stream(c1, strconv.FormatUint(v1, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop1()
	if msg := nextData(t, ch1); msg.Delta == nil {
		t.Fatal("first stream: want a delta")
	}

	e.clock.Add(time.Duration(e.m.cfg.ListValidity) + time.Minute)
	ch2, stop2, err := e.stream(c2, strconv.FormatUint(v1, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	msg := nextData(t, ch2)
	if msg.Delta == nil {
		t.Fatal("second stream: want a delta")
	}
	l := e.verifyList(*msg.Delta)
	if l.Version != v2 || l.MasterTimeMs != e.clock.Now().UnixMilli() {
		t.Fatalf("second delta: version %d master time %d, want %d and %d", l.Version, l.MasterTimeMs,
			v2, e.clock.Now().UnixMilli())
	}
	if n := counter.changes.Load(); n != 2 {
		t.Fatalf("delta builds = %d, want 2 (the expired line is rebuilt)", n)
	}
}

// After an allowlist change the next delta carries the new allowlist, not the line cached before it.
func TestDeltaAfterAllowlistChangeCarriesNewAllowlist(t *testing.T) {
	e := newEnv(t)
	raiseLimits(e)
	c1 := e.enroll("z1", store.KindClient)
	c2 := e.enroll("z1", store.KindClient)
	v1 := blockAt(t, e, "93.184.216.0/24")
	ch1, stop1, err := e.stream(c1, strconv.FormatUint(v1, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop1()
	blockAt(t, e, "93.184.217.0/24")
	if msg := nextData(t, ch1); msg.Delta == nil {
		t.Fatal("first stream: want a delta")
	}

	allow := netip.MustParsePrefix("198.51.100.0/24")
	if _, err := e.m.SetAllowlist(e.ctx, admin(), "z1", []string{allow.String()}, "test"); err != nil {
		t.Fatal(err)
	}
	v3 := zoneVersion(t, e, "z1")
	ch2, stop2, err := e.stream(c2, strconv.FormatUint(v1, 10))
	if err != nil {
		t.Fatal(err)
	}
	defer stop2()
	msg := nextData(t, ch2)
	if msg.Delta == nil {
		t.Fatal("second stream: want a delta")
	}
	l := e.verifyList(*msg.Delta)
	if l.Version != v3 {
		t.Fatalf("delta to %d, want %d", l.Version, v3)
	}
	found := false
	for _, p := range l.Allowlist {
		found = found || p == allow
	}
	if !found {
		t.Fatalf("delta allowlist %v lacks %v", l.Allowlist, allow)
	}
}

// Streams that apply their deltas while the zone changes end in the state of a snapshot.
func TestConcurrentChangesDeltasMatchSnapshot(t *testing.T) {
	if testing.Short() {
		t.Skip("runs many changes")
	}
	const streams = 5
	e := newEnv(t)
	raiseLimits(e)
	clients := make([]*cred, streams)
	for i := range clients {
		clients[i] = e.enroll("z1", store.KindClient)
	}
	var target atomic.Uint64
	var wg sync.WaitGroup
	receivers := make([]*list.Receiver, streams)
	errs := make(chan error, streams)
	for i, c := range clients {
		ch, stop, err := e.stream(c, "0")
		if err != nil {
			t.Fatal(err)
		}
		defer stop()
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			r := list.NewReceiver("z1", 1<<20)
			receivers[i] = r
			tick := time.NewTicker(20 * time.Millisecond)
			defer tick.Stop()
			deadline := time.After(20 * time.Second)
			for {
				if tv := target.Load(); tv != 0 && r.Version() == tv {
					return
				}
				select {
				case msg, ok := <-ch:
					if !ok {
						errs <- fmt.Errorf("stream %d ended at %d", i, r.Version())
						return
					}
					var err error
					switch {
					case msg.Snapshot != nil:
						err = r.Apply(e.verifyList(*msg.Snapshot), e.clock.Now().UnixMilli())
					case msg.Delta != nil:
						err = r.Apply(e.verifyList(*msg.Delta), e.clock.Now().UnixMilli())
					}
					if err != nil {
						errs <- fmt.Errorf("stream %d: %w", i, err)
						return
					}
				case <-tick.C:
				case <-deadline:
					errs <- fmt.Errorf("stream %d stuck at %d", i, r.Version())
					return
				}
			}
		}(i)
	}

	for i := 0; i < 15; i++ {
		blockAt(t, e, fmt.Sprintf("93.185.%d.0/24", i))
		if i == 5 || i == 10 {
			allow := netip.MustParsePrefix(fmt.Sprintf("198.51.%d.0/24", i))
			if _, err := e.m.SetAllowlist(e.ctx, admin(), "z1", []string{allow.String()}, "test"); err != nil {
				t.Fatal(err)
			}
		}
	}
	final := zoneVersion(t, e, "z1")
	target.Store(final)
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}

	want := snapshotReceiver(t, e, clients[0])
	now := e.clock.Now().UnixMilli()
	wantDesired := want.DesiredBlocks(now, netset.New(), list.Limits{MaxParts: 1 << 20, MaxWide: 1 << 20,
		MaxBlocks: 1 << 20})
	wantState := want.Export(now)
	for i, r := range receivers {
		if r == nil {
			continue
		}
		d := r.DesiredBlocks(now, netset.New(), list.Limits{MaxParts: 1 << 20, MaxWide: 1 << 20,
			MaxBlocks: 1 << 20})
		if !reflect.DeepEqual(d.Blocks, wantDesired.Blocks) {
			t.Errorf("stream %d: %d blocks, snapshot has %d", i, len(d.Blocks), len(wantDesired.Blocks))
		}
		s := r.Export(now)
		if s.Version != wantState.Version || !reflect.DeepEqual(s.Allowlist, wantState.Allowlist) {
			t.Errorf("stream %d: version %d allowlist %v, snapshot %d %v", i, s.Version, s.Allowlist,
				wantState.Version, wantState.Allowlist)
		}
	}
	if len(wantDesired.Blocks) == 0 {
		t.Fatal("snapshot has no blocks: the test checks nothing")
	}
}

// staleZone answers Zone with an older version, as a read taken before the latest change would.
type staleZone struct {
	store.Store
	version uint64
}

func (s *staleZone) Zone(ctx context.Context, zone string) (store.Zone, error) {
	row, err := s.Store.Zone(ctx, zone)
	if err != nil {
		return row, err
	}
	row.Version = s.version
	return row, nil
}

// A stream that read the zone at v2 gets the cached line from v1 that another stream built up to v3, without a second
// build: the cache serves a line at least as new as the version read.
func TestCachedDeltaNewerThanReadIsServed(t *testing.T) {
	e := newEnv(t)
	raiseLimits(e)
	v1 := blockAt(t, e, "93.184.216.0/24")
	v2 := blockAt(t, e, "93.184.217.0/24")
	v3 := blockAt(t, e, "93.184.218.0/24")
	if _, _, err := e.m.deltaLine(e.ctx, "z1", v1); err != nil {
		t.Fatal(err)
	}

	counter := &storeCounter{Store: e.m.st}
	e.m.st = &staleZone{Store: counter, version: v2}
	line, to, err := e.m.deltaLine(e.ctx, "z1", v1)
	if err != nil {
		t.Fatal(err)
	}
	if n := counter.changes.Load(); n != 0 {
		t.Fatalf("delta builds = %d, want 0: the cached line serves the stream", n)
	}
	if to != v3 {
		t.Fatalf("cached line leads to %d, want %d", to, v3)
	}
	var sm wire.SyncMessage
	if err := json.Unmarshal(line, &sm); err != nil || sm.Delta == nil {
		t.Fatalf("line is not a delta: %v", err)
	}
	if l := e.verifyList(*sm.Delta); l.From != v1 || l.Version != v3 {
		t.Fatalf("delta %d -> %d, want %d -> %d", l.From, l.Version, v1, v3)
	}
}

// deltaRun is one measured change with N streams in one zone.
type deltaRun struct {
	streams      int
	wall         time.Duration
	cpu          time.Duration
	deltaBuilds  int64
	zoneReads    int64
	clientReads  int64
	controlLines int
}

// cpuTime is the user and system CPU time of the process so far.
func cpuTime(t *testing.T) time.Duration {
	t.Helper()
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		t.Fatal(err)
	}
	return time.Duration(ru.Utime.Nano() + ru.Stime.Nano())
}

// runDeltaFanout opens n streams in one zone at the same version, changes one decision and waits until every stream
// has its delta and its control frame. Enrollment is outside the measured window.
func runDeltaFanout(t *testing.T, n int) deltaRun {
	t.Helper()
	// Every stream and enrollment is a connection from loopback, so the per-address limit must allow them all.
	e := newEnvTweak(t, "m1", func(c *Config) {
		c.MaxConnections, c.MaxConnectionsPerIP = 4*n+200, 4*n+200
		c.MaxStreamsTotal = n + 100
	})
	raiseLimits(e)
	cur := blockAt(t, e, "93.184.216.0/24")
	// The clients are enrolled first: the test client gives up a stream after 20 s, and enrolling takes longer.
	clients := make([]*cred, n)
	for i := range clients {
		clients[i] = e.enroll("z1", store.KindClient)
	}
	chans := make([]<-chan wire.SyncMessage, n)
	for i, c := range clients {
		ch, stop, err := e.stream(c, strconv.FormatUint(cur, 10))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(stop)
		chans[i] = ch
		if msg := nextMsg(t, ch); msg.Control == nil {
			t.Fatalf("stream %d: first frame is not a control frame", i)
		}
	}
	// Enrolling a client publishes to the zone, so the streams opened before it queue control frames. Drain them
	// until every stream is quiet, so that the measured window holds only the frames of the change.
	var settle sync.WaitGroup
	for _, ch := range chans {
		settle.Add(1)
		go func(ch <-chan wire.SyncMessage) {
			defer settle.Done()
			for {
				select {
				case _, ok := <-ch:
					if !ok {
						return
					}
				case <-time.After(300 * time.Millisecond):
					return
				}
			}
		}(ch)
	}
	settle.Wait()
	counter := &storeCounter{Store: e.m.st}
	e.m.st = counter

	var wg sync.WaitGroup
	deltaAt := make([]time.Duration, n) // each goroutine writes its own index
	frames := make([]int, n)
	errs := make(chan error, n)
	start := time.Now()
	cpu0 := cpuTime(t)
	blockAt(t, e, "93.184.217.0/24")
	for i, ch := range chans {
		wg.Add(1)
		go func(i int, ch <-chan wire.SyncMessage) {
			defer wg.Done()
			for deltaAt[i] == 0 || frames[i] == 0 {
				select {
				case msg, ok := <-ch:
					if !ok {
						errs <- fmt.Errorf("stream %d ended", i)
						return
					}
					switch {
					case msg.Delta != nil:
						deltaAt[i] = time.Since(start)
					case msg.Control != nil:
						frames[i]++
					}
				case <-time.After(60 * time.Second):
					errs <- fmt.Errorf("stream %d: timeout", i)
					return
				}
			}
		}(i, ch)
	}
	wg.Wait()
	cpu := cpuTime(t) - cpu0
	close(errs)
	for err := range errs {
		t.Fatal(err)
	}
	var wall time.Duration
	controls := 0
	for i, d := range deltaAt {
		wall = max(wall, d)
		controls += frames[i]
	}
	return deltaRun{
		streams:      n,
		wall:         wall,
		cpu:          cpu,
		deltaBuilds:  counter.changes.Load(),
		zoneReads:    counter.zones.Load(),
		clientReads:  counter.clients.Load(),
		controlLines: controls,
	}
}

// TestDeltaFanoutMeasure measures one decision change with N streams. It is skipped unless SWB_FANOUT lists the
// stream counts, e.g. SWB_FANOUT=500 go test -run TestDeltaFanoutMeasure -v -count=1 ./internal/master
func TestDeltaFanoutMeasure(t *testing.T) {
	spec := os.Getenv("SWB_FANOUT")
	if spec == "" || testing.Short() {
		t.Skip("measurement, run by hand: set SWB_FANOUT to a list of stream counts")
	}
	for _, s := range strings.Split(spec, ",") {
		n, err := strconv.Atoi(strings.TrimSpace(s))
		if err != nil || n < 1 {
			t.Fatalf("SWB_FANOUT: bad count %q", s)
		}
		r := runDeltaFanout(t, n)
		var ru syscall.Rusage
		if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
			t.Fatal(err)
		}
		fmt.Printf("FANOUT streams=%d wall_ms=%.1f cpu_ms=%.1f delta_builds=%d control_frames=%d zone_reads=%d client_reads=%d max_rss_mb=%d\n",
			r.streams, float64(r.wall)/1e6, float64(r.cpu)/1e6, r.deltaBuilds, r.controlLines, r.zoneReads,
			r.clientReads, ru.Maxrss/1024)
	}
}
