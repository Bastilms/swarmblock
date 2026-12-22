package access

import (
	"testing"
	"time"

	"golang.org/x/time/rate"
)

func TestLimiterHasAHardKeyCapAndSweepsOnlyFullKeys(t *testing.T) {
	l := NewLimiter(rate.Every(50*time.Millisecond), 1)
	l.max = 3
	for _, k := range []string{"a", "b", "c"} {
		if !l.Allow(k, time.Now()) {
			t.Fatalf("key %s refused below the cap", k)
		}
	}
	// At the cap known keys are refused too (the limit applies; the table cannot be told apart).
	if l.Allow("a", time.Now()) || l.Allow("d", time.Now()) {
		t.Fatal("key accepted at the cap")
	}
	if len(l.keys) != 3 {
		t.Fatalf("table grew beyond its cap: %d", len(l.keys))
	}
	// After the budgets are back, the next call at the cap sweeps the full keys and admits a new one.
	time.Sleep(300 * time.Millisecond)
	if !l.Allow("d", time.Now().Add(2*time.Second)) {
		t.Fatal("key refused after the budgets recovered")
	}
	if len(l.keys) > 3 {
		t.Fatalf("table over its cap: %d", len(l.keys))
	}
}

func TestLimiterKeepsUsedBudgetsWhenIdle(t *testing.T) {
	// A key that used its budget stays limited after a sweep: idleness must not refill it.
	l := NewLimiter(rate.Every(time.Hour), 1)
	l.max = 1
	now := time.Now()
	if !l.Allow("a", now) {
		t.Fatal("first request refused")
	}
	l.sweep()
	if l.Allow("a", now) {
		t.Fatal("used budget refilled by a sweep")
	}
}

func TestLimiterSweepsAtMostOncePerSecondAtTheCap(t *testing.T) {
	l := NewLimiter(rate.Every(time.Hour), 1)
	l.max = 2
	base := time.Now()
	l.Allow("a", base)
	l.Allow("b", base)
	l.Allow("c", base.Add(5*time.Second))
	first := l.lastSweep
	if !first.Equal(base.Add(5 * time.Second)) {
		t.Fatalf("no sweep at the cap: %v", first)
	}
	l.Allow("c", base.Add(5500*time.Millisecond))
	if !l.lastSweep.Equal(first) {
		t.Fatal("sweep within the minimum interval")
	}
	l.Allow("c", base.Add(6100*time.Millisecond))
	if !l.lastSweep.Equal(base.Add(6100 * time.Millisecond)) {
		t.Fatal("no sweep after the minimum interval")
	}
}

func TestAtTheKeyCapOnlyTheAddressLimitFailsOpen(t *testing.T) {
	ip := NewLimiter(rate.Every(time.Hour), 1)
	ip.max = 2
	now := time.Now()
	if !ip.Allow("a", now) || !ip.Allow("b", now) {
		t.Fatal("keys below the cap refused")
	}
	if ip.Allow("c", now) {
		t.Fatal("a full IP table admitted a key")
	}
	if ip.Allow("a", now) {
		t.Fatal("known key admitted at the cap")
	}
	if len(ip.keys) != 2 {
		t.Fatalf("table grew: %d", len(ip.keys))
	}

	addr := NewLimiter(rate.Every(time.Hour), 1)
	addr.max = 2
	addr.AllowFailOpen("x", now)
	addr.AllowFailOpen("y", now)
	if !addr.AllowFailOpen("z", now) {
		t.Fatal("a full address table did not fail open")
	}
	if len(addr.keys) != 2 {
		t.Fatalf("new key stored at the cap: %d", len(addr.keys))
	}
}

func TestLimiterFullLogIsThrottled(t *testing.T) {
	l := NewLimiter(rate.Every(time.Hour), 1)
	l.max = 1
	base := time.Now()
	l.Allow("a", base)
	l.Allow("b", base)
	first := l.lastAlarm
	if first.IsZero() {
		t.Fatal("no log line for a full table")
	}
	l.Allow("c", base.Add(10*time.Second))
	if !l.lastAlarm.Equal(first) {
		t.Fatal("log line repeated within a minute")
	}
	l.Allow("d", base.Add(2*time.Minute))
	if !l.lastAlarm.Equal(base.Add(2 * time.Minute)) {
		t.Fatal("no log line after a minute")
	}
}
