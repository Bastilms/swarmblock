package scoring

import (
	"math"
	"net/netip"
	"testing"
)

func info(id, subnet, op string) ClientInfo {
	return ClientInfo{ID: id, Subnet: netip.MustParsePrefix(subnet), Operator: op}
}

func newLedger(t *testing.T, p Policy) *Ledger {
	t.Helper()
	l, err := NewLedger(p)
	if err != nil {
		t.Fatal(err)
	}
	return l
}

func near(a, b float64) bool { return math.Abs(a-b) < 1e-12 }

func TestConfirmIndependenceAndGain(t *testing.T) {
	l := newLedger(t, DefaultPolicy())
	a := info("a", "10.0.1.0/24", "op")
	if _, o := l.Confirm(a, info("b", "10.0.1.0/24", "op"), 0); o != NotIndependent {
		t.Errorf("same subnet: %v", o)
	}
	if _, o := l.Confirm(a, a, 0); o != SameClient {
		t.Errorf("same client: %v", o)
	}
	if !near(l.Trust("a"), 0.1) {
		t.Errorf("trust changed to %v", l.Trust("a"))
	}
	g1, o1 := l.Confirm(a, info("b", "10.0.2.0/24", "op"), 0)
	g2, o2 := l.Confirm(a, info("c", "10.0.3.0/24", "other"), 0)
	if o1 != Gained || o2 != Gained || !near(g1, 0.02) || !near(g2, 0.04) {
		t.Errorf("gains %v %v, outcomes %v %v", g1, g2, o1, o2)
	}
	if !near(l.Trust("a"), 0.16) {
		t.Errorf("trust = %v, want 0.16", l.Trust("a"))
	}
}

func TestConfirmPeriodAndSourceCaps(t *testing.T) {
	p := DefaultPolicy()
	p.Trust.GainCapPerPeriod = 0.05
	p.Trust.MaxConfirmationsPerSource = 2
	l := newLedger(t, p)
	a := info("a", "10.0.1.0/24", "op")
	b := info("b", "10.0.2.0/24", "op")
	for _, now := range []int64{0, 1} {
		if _, o := l.Confirm(a, b, now); o != Gained {
			t.Fatalf("confirmation at %d: %v", now, o)
		}
	}
	if _, o := l.Confirm(a, b, 2); o != SourceCapReached {
		t.Errorf("third from one source: %v", o)
	}
	// The period cap leaves 0.01 of the 0.05 of this period.
	if g, o := l.Confirm(a, info("c", "10.0.3.0/24", "op"), 3); o != Gained || !near(g, 0.01) {
		t.Errorf("partial gain: %v %v", g, o)
	}
	if _, o := l.Confirm(a, info("d", "10.0.4.0/24", "op"), 4); o != PeriodCapReached {
		t.Errorf("period cap: %v", o)
	}
	if !near(l.Trust("a"), 0.15) {
		t.Errorf("trust = %v, want 0.15", l.Trust("a"))
	}
	if _, o := l.Confirm(a, b, 86_401); o != Gained {
		t.Errorf("next period: %v", o)
	}
}

func TestPenaltyLocksConfirmations(t *testing.T) {
	l := newLedger(t, DefaultPolicy())
	a := info("a", "10.0.1.0/24", "op")
	b := info("b", "10.0.2.0/24", "op")
	if tr := l.Penalize("a", InvalidSignature, 1000); !near(tr, 0) {
		t.Errorf("penalty result %v, want floor 0", tr)
	}
	if r, at, ok := l.LastPenalty("a"); !ok || r != InvalidSignature || at != 1000 {
		t.Errorf("last penalty = %v %v %v", r, at, ok)
	}
	if _, o := l.Confirm(a, b, 2000); o != Locked {
		t.Errorf("during lockout: %v", o)
	}
	if _, o := l.Confirm(a, b, 1000+7*86_400); o != Gained {
		t.Errorf("after lockout: %v", o)
	}
}

func TestTrustNeverExceedsMax(t *testing.T) {
	p := DefaultPolicy()
	p.Trust.GainCapPerPeriod = 10
	p.Trust.MaxConfirmationsPerSource = 100
	l := newLedger(t, p)
	a := info("a", "10.0.1.0/24", "op")
	for i := 0; i < 100; i++ {
		l.Confirm(a, info("b", "10.0.2.0/24", "other"), int64(i))
	}
	if l.Trust("a") > p.MaxTrust+1e-12 {
		t.Errorf("trust %v above max %v", l.Trust("a"), p.MaxTrust)
	}
	l.SetTrust("x", 5, 0)
	l.SetTrust("y", math.NaN(), 0)
	if l.Trust("x") != p.MaxTrust || l.Trust("y") != 0 {
		t.Errorf("SetTrust clamp: x=%v y=%v", l.Trust("x"), l.Trust("y"))
	}
}

// A forgotten client starts again: initial trust, no lockout, no penalty record.
func TestForgetResetsClientTrustAndLockout(t *testing.T) {
	p := DefaultPolicy()
	l := newLedger(t, p)
	a := info("a", "10.0.1.0/24", "op")
	b := info("b", "10.0.2.0/24", "op")
	l.SetTrust("a", p.MaxTrust, 0)
	l.Penalize("a", FalsePositive, 1000)
	l.Forget("a")
	if tr := l.Trust("a"); !near(tr, p.Trust.InitialTrust) {
		t.Errorf("trust after forget = %v, want initial %v", tr, p.Trust.InitialTrust)
	}
	if _, _, ok := l.LastPenalty("a"); ok {
		t.Error("penalty record survived forget")
	}
	if _, o := l.Confirm(a, b, 2000); o != Gained {
		t.Errorf("confirmation after forget: %v, want Gained (no lockout)", o)
	}
	l.Forget("unknown")
}
