package master

import (
	"context"
	"errors"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// accessDecisionFor is a block decision of the access master for target in zone z1.
func accessDecisionFor(t *testing.T, target string) wire.Decision {
	t.Helper()
	now := time.Now().UnixMilli()
	return wire.Decision{ID: strings.Repeat("ab", 16), Zone: "z1", Target: netip.MustParsePrefix(target),
		Action: wire.Block, Source: wire.Local, Shareable: true, Scenarios: []string{"ssh-bruteforce"},
		CreatedAtMs: now, ExpiresAtMs: now + int64(time.Hour/time.Millisecond), Origin: "master"}
}

// A decision of the access master is refused for every address that a protection covers, as in the other paths:
// nothing is stored, the refusal is audited, and the service learns it through access.ErrRefused.
func TestAccessIssuerRefusesProtectedTargets(t *testing.T) {
	cases := []struct {
		name   string
		target string
		setup  func(t *testing.T, e *env)
	}{
		{"allowlisted", "198.51.100.7/32", func(t *testing.T, e *env) {
			if _, err := e.m.SetAllowlist(e.ctx, admin(), "global", []string{"198.51.100.0/24"}, "test"); err != nil {
				t.Fatal(err)
			}
		}},
		{"own address", "203.0.113.9/32", func(t *testing.T, e *env) {
			e.m.allowMu.Lock()
			e.m.own.interfaces = []netip.Prefix{netip.MustParsePrefix("203.0.113.9/32")}
			e.m.allowMu.Unlock()
		}},
		{"peer", "192.0.2.7/32", func(t *testing.T, e *env) {
			e.m.allowMu.Lock()
			e.m.peers = []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}
			e.m.allowMu.Unlock()
		}},
		{"admin network", "198.18.0.5/32", func(t *testing.T, e *env) {
			e.m.allowMu.Lock()
			e.m.adminNet = []netip.Prefix{netip.MustParsePrefix("198.18.0.0/24")}
			e.m.allowMu.Unlock()
		}},
		{"address of an active client", "127.0.0.1/32", func(t *testing.T, e *env) {
			e.enroll("z1", store.KindClient)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			e := newEnv(t)
			c.setup(t, e)
			err := accessIssuer{m: e.m, zone: "z1"}.IssueDecision(e.ctx, accessDecisionFor(t, c.target))
			if !errors.Is(err, access.ErrRefused) {
				t.Fatalf("IssueDecision = %v, want access.ErrRefused", err)
			}
			if ds, _ := e.m.activeDecisions(e.ctx, "z1", wire.Block); len(ds) != 0 {
				t.Fatalf("refused decision stored: %d block decisions", len(ds))
			}
			if n := e.auditCount(t, "access.decision_refused"); n != 1 {
				t.Fatalf("refusal audited %d times, want once", n)
			}
		})
	}
}

// An unprotected target is stored, so the refusal above is the protection and not the issuer.
func TestAccessIssuerStoresUnprotectedTarget(t *testing.T) {
	e := newEnv(t)
	if err := (accessIssuer{m: e.m, zone: "z1"}).IssueDecision(e.ctx, accessDecisionFor(t, "192.0.3.1/32")); err != nil {
		t.Fatalf("IssueDecision: %v", err)
	}
	if ds, _ := e.m.activeDecisions(e.ctx, "z1", wire.Block); len(ds) != 1 {
		t.Fatalf("stored decisions = %d, want 1", len(ds))
	}
}

// The check and the write run under the decision lock: an allowlist change (which takes the same lock) waits
// until the issuer is done, and cannot slip in between.
func TestAccessIssuerWaitsForTheDecisionLock(t *testing.T) {
	e := newEnv(t)
	e.m.decide.Lock()
	done := make(chan error, 1)
	go func() {
		done <- accessIssuer{m: e.m, zone: "z1"}.IssueDecision(context.Background(), accessDecisionFor(t, "192.0.3.2/32"))
	}()
	select {
	case <-done:
		e.m.decide.Unlock()
		t.Fatal("IssueDecision ran without the decision lock")
	case <-time.After(100 * time.Millisecond):
	}
	e.m.decide.Unlock()
	if err := <-done; err != nil {
		t.Fatalf("IssueDecision after the lock: %v", err)
	}
}
