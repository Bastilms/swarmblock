package e2e

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Test policies. Each change is needed for a block to be possible at all; see the report for the reasons.
//   - trust 0.9: a new client starts at 0.1 and contributes at most 0.2 (see the default-policy test).
//   - min_span_secs 0: the span is taken from the client's receive times, which the test cannot shift.
//   - single client: max_trust * per_client_cap must reach t_local, so per_client_cap goes to 4.0.
func trustedPolicy() scoring.Policy {
	pol := scoring.DefaultPolicy()
	pol.Trust.InitialTrust = 0.9
	pol.MinSpanSecs = 0
	return pol
}

// decisionFor returns the decision on target, or nil.
func decisionFor(t *testing.T, w *world, target netip.Prefix) *wire.Decision {
	t.Helper()
	ds, err := w.m.ListDecisions(context.Background(), operator, "z1", store.DecisionFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	for i := range ds {
		if ds[i].Target == target {
			return &ds[i]
		}
	}
	return nil
}

// signalsTotal is the number of signals of zone z1 the master accepted in the last day.
func signalsTotal(t *testing.T, w *world) uint64 {
	t.Helper()
	st, err := w.m.Stats(context.Background(), operator, "z1")
	if err != nil {
		t.Fatal(err)
	}
	return st.SignalsTotal
}

// connected waits until the client has reached the master and returns its address as the master sees it.
func connected(t *testing.T, w *world, p *proc, zone string) string {
	t.Helper()
	var addr string
	eventually(t, 10*time.Second, p.name+" connects", func() bool {
		c, err := w.m.Client(context.Background(), zone, p.id)
		addr = c.LastAddr
		return err == nil && addr != ""
	})
	return addr
}

// startApproved enrolls the clients, sets the scenario package for their logs, and approves them.
func startApproved(t *testing.T, w *world, zone string, opts ...clientOpts) []*proc {
	t.Helper()
	var ps []*proc
	var logs []string
	for i, o := range opts {
		p := w.newClientWith(zone, string(rune('a'+i)), o)
		ps = append(ps, p)
		logs = append(logs, p.log)
	}
	w.setScenarios(logs...)
	for _, p := range ps {
		connected(t, w, p, zone)
		if _, err := w.m.ApproveClient(context.Background(), operator, zone, p.id, nil, nil); err != nil {
			t.Fatal(err)
		}
	}
	// Lines are detected only once the client holds the package; its heartbeat reports the version.
	for _, p := range ps {
		eventually(t, 15*time.Second, p.name+" holds the scenario package", func() bool {
			return w.m.ScenarioVersion(zone, p.id) != 0
		})
	}
	return ps
}

// A single client in an allow_single_client zone: its own reports make a block, which is set at its firewall, and
// the decision and its audit entry carry the expected fields.
func TestSingleClientZoneBlocksOnItsOwnReports(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	pol := trustedPolicy()
	pol.AllowSingleClient = true
	pol.PerClientCap = 4.0
	// Test weight: one 300 s bucket holds 3 counts, 3 x 1.0 x 0.9 < t_local; weight 2.0 makes it 3.6.
	pol.Scenarios["ssh-bruteforce"] = scoring.Scenario{Weight: 2.0, HalfLifeSecs: 3600, BlockScope: "single"}
	if err := w.m.SetZonePolicy(ctx, operator, "z1", pol); err != nil {
		t.Fatal(err)
	}
	ps := startApproved(t, w, "z1", clientOpts{})
	p := ps[0]
	target := prefix("185.10.7.7/32")
	appendLines(t, p.log, "Failed password from 185.10.7.7", "Failed password from 185.10.7.7", "Failed password from 185.10.7.7")

	eventually(t, 15*time.Second, "block decision", func() bool { return decisionFor(t, w, target) != nil })
	eventually(t, 15*time.Second, "block at the client's firewall", func() bool { return p.fw.has(target) })

	d := decisionFor(t, w, target)
	if d.Source != wire.Local || d.Shareable || !d.SingleSource {
		t.Fatalf("source %v shareable %v single_source %v: want local, not shareable, single source", d.Source, d.Shareable, d.SingleSource)
	}
	if d.Score < pol.TLocal || d.Confidence != 0 || len(d.Scenarios) != 1 || d.Scenarios[0] != "ssh-bruteforce" {
		t.Fatalf("score %v confidence %v scenarios %v", d.Score, d.Confidence, d.Scenarios)
	}
	if ttl := d.ExpiresAtMs - d.CreatedAtMs; ttl != int64(pol.TTLBaseSecs)*1000 {
		t.Fatalf("ttl %d ms, want the base ttl", ttl)
	}
	evs, err := w.m.AuditEvents(ctx, operator, store.AuditFilter{Action: "decision.create", Zone: "z1"}, 10, 0)
	if err != nil {
		t.Fatal(err)
	}
	if len(evs) != 1 || !strings.Contains(evs[0].Target, "185.10.7.7") {
		t.Fatalf("audit entries %+v, want one decision.create for 185.10.7.7", evs)
	}
}

// Two clients from two subnets report the same address in a zone with the DEFAULT policy. A fresh zone blocks
// nothing: both clients start at trust 0.1, so each contributes at most 2 x 0.1 = 0.2 against t_local 3.0.
func TestDefaultPolicyTwoClientsNeverBlockFreshZone(t *testing.T) {
	w := newWorld(t)
	ps := startApproved(t, w, "z1", clientOpts{localIP: "127.0.2.1"}, clientOpts{localIP: "127.0.3.1"})
	for _, p := range ps {
		if got := connected(t, w, p, "z1"); !strings.HasPrefix(got, "127.0.") {
			t.Fatalf("master sees %s at %s", p.name, got)
		}
	}
	appendLines(t, ps[0].log, "Failed password from 185.10.8.8", "Failed password from 185.10.8.8", "Failed password from 185.10.8.8")
	appendLines(t, ps[1].log, "Failed password from 185.10.8.8", "Failed password from 185.10.8.8", "Failed password from 185.10.8.8")
	eventually(t, 15*time.Second, "signals of both clients accepted", func() bool { return signalsTotal(t, w) == 6 })
	time.Sleep(settle)
	if d := decisionFor(t, w, prefix("185.10.8.8/32")); d != nil {
		t.Fatalf("default policy blocked in a fresh zone: %+v", d)
	}
	for _, p := range ps {
		if p.fw.has(prefix("185.10.8.8/32")) {
			t.Fatalf("%s blocked without a decision", p.name)
		}
	}
}

// The same two clients with the test policy: the block arrives in both firewalls, with confidence 0.5 (two equal
// subnets) and both clients as contributors.
func TestTwoClientsBlockInBothFirewalls(t *testing.T) {
	w := newWorld(t)
	if err := w.m.SetZonePolicy(context.Background(), operator, "z1", trustedPolicy()); err != nil {
		t.Fatal(err)
	}
	ps := startApproved(t, w, "z1", clientOpts{localIP: "127.0.2.1"}, clientOpts{localIP: "127.0.3.1"})
	appendLines(t, ps[0].log, "Failed password from 185.10.8.9", "Failed password from 185.10.8.9", "Failed password from 185.10.8.9")
	appendLines(t, ps[1].log, "Failed password from 185.10.8.9", "Failed password from 185.10.8.9", "Failed password from 185.10.8.9")
	target := prefix("185.10.8.9/32")
	eventually(t, 15*time.Second, "block decision", func() bool { return decisionFor(t, w, target) != nil })
	for _, p := range ps {
		eventually(t, 15*time.Second, p.name+" firewall", func() bool { return p.fw.has(target) })
	}
	d := decisionFor(t, w, target)
	if d.Confidence < 0.49 || d.Confidence > 0.51 {
		t.Fatalf("confidence %v, want 0.5 for two equal subnets", d.Confidence)
	}
}

// Addresses on the allowlist never produce a block, whatever the clients report.
func TestAllowlistedAddressNeverBlocks(t *testing.T) {
	w := newWorld(t)
	if err := w.m.SetZonePolicy(context.Background(), operator, "z1", trustedPolicy()); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.SetAllowlist(context.Background(), operator, "z1", []string{"185.10.9.0/24"}, ""); err != nil {
		t.Fatal(err)
	}
	ps := startApproved(t, w, "z1", clientOpts{localIP: "127.0.2.1"}, clientOpts{localIP: "127.0.3.1"})
	for _, p := range ps {
		appendLines(t, p.log, "Failed password from 185.10.9.9", "Failed password from 185.10.9.9", "Failed password from 185.10.9.9")
	}
	time.Sleep(settle)
	if d := decisionFor(t, w, prefix("185.10.9.9/32")); d != nil {
		t.Fatalf("allowlisted address blocked: %+v", d)
	}
	for _, p := range ps {
		if p.fw.has(prefix("185.10.9.9/32")) {
			t.Fatalf("%s blocked an allowlisted address", p.name)
		}
	}
}

// The address of an active client is not tested here: clients of this harness dial from 127.0.0.0/8, which the
// builtin never-block set covers, so the client drops such reports before they reach the master. The rule is
// tested in internal/master (client address shield).

// Signals raised while the master is down are sent after its restart, each exactly once.
func TestSignalsWhileMasterDownArriveOnce(t *testing.T) {
	w := newWorld(t)
	if err := w.m.SetZonePolicy(context.Background(), operator, "z1", trustedPolicy()); err != nil {
		t.Fatal(err)
	}
	ps := startApproved(t, w, "z1", clientOpts{localIP: "127.0.2.1"}, clientOpts{localIP: "127.0.3.1"})
	w.stop()
	for _, p := range ps {
		appendLines(t, p.log, "Failed password from 185.10.10.10", "Failed password from 185.10.10.10", "Failed password from 185.10.10.10")
	}
	time.Sleep(settle)
	w.start()
	target := prefix("185.10.10.10/32")
	for _, p := range ps {
		eventually(t, 20*time.Second, p.name+" firewall after restart", func() bool { return p.fw.has(target) })
	}
	time.Sleep(settle)
	if n := signalsTotal(t, w); n != 6 {
		t.Fatalf("master accepted %d signals, want 6 (3 per client, each once)", n)
	}
	ds, err := w.m.ListDecisions(context.Background(), operator, "z1", store.DecisionFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range ds {
		if d.Target == target {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("%d decisions for the target, want 1", n)
	}
}

// Local immediate block: an enforcer not in dry run sets the address; one in dry run sets nothing.
func TestLocalImmediateBlockDryRunAndLive(t *testing.T) {
	w := newWorld(t)
	ps := startApproved(t, w, "z1", clientOpts{localIP: "127.0.2.1"}, clientOpts{localIP: "127.0.3.1", localDry: true})
	live, dry := ps[0], ps[1]
	appendLines(t, live.log, "Exploit 185.10.6.6")
	appendLines(t, dry.log, "Exploit 185.10.6.7")
	eventually(t, 15*time.Second, "live immediate block", func() bool { return live.fw.has(prefix("185.10.6.6/32")) })
	eventually(t, 15*time.Second, "both signals reached the master", func() bool { return signalsTotal(t, w) == 2 })
	time.Sleep(settle)
	if dry.fw.has(prefix("185.10.6.7/32")) || len(dry.fw.snapshot()) != 0 {
		t.Fatalf("dry run set a block: %s", describe(dry.fw))
	}
	if d := decisionFor(t, w, prefix("185.10.6.6/32")); d != nil {
		t.Fatalf("a single client without trust made a master decision: %+v", d)
	}
}
