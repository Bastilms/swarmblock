package master

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Each adjustment audit event names the trigger that caused it.
func TestAdjustAuditNamesItsCause(t *testing.T) {
	e := newEnv(t)
	addr := netip.MustParseAddr("93.184.101.10")
	c := e.enrollPending("z1", store.KindClient)
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, addr.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.101.0/24"), "r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, &addr, nil); err != nil {
		t.Fatal(err)
	}
	evs, err := e.m.AuditEvents(e.ctx, admin(), store.AuditFilter{Action: "decision.cut"}, 10, 0)
	if err != nil || len(evs) == 0 {
		t.Fatalf("no adjustment audit: %v", err)
	}
	var d map[string]any
	if err := json.Unmarshal(evs[0].Details, &d); err != nil {
		t.Fatal(err)
	}
	if d["trigger"] != "client_approved" {
		t.Fatalf("adjustment audit details %v, want the trigger client_approved", d)
	}
}

// An admin-wide block whose cut needs more parts than the budget is kept, not withdrawn, and the alarm is raised once
// per block and cause, also when adjustments run again. The protection comes straight from the store: the API
// refuses such a change up front (see TestAllowlistRefusesFragmentingAdminBlock).
func TestAdminWideBlockThatCannotBeCutIsKeptAndAlarmedOnce(t *testing.T) {
	e := newEnv(t)
	const zone = "zonealpha"
	if err := e.m.CreateZone(e.ctx, admin(), zone, testPolicy(t)); err != nil {
		t.Fatal(err)
	}
	target := netip.MustParsePrefix("93.185.0.0/16")
	if _, err := e.m.ManualBlock(e.ctx, admin(), zone, target, "r", time.Hour, true); err != nil {
		t.Fatal(err)
	}
	var entries []string
	// 30 holes spread over the /16: a cut needs more than maxPartsPerBlock (64) parts.
	for i := 0; i < 30; i++ {
		entries = append(entries, fmt.Sprintf("93.185.%d.1/32", i*8))
	}
	audit := store.AuditEvent{AtMs: e.m.Now(), Actor: "test", Action: "allowlist.set", Target: "z1", Details: json.RawMessage("{}")}
	if err := e.m.st.SetAllowlist(e.ctx, allowKey(zone), entries, e.m.Now(), "test", []string{zone}, audit); err != nil {
		t.Fatal(err)
	}
	// The master reads its allowlists at start: this is the state after a restart.
	if err := e.m.loadState(e.ctx); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		res, err := e.m.runAdjust(e.ctx, zone, "startup")
		if err != nil {
			t.Fatal(err)
		}
		if res.Kept != 1 {
			t.Fatalf("kept = %d, want 1: result %+v", res.Kept, res)
		}
	}
	blocks, err := e.m.activeBlocks(e.ctx, zone)
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Target != target {
		t.Fatalf("admin-wide block changed: %v", blocks)
	}
	if n := e.auditCount(t, "alarm.admin_wide_block_kept"); n != 1 {
		t.Fatalf("alarms = %d, want 1", n)
	}
}

// Removing a client drops its in-memory trust, reports and dirty mark.
func TestRemovedClientLosesInMemoryState(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	z, err := e.m.zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	z.mu.Lock()
	z.seeded[c.id] = true
	z.dirty[c.id] = true
	z.seen[c.id] = map[string]int64{"x": 1}
	z.mu.Unlock()
	if err := e.m.RemoveClient(e.ctx, admin(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.seeded[c.id] || z.dirty[c.id] || z.seen[c.id] != nil {
		t.Fatalf("removed client keeps state: seeded=%v dirty=%v seen=%v", z.seeded[c.id], z.dirty[c.id], z.seen[c.id] != nil)
	}
	if _, _, ok := z.ledger.LastPenalty(c.id); ok {
		t.Fatal("ledger entry of the removed client kept a penalty")
	}
}

// A suspended client loses the same in-memory state as a removed one.
func TestSuspendedClientLosesInMemoryState(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	z, err := e.m.zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	z.mu.Lock()
	z.seeded[c.id] = true
	z.dirty[c.id] = true
	z.seen[c.id] = map[string]int64{"x": 1}
	z.mu.Unlock()
	if err := e.m.SuspendClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	z.mu.Lock()
	defer z.mu.Unlock()
	if z.seeded[c.id] || z.dirty[c.id] || z.seen[c.id] != nil {
		t.Fatalf("suspended client keeps state: seeded=%v dirty=%v seen=%v", z.seeded[c.id], z.dirty[c.id], z.seen[c.id] != nil)
	}
}

// An invalid CSR is refused without using the enrollment token: the same token then enrolls with a valid CSR.
func TestInvalidCSRDoesNotConsumeToken(t *testing.T) {
	e := newEnv(t)
	token, err := e.m.CreateEnrollmentToken(e.ctx, operator(), "z1", store.KindClient, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	bad, _ := json.Marshal(wire.EnrollRequest{Token: token, CSR: []byte("not-a-csr")})
	pin := pki.Fingerprint(e.ca.DER())
	cl := e.httpClient(pki.EnrollClientConfig(pin, "localhost"), e.enrollPort, "")
	if r := e.post(cl, e.enrollPort, wire.PathEnroll, bad); r.StatusCode == http.StatusOK {
		t.Fatal("invalid CSR accepted")
	}
	// The token is still good: a valid request with it enrolls the client.
	e.enrollWithToken(token)
}

// A removed known service leaves the allowlist when the master starts without it.
func TestRemovedKnownServiceLeavesAllowlistAtStart(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 3)
	mustRefresh(t, e)
	if err := e.m.ConfirmKnownServices(e.ctx, admin(), "cdn", e.m.KnownServices()[0].Pending.Hash); err != nil {
		t.Fatal(err)
	}
	e.m.cfg.KnownServices = nil
	if err := e.m.loadKnown(e.ctx); err != nil {
		t.Fatal(err)
	}
	if n := len(e.m.KnownServices()); n != 0 {
		t.Fatalf("%d known services after removal from the configuration", n)
	}
	reason, ok, err := e.m.Protection(e.ctx, "z1", pfx("93.100.0.0/24"), true)
	if err != nil || ok {
		t.Fatalf("removed service still protects: %q %v %v", reason, ok, err)
	}
}

// The pending view names the complete change: added and removed entries, the counts and the time it was found.
func TestPendingListFieldsAreComplete(t *testing.T) {
	e, fake := knownEnv(t, globalSvc())
	fake.bodies[urlGlobal] = listOf(0, 3)
	mustRefresh(t, e)
	fake.bodies[urlGlobal] = listOf(0, 3) + listOf(3, 0)
	ks := e.m.KnownServices()[0]
	p := ks.Pending
	if p == nil || p.Entries != 3 || p.FoundAtMs == 0 || p.Hash == "" || len(p.Added) != 3 || len(p.Removed) != 0 {
		t.Fatalf("pending fields = %+v", p)
	}
	if p.IPv4After != 3*256 || p.IPv4Before != 0 {
		t.Fatalf("ipv4 counts before %d after %d", p.IPv4Before, p.IPv4After)
	}
}
