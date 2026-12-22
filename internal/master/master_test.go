package master

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Only active participants get data, and each one sees only its own zone (ADR-0013, ADR-0023).
func TestOnlyActiveParticipantsGetData(t *testing.T) {
	e := newEnv(t)
	pending := e.enrollPending("z1", store.KindClient)
	ch, stop, err := e.stream(pending, "0")
	if err == nil {
		stop()
		t.Fatalf("pending client got a stream (%v)", ch != nil)
	}
	if !strings.Contains(err.Error(), "401") && !strings.Contains(err.Error(), "status") {
		t.Fatalf("unexpected error: %v", err)
	}
	active := e.enroll("z1", store.KindClient)
	ch, stop, err = e.stream(active, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	if msg := nextMsg(t, ch); msg.Snapshot == nil {
		t.Fatal("first message is not a snapshot")
	}
}

func TestZoneIsolationAndSignedSnapshot(t *testing.T) {
	e := newEnv(t)
	c2 := e.enroll("z2", store.KindClient)
	target := netip.MustParsePrefix("93.184.216.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", target, "test block", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	ch, stop, err := e.stream(c2, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	msg := nextMsg(t, ch)
	l := e.verifyList(*msg.Snapshot)
	if l.Zone != "z2" {
		t.Fatalf("zone = %s, want z2", l.Zone)
	}
	for _, d := range l.Upserts {
		if d.Target == target {
			t.Fatal("client of z2 received a block of z1")
		}
	}
}

// A new block reaches a running stream as a delta from the cursor, not as a new snapshot.
func TestBlockArrivesAsDelta(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	// A zone at version 0 is sent whole (see handleStream); the zone must have a version for a delta.
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.200.0/24"), "test block",
		time.Hour, false); err != nil {
		t.Fatal(err)
	}
	ch, stop, err := e.stream(c, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	snap := nextMsg(t, ch)
	cursor := e.verifyList(*snap.Snapshot).Version
	nextMsg(t, ch) // control frame
	target := netip.MustParsePrefix("93.184.216.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", target, "test block", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	for {
		msg := nextMsg(t, ch)
		if msg.Delta == nil {
			continue
		}
		l := e.verifyList(*msg.Delta)
		if l.From != cursor || len(l.Upserts) != 1 || l.Upserts[0].Target != target {
			t.Fatalf("delta = from %d, %d upserts", l.From, len(l.Upserts))
		}
		return
	}
}

// Suspending a client ends its running stream and refuses its next request.
func TestSuspendEndsStream(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	ch, stop, err := e.stream(c, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	nextMsg(t, ch)
	if err := e.m.SuspendClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	select {
	case _, ok := <-ch:
		for ok {
			_, ok = <-ch
		}
	case <-time.After(10 * time.Second):
		t.Fatal("stream of a suspended client did not end")
	}
	resp := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathHeartbeat, []byte(`{}`))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("heartbeat after suspend: %d", resp.StatusCode)
	}
}

func TestRemovedClientIsRevoked(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	if err := e.m.RemoveClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	resp := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathHeartbeat, []byte(`{}`))
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("heartbeat of removed client: %d", resp.StatusCode)
	}
}

// Replaying a batch ID is refused, and a batch that fails inside the master is forgotten.
func TestBatchReplayRefused(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	body := batchJSON(t, e.m.Now(), "00112233445566778899aabbccddeeff", nil)
	cl := e.tlsClient(c, e.clientPort)
	if r := e.post(cl, e.clientPort, wire.PathSignals, body); r.StatusCode != http.StatusOK {
		t.Fatalf("first batch: %d", r.StatusCode)
	}
	if r := e.post(cl, e.clientPort, wire.PathSignals, body); r.StatusCode != http.StatusConflict {
		t.Fatalf("replayed batch: %d, want 409", r.StatusCode)
	}
}

// The limit applies before decoding: an oversized body is refused and nothing is recorded.
func TestOversizedBodyRefused(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	big := bytes.Repeat([]byte("a"), wire.MaxSignalsBytes+1)
	r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathSignals, big)
	if r.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized batch: %d", r.StatusCode)
	}
}

// Classical key exchange is refused on the client and the enrollment listener (ADR-0026 to 0029).
func TestClassicalTLSRefused(t *testing.T) {
	e := newEnv(t)
	pool := pkiPool(t, e)
	classical := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		RootCAs:          pool,
		ServerName:       "localhost",
	}
	for name, port := range map[string]string{"client": e.clientPort, "enroll": e.enrollPort} {
		cl := e.httpClient(classical.Clone(), port, "")
		if _, err := cl.Get("https://localhost:" + port + "/"); err == nil {
			t.Fatalf("%s listener accepted a classical key exchange", name)
		}
	}
}

func pkiPool(t *testing.T, e *env) *x509.CertPool {
	t.Helper()
	ca, err := x509.ParseCertificate(e.ca.DER())
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p
}

// Changing source address keeps existing blocks and raises one alarm (ADR-0022).
func TestAddressChangeKeepsBlock(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	target := netip.MustParsePrefix("93.184.216.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", target, "test block", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	hb := []byte(`{}`)
	if r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathHeartbeat, hb); r.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat: %d", r.StatusCode)
	}
	moved := e.httpClient(pki.ClientConfig(pkiPool(t, e), &tls.Certificate{
		Certificate: [][]byte{c.cert}, PrivateKey: c.key}), e.clientPort, "127.0.0.2")
	r := e.post(moved, e.clientPort, wire.PathHeartbeat, hb)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat from new address: %d", r.StatusCode)
	}
	blocks, err := e.m.activeBlocks(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) != 1 || blocks[0].Target != target {
		t.Fatalf("blocks after address change = %v", blocks)
	}
	if n := e.auditCount(t, "alarm.client_address_changed"); n != 1 {
		t.Fatalf("alarms = %d, want 1", n)
	}
}

// The enforcer alarm for an expired list is raised once per hour.
func TestHeartbeatAlarmIsDeduplicated(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	report := func() []byte {
		return []byte(fmt.Sprintf(`{"report":{"time_ms":%d,"backend":"nft","list_expired":true,"counters":{}}}`, e.m.Now()))
	}
	cl := e.tlsClient(c, e.clientPort)
	for i := 0; i < 2; i++ {
		if r := e.post(cl, e.clientPort, wire.PathHeartbeat, report()); r.StatusCode != http.StatusOK {
			t.Fatalf("heartbeat %d: %d", i, r.StatusCode)
		}
	}
	if n := e.auditCount(t, "alarm.enforcer_list_expired"); n != 1 {
		t.Fatalf("alarms = %d, want 1", n)
	}
	e.clock.Add(time.Hour + time.Second)
	if r := e.post(cl, e.clientPort, wire.PathHeartbeat, report()); r.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat after an hour: %d", r.StatusCode)
	}
	if n := e.auditCount(t, "alarm.enforcer_list_expired"); n != 2 {
		t.Fatalf("alarms after an hour = %d, want 2", n)
	}
}

// Renewal issues a certificate only for the key the client already has.
func TestRenewalNeedsTheSameKey(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	other, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	otherCSR, _ := pki.NewCSR(other)
	body, _ := json.Marshal(wire.RenewRequest{CSR: otherCSR})
	if r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathRenew, body); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("renew with other key: %d", r.StatusCode)
	}
	csr, _ := pki.NewCSR(c.key)
	body, _ = json.Marshal(wire.RenewRequest{CSR: csr})
	r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathRenew, body)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("renew with same key: %d", r.StatusCode)
	}
	var resp wire.CertResponse
	if err := json.NewDecoder(r.Body).Decode(&resp); err != nil || len(resp.Cert) == 0 {
		t.Fatalf("renew response: %v", err)
	}
}

// An enrollment token is spent once.
func TestEnrollTokenIsSingleUse(t *testing.T) {
	e := newEnv(t)
	token, err := e.m.CreateEnrollmentToken(e.ctx, operator(), "z1", store.KindClient, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, _ := pki.NewCSR(key)
	body, _ := json.Marshal(wire.EnrollRequest{Token: token, CSR: csr})
	pin := pki.Fingerprint(e.ca.DER())
	cl := e.httpClient(pki.EnrollClientConfig(pin, "localhost"), e.enrollPort, "")
	if r := e.post(cl, e.enrollPort, wire.PathEnroll, body); r.StatusCode != http.StatusOK {
		t.Fatalf("first enrollment: %d", r.StatusCode)
	}
	if r := e.post(cl, e.enrollPort, wire.PathEnroll, body); r.StatusCode != http.StatusForbidden {
		t.Fatalf("second enrollment: %d, want 403", r.StatusCode)
	}
}

// Approval needs the confirmed address to be the one the master has seen (ADR-0022).
func TestConfirmAddressMustMatch(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	if r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathHeartbeat, []byte(`{}`)); r.StatusCode != http.StatusOK {
		t.Fatalf("heartbeat: %d", r.StatusCode)
	}
	_, err := e.m.ConfirmClientAddress(e.ctx, operator(), "z1", c.id, netip.MustParseAddr("127.0.0.9"))
	if !errors.Is(err, ErrConflict) {
		t.Fatalf("wrong address: %v, want conflict", err)
	}
	if _, err := e.m.ConfirmClientAddress(e.ctx, operator(), "z1", c.id, netip.MustParseAddr("127.0.0.1")); err != nil {
		t.Fatalf("right address: %v", err)
	}
}

// Roles: viewers write nothing, operators do not make wide blocks.
func TestRolesAreEnforced(t *testing.T) {
	e := newEnv(t)
	viewer := Actor{Name: "v", Role: store.RoleViewer}
	if err := e.m.CreateZone(e.ctx, viewer, "z9", testPolicy(t)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer creates zone: %v", err)
	}
	wide := netip.MustParsePrefix("93.0.0.0/16")
	if _, err := e.m.ManualBlock(e.ctx, operator(), "z1", wide, "r", time.Hour, false); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator wide block: %v", err)
	}
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "", time.Hour, false); !errors.Is(err, ErrInvalid) {
		t.Fatalf("block without reason: %v", err)
	}
}

// Allowlists: at most 2000 entries; the operator may not add prefixes wider than /24.
func TestAllowlistRules(t *testing.T) {
	e := newEnv(t)
	wide := []string{"93.184.0.0/16"}
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", wide, ""); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator /16: %v", err)
	}
	var many []string
	for i := 0; i < wire.MaxAllowlist+1; i++ {
		many = append(many, fmt.Sprintf("10.%d.%d.0/24", i/256, i%256))
	}
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", many, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("too many entries: %v", err)
	}
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", []string{"93.184.100.0/24"}, ""); err != nil {
		t.Fatalf("valid allowlist: %v", err)
	}
}

// A change that would split an admin-wide block into too many parts is refused (422, ADR-0016).
func TestAllowlistRefusesFragmentingAdminBlock(t *testing.T) {
	e := newEnv(t)
	wide := netip.MustParsePrefix("93.184.0.0/16")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", wide, "wide", time.Hour, true); err != nil {
		t.Fatal(err)
	}
	var entries []string
	for _, a := range []string{"93.184.1.1", "93.184.50.2", "93.184.90.3", "93.184.130.4", "93.184.200.5"} {
		entries = append(entries, a+"/32")
	}
	if _, err := e.m.SetAllowlist(e.ctx, admin(), "z1", entries, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("fragmenting change: %v, want invalid", err)
	}
	if got := e.m.Allowlist("z1"); len(got) != 0 {
		t.Fatalf("refused change was kept: %v", got)
	}
}

// A new allowlist entry cuts existing blocks around it (the one planner).
func TestAllowlistCutsExistingBlock(t *testing.T) {
	e := newEnv(t)
	block := netip.MustParsePrefix("93.184.100.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", block, "r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.SetAllowlist(e.ctx, admin(), "z1", []string{"93.184.100.77/32"}, ""); err != nil {
		t.Fatal(err)
	}
	blocks, err := e.m.activeBlocks(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(blocks) == 0 {
		t.Fatal("no blocks left")
	}
	for _, d := range blocks {
		if d.Target.Contains(netip.MustParseAddr("93.184.100.77")) {
			t.Fatalf("block %s still covers the allowlisted address", d.Target)
		}
	}
}

// The admin-wide block limit counts the parts of a block.
func TestWideBlockLimit(t *testing.T) {
	e := newEnv(t)
	e.m.cfg.MaxWideBlocks = 1
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.100.0/24"), "r", time.Hour, true); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.217.0/24"), "r", time.Hour, true); !errors.Is(err, ErrConflict) {
		t.Fatalf("second wide block: %v, want conflict", err)
	}
}

// Manual block cuts out the protected address of an approved client and returns the parts.
func TestManualBlockCutsProtectedClientAddress(t *testing.T) {
	e := newEnv(t)
	addr := netip.MustParseAddr("93.184.100.10")
	c := e.enrollPending("z1", store.KindClient)
	// The address the master saw from the client; approval confirms it.
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, addr.String()); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, &addr, nil); err != nil {
		t.Fatal(err)
	}
	parts, err := e.m.ManualBlock(e.ctx, admin(), "z1", netip.MustParsePrefix("93.184.100.0/24"), "r", time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) == 0 {
		t.Fatal("no parts")
	}
	for _, p := range parts {
		if p.Contains(addr) {
			t.Fatalf("part %s covers the client address", p)
		}
	}
}
