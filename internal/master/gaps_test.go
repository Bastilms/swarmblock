package master

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// enrollStatus redeems token with a new key and returns the HTTP status of the enrollment listener.
func enrollStatus(t *testing.T, e *env, token string) int {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(wire.EnrollRequest{Token: token, CSR: csr})
	cl := e.httpClient(pki.EnrollClientConfig(pki.Fingerprint(e.ca.DER()), "localhost"), e.enrollPort, "")
	return e.post(cl, e.enrollPort, wire.PathEnroll, body).StatusCode
}

// The token is issued in the enrolltoken text form, for the zone and the endpoint of the configuration.
func TestEnrollTokenCarriesZoneCAAndEndpoint(t *testing.T) {
	e := newEnv(t)
	text, err := e.m.CreateEnrollmentToken(e.ctx, operator(), "z1", store.KindClient, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enrolltoken.Parse(text)
	if err != nil {
		t.Fatalf("parse issued token: %v", err)
	}
	if tok.Zone != "z1" || tok.Endpoint != e.m.cfg.EnrollPublicEndpoint || tok.CAFingerprint != pki.Fingerprint(e.ca.DER()) {
		t.Fatalf("token = %+v", tok)
	}
	if got := enrollStatus(t, e, text); got != http.StatusOK {
		t.Fatalf("enroll with issued token: %d", got)
	}
}

// A token that is not in the strict text form is refused as invalid, an altered one is unknown, and refused
// attempts do not spend the valid token.
func TestEnrollRefusesMalformedAndAlteredTokens(t *testing.T) {
	tests := []struct {
		name  string
		token func(text string) string
		want  int
	}{
		{"empty", func(string) string { return "" }, http.StatusBadRequest},
		{"prefix", func(text string) string { return "swbe2." + text[len("swbe1."):] }, http.StatusBadRequest},
		{"trailing", func(text string) string { return text + "AA" }, http.StatusBadRequest},
		{"altered", func(text string) string {
			i := len(text) / 2
			if text[i] == 'A' {
				return text[:i] + "B" + text[i+1:]
			}
			return text[:i] + "A" + text[i+1:]
		}, http.StatusForbidden},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := newEnv(t)
			text, err := e.m.CreateEnrollmentToken(e.ctx, operator(), "z1", store.KindClient, time.Hour)
			if err != nil {
				t.Fatal(err)
			}
			if got := enrollStatus(t, e, tt.token(text)); got != tt.want {
				t.Fatalf("status %d, want %d", got, tt.want)
			}
			if got := enrollStatus(t, e, text); got != http.StatusOK {
				t.Fatalf("valid token after the refusal: %d", got)
			}
		})
	}
}

func TestConfigEnrollEndpointMustNameAServerName(t *testing.T) {
	cfg := DefaultConfig()
	cfg.MasterID, cfg.DataDir = "m1", "data"
	for ep, ok := range map[string]bool{
		"localhost:8444":     true,
		"other.example:8444": false,
		"localhost":          false,
		"localhost:0":        false,
		"127.0.0.1:8444":     true,
		"localhost:8444 ":    false,
	} {
		cfg.EnrollPublicEndpoint = ep
		if err := cfg.Validate(); (err == nil) != ok {
			t.Errorf("endpoint %q: err = %v, want ok=%v", ep, err, ok)
		}
	}
}

// A change of the dry run takes a new zone version and writes its audit event, for master, zone and client.
func TestDryRunChangeRaisesZoneVersion(t *testing.T) {
	dry := wire.DryRun{Enabled: true}
	cases := map[string]func(e *env) (string, error){
		"master": func(e *env) (string, error) {
			return "dry_run.master", e.m.SetMasterDryRun(e.ctx, operator(), dry)
		},
		"zone": func(e *env) (string, error) {
			return "dry_run.zone", e.m.SetZoneDryRun(e.ctx, operator(), "z1", dry)
		},
		"client": func(e *env) (string, error) {
			c := e.enroll("z1", store.KindClient)
			return "dry_run.target", e.m.SetClientDryRun(e.ctx, operator(), "z1", c.id, dry)
		},
	}
	for name, change := range cases {
		t.Run(name, func(t *testing.T) {
			e := newEnv(t)
			z, err := e.m.Zone(e.ctx, "z1")
			if err != nil {
				t.Fatal(err)
			}
			before := z.Version
			action, err := change(e)
			if err != nil {
				t.Fatal(err)
			}
			z, _ = e.m.Zone(e.ctx, "z1")
			if z.Version <= before {
				t.Fatalf("zone version %d, was %d: a replayed frame would be accepted", z.Version, before)
			}
			if n := e.auditCount(t, action); n == 0 {
				t.Fatalf("no %s audit event", action)
			}
		})
	}
}

// A client without trust gets the zone's initial trust on approval; an explicit trust is kept; bouncers and
// trust outside (0, max_trust] are refused.
func TestApprovalGivesInitialTrust(t *testing.T) {
	half, zero, bouncerTrust := 0.5, 0.0, 0.5
	cases := []struct {
		name  string
		kind  store.ClientKind
		trust *float64
		want  float64 // -1: refused
	}{
		{"client without trust", store.KindClient, nil, -2},
		{"client with trust", store.KindClient, &half, half},
		{"client with zero trust", store.KindClient, &zero, -1},
		{"bouncer with trust", store.KindBouncer, &bouncerTrust, -1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newEnv(t)
			c := e.enrollPending("z1", tc.kind)
			_, err := e.m.ApproveClient(e.ctx, operator(), "z1", c.id, nil, tc.trust)
			if tc.want == -1 {
				if !errors.Is(err, ErrInvalid) {
					t.Fatalf("approve: %v, want ErrInvalid", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			cl, err := e.m.Client(e.ctx, "z1", c.id)
			if err != nil {
				t.Fatal(err)
			}
			want := tc.want
			if want == -2 {
				want = testPolicy(t).Trust.InitialTrust
			}
			if cl.Trust != want {
				t.Fatalf("trust = %v, want %v", cl.Trust, want)
			}
		})
	}
}

// Wide allowlist entries need an admin and a reason; the reason and the actor are in the audit event.
func TestWideAllowlistNeedsAdminAndReason(t *testing.T) {
	e := newEnv(t)
	wide := []string{"93.184.0.0/20"}
	if _, err := e.m.SetAllowlist(e.ctx, admin(), "z1", wide, ""); !errors.Is(err, ErrInvalid) {
		t.Fatalf("admin without reason: %v, want ErrInvalid", err)
	}
	if _, err := e.m.SetAllowlist(e.ctx, operator(), "z1", wide, "reason"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator with reason: %v, want ErrForbidden", err)
	}
	actor := Actor{Name: "alice", Role: store.RoleAdmin, Auth: "session", Source: "192.0.2.1"}
	if _, err := e.m.SetAllowlist(e.ctx, actor, "z1", wide, "partner network"); err != nil {
		t.Fatalf("admin with reason: %v", err)
	}
	evs, err := e.m.st.AuditEvents(e.ctx, store.AuditFilter{Action: "allowlist.set"}, 10, 0)
	if err != nil || len(evs) == 0 {
		t.Fatalf("audit: %v %d", err, len(evs))
	}
	var d map[string]any
	if err := json.Unmarshal(evs[0].Details, &d); err != nil {
		t.Fatal(err)
	}
	if d["reason"] != "partner network" || d["actor_role"] != "admin" || d["auth"] != "session" ||
		d["source"] != "192.0.2.1" {
		t.Fatalf("audit details = %v", d)
	}
}

// The allowlists stored before are loaded by New, so every way of building a master sees them.
func TestNewLoadsStoredAllowlists(t *testing.T) {
	e := newEnv(t)
	if _, err := e.m.SetAllowlist(e.ctx, admin(), "z1", []string{"93.184.100.0/24"}, ""); err != nil {
		t.Fatal(err)
	}
	m2, err := New(Options{Config: e.m.cfg, Store: e.m.st, Keys: e.keys, CA: e.ca, Clock: e.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	if got := m2.Allowlist("z1"); len(got) != 1 {
		t.Fatalf("allowlist after New = %v", got)
	}
}

// A renewal retried with the previous certificate after a lost response is not rate limited; the delivered
// certificate is.
func TestRenewalRetryWithPreviousCertificateIsNotRateLimited(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	csr, _ := pki.NewCSR(c.key)
	body, _ := json.Marshal(wire.RenewRequest{CSR: csr})
	lost := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathRenew, body)
	if lost.StatusCode != http.StatusOK {
		t.Fatalf("first renewal: %d", lost.StatusCode)
	}
	retry := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathRenew, body)
	if retry.StatusCode != http.StatusOK {
		t.Fatalf("retry with previous certificate: %d, want 200", retry.StatusCode)
	}
	var resp wire.CertResponse
	if err := json.NewDecoder(retry.Body).Decode(&resp); err != nil || len(resp.Cert) == 0 {
		t.Fatalf("retry response: %v", err)
	}
	delivered := &cred{id: c.id, key: c.key, cert: resp.Cert}
	if r := e.post(e.tlsClient(delivered, e.clientPort), e.clientPort, wire.PathRenew, body); r.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("renewal with delivered certificate: %d, want 429", r.StatusCode)
	}
}

// Suspended and pending clients cannot renew, even with a valid certificate.
func TestSuspendedAndPendingClientsCannotRenew(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	csr, _ := pki.NewCSR(c.key)
	body, _ := json.Marshal(wire.RenewRequest{CSR: csr})
	if err := e.m.SuspendClient(e.ctx, operator(), "z1", c.id); err != nil {
		t.Fatal(err)
	}
	if r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathRenew, body); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("suspended client renewed: %d", r.StatusCode)
	}
	p := e.enrollPending("z1", store.KindClient)
	pcsr, _ := pki.NewCSR(p.key)
	pbody, _ := json.Marshal(wire.RenewRequest{CSR: pcsr})
	if r := e.post(e.tlsClient(p, e.clientPort), e.clientPort, wire.PathRenew, pbody); r.StatusCode != http.StatusUnauthorized {
		t.Fatalf("pending client renewed: %d", r.StatusCode)
	}
}

// Refused enrollments of one address are limited per address, not per token.
func TestEnrollRateLimitPerAddress(t *testing.T) {
	e := newEnv(t)
	limit := e.m.cfg.Limits.EnrollBurst
	for i := 0; i < limit; i++ {
		if got := enrollStatus(t, e, "swbe1.bad"); got != http.StatusBadRequest {
			t.Fatalf("attempt %d: %d", i, got)
		}
	}
	if got := enrollStatus(t, e, "swbe1.bad"); got != http.StatusTooManyRequests {
		t.Fatalf("over the burst: %d, want 429", got)
	}
}

func TestDecisionCapKeepsAllowsAndHighestBlocks(t *testing.T) {
	mk := func(id string, action wire.Action, score float64) wire.Decision {
		return wire.Decision{ID: id, Action: action, Score: score}
	}
	ids := func(ds []wire.Decision) string {
		var s []string
		for _, d := range ds {
			s = append(s, d.ID)
		}
		return strings.Join(s, ",")
	}
	ds := []wire.Decision{mk("b1", wire.Block, 0.2), mk("a1", wire.Allow, 0), mk("b2", wire.Block, 0.9), mk("b3", wire.Block, 0.5)}
	tests := []struct {
		name      string
		limit     int
		want      string
		wantDrops int
	}{
		{"under the limit", 4, "b1,a1,b2,b3", 0},
		{"lowest block dropped", 3, "a1,b2,b3", 1},
		{"only the highest block", 2, "a1,b2", 2},
		{"allows are never dropped", 0, "a1", 3},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, dropped := capDecisions(ds, tt.limit)
			if ids(got) != tt.want || dropped != tt.wantDrops {
				t.Fatalf("got %s (dropped %d), want %s (dropped %d)", ids(got), dropped, tt.want, tt.wantDrops)
			}
		})
	}
}

// Statistics: client counts, decision counts, top targets for operators only, and signals of the last 24 hours.
func TestStatsCountsSignalsOfTheLastDay(t *testing.T) {
	e := newEnv(t)
	now := e.m.Now()
	e.m.countStat(now, "zone", "z1", "c1", "signals_accepted", "ssh", 2)
	e.m.countStat(now, "zone", "z1", "c2", "signals_accepted", "http", 1)
	e.m.countStat(now-(25*time.Hour).Milliseconds(), "zone", "z1", "old", "signals_accepted", "ssh", 1)
	if _, err := e.m.ManualBlock(e.ctx, operator(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "test",
		time.Hour, false); err != nil {
		t.Fatal(err)
	}
	st, err := e.m.Stats(e.ctx, operator(), "z1")
	if err != nil {
		t.Fatal(err)
	}
	if st.Decisions.Block != 1 || st.Decisions.Total != 1 || len(st.TopTargets) != 1 {
		t.Fatalf("decisions %+v top %v", st.Decisions, st.TopTargets)
	}
	if st.SignalsTotal != 3 || len(st.Signals) != 2 {
		t.Fatalf("signals %v total %d", st.Signals, st.SignalsTotal)
	}
	view, err := e.m.Stats(e.ctx, Actor{Name: "v", Role: store.RoleViewer}, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(view.TopTargets) != 0 || view.SignalsTotal != 3 {
		t.Fatalf("viewer view: top %v total %d", view.TopTargets, view.SignalsTotal)
	}
}

// The address state shows a changed address that waits for confirmation, and the blocks that cover it.
func TestClientAddressesShowPendingAddressAndCoveringBlocks(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	// The block comes first: a client address seen later would be cut out of it (protected addresses).
	if _, err := e.m.ManualBlock(e.ctx, operator(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "test",
		time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, "93.184.216.9"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ClientAddresses(e.ctx, Actor{Name: "v", Role: store.RoleViewer}, "z1"); !errors.Is(err, ErrForbidden) {
		t.Fatalf("viewer: %v", err)
	}
	as, err := e.m.ClientAddresses(e.ctx, operator(), "z1")
	if err != nil {
		t.Fatal(err)
	}
	if len(as) != 1 || !as[0].Pending || as[0].CoveringBlocks != 1 || as[0].LastAddr != "93.184.216.9" {
		t.Fatalf("addresses = %+v", as)
	}
}

// The stream slots end the oldest stream of a client above its limit and refuse streams above the total.
func TestStreamSlotsLimits(t *testing.T) {
	e := newEnv(t)
	e.m.cfg.MaxStreamsPerClient, e.m.cfg.MaxStreamsTotal = 2, 3
	ctxs := make([]context.Context, 4)
	cancels := make([]context.CancelFunc, 4)
	for i := range ctxs {
		ctxs[i], cancels[i] = context.WithCancel(e.ctx)
	}
	rel := make([]func(), 4)
	var ok bool
	for i := 0; i < 3; i++ {
		if rel[i], ok = e.m.openStream("z1/a", cancels[i]); !ok {
			t.Fatalf("stream %d refused", i)
		}
	}
	if ctxs[0].Err() == nil || ctxs[1].Err() != nil {
		t.Fatal("the oldest stream of the client must end, the others not")
	}
	if _, ok := e.m.openStream("z1/b", cancels[3]); ok {
		t.Fatal("stream above the total accepted")
	}
	rel[0]()
	rel[0]()
	if _, ok := e.m.openStream("z1/b", cancels[3]); !ok {
		t.Fatal("stream refused after a slot was released")
	}
}

// A handshake of a stalled connection holds its slot; a second handshake waits until the slot is free.
func TestHandshakeLimitRefusesSurplusAtOnce(t *testing.T) {
	e := newEnv(t)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hl := newHandshakeListener(ln, pki.EnrollServerConfig(e.m.server), 1)
	t.Cleanup(func() { _ = hl.Close() })
	accepted := make(chan net.Conn, 2)
	go func() {
		for {
			c, err := hl.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	// A raw connection that never sends a handshake takes the only slot.
	stalled, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = stalled.Close() })
	cfg := pki.EnrollClientConfig(pki.Fingerprint(e.ca.DER()), "localhost")
	// Surplus connections are closed at once, so the second handshake fails without waiting.
	start := time.Now()
	if c, err := tls.Dial("tcp", ln.Addr().String(), cfg); err == nil {
		_ = c.Close()
		t.Fatal("second handshake succeeded while the only slot was taken")
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("surplus connection waited %v before it was refused", d)
	}
	// Once the slot is free, a handshake goes through.
	_ = stalled.Close()
	deadline := time.Now().Add(5 * time.Second)
	for {
		c, err := tls.Dial("tcp", ln.Addr().String(), cfg)
		if err == nil {
			_ = c.Close()
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("handshake after the slot was freed: %v", err)
		}
		time.Sleep(50 * time.Millisecond)
	}
	<-accepted
}

// A failed adjustment raises its alarm at most once a day while it lasts.
func TestFailedAdjustmentAlarmRepeatsDaily(t *testing.T) {
	e := newEnv(t)
	e.m.recordRetry("z1")
	e.clock.Add(time.Hour)
	e.m.recordRetry("z1")
	if n := e.auditCount(t, "alarm.adjustment_failed"); n != 1 {
		t.Fatalf("alarms after one hour: %d, want 1", n)
	}
	e.clock.Add(24 * time.Hour)
	e.m.recordRetry("z1")
	if n := e.auditCount(t, "alarm.adjustment_failed"); n != 2 {
		t.Fatalf("alarms after a day: %d, want 2", n)
	}
}
