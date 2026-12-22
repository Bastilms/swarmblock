package peer

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

func mustKey(t *testing.T) *sign.KeyPair {
	t.Helper()
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func mustCA(t *testing.T, master string) *pki.CA {
	t.Helper()
	ca, err := pki.NewCA(master)
	if err != nil {
		t.Fatal(err)
	}
	return ca
}

func TestOfferRoundTripAndTamper(t *testing.T) {
	kp := mustKey(t)
	ca := mustCA(t, "alpha")
	s, err := SignOffer(kp, ca.DER(), Offer{Master: "alpha", Operator: "op-a", Endpoint: "127.0.0.1:8445", ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(s)
	o, err := ParseOffer(raw)
	if err != nil {
		t.Fatalf("valid offer refused: %v", err)
	}
	if o.Master != "alpha" || o.Prints().KeyID != kp.Public().KeyID() {
		t.Fatalf("offer = %+v", o)
	}
	// Changing the endpoint in the payload breaks the signature.
	s.Payload = bytes.Replace(s.Payload, []byte("127.0.0.1:8445"), []byte("203.0.113.1:8445"), 1)
	tampered, _ := json.Marshal(s)
	if _, err := ParseOffer(tampered); err == nil {
		t.Fatal("tampered offer accepted")
	}
	// A payload that names another key than the one that signed it is refused.
	other := mustKey(t)
	s2, err := SignOffer(other, ca.DER(), Offer{Master: "alpha", ServerName: "localhost"})
	if err != nil {
		t.Fatal(err)
	}
	s2.KeyID = kp.Public().KeyID()
	raw2, _ := json.Marshal(s2)
	if _, err := ParseOffer(raw2); err == nil {
		t.Fatal("offer with a foreign key ID accepted")
	}
}

func TestPoliciesAreStrict(t *testing.T) {
	for _, bad := range []string{`{"bogus":1}`, `{"min_score":-1}`, `{"min_trust_level":"god"}`,
		`{"target_zones":["Bad Zone"]}`, `{"scenarios":[""]}`, `[]`, `{} {}`} {
		if _, err := ParseAccept(bad); err == nil {
			t.Errorf("accept policy %s accepted", bad)
		}
		if _, err := ParseForward(bad); err == nil {
			t.Errorf("forward policy %s accepted", bad)
		}
	}
	p, err := ParseAccept(`{"scenarios":["a"],"target_zones":["z1"],"min_trust_level":"trusted"}`)
	if err != nil || !p.AllowsDecision([]string{"a"}) || p.AllowsDecision([]string{"a", "b"}) {
		t.Fatalf("valid accept policy: %+v, %v", p, err)
	}
	if p.AllowsDecision(nil) {
		t.Fatal("manual decision allowed without the manual pseudo-scenario")
	}
	f, err := ParseForward("")
	if err != nil || !f.OnlyLocal {
		t.Fatalf("default forward policy = %+v, %v; want own decisions only", f, err)
	}
	if f.Permits(0, []string{"x"}) != true {
		t.Fatal("default forward policy refused a decision")
	}
}

func TestForwardPermitsScenarioAndScore(t *testing.T) {
	f, err := ParseForward(`{"min_score":2,"scenarios":["a","manual"]}`)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		score float64
		scen  []string
		want  bool
	}{
		{1, []string{"a"}, false},
		{2, []string{"a"}, true},
		{2, []string{"b"}, false},
		{2, nil, true},
	}
	for _, c := range cases {
		if got := f.Permits(c.score, c.scen); got != c.want {
			t.Errorf("Permits(%g, %v) = %v, want %v", c.score, c.scen, got, c.want)
		}
	}
}

func TestVerifyChainAcceptsRelayAndRefusesBrokenChains(t *testing.T) {
	alpha, beta := mustKey(t), mustKey(t)
	origin := wire.Decision{ID: "00112233445566778899aabbccddeeff", Target: prefix("203.0.113.7/32"),
		Action: wire.Block, Source: wire.Local, Score: 3, Scenarios: []string{"a"}, CreatedAtMs: 1, ExpiresAtMs: 2,
		Origin: "alpha"}
	os, err := alpha.Sign(sign.ContextDecision, origin)
	if err != nil {
		t.Fatal(err)
	}
	pins := Pins{
		alpha.Public().KeyID(): {Master: "alpha", Key: alpha.Public()},
		beta.Public().KeyID():  {Master: "beta", Key: beta.Public()},
	}
	rd := wire.RelayedDecision{Origin: os}
	h, err := SignHop(beta, os.Payload, "beta")
	if err != nil {
		t.Fatal(err)
	}
	rd.Hops = []wire.Signed{h}
	ok := func() bool { return true }

	d, chain, err := VerifyChain(pins, rd, "beta", ok)
	if err != nil || d.Origin != "alpha" || len(chain) != 2 || chain[0] != "alpha" || chain[1] != "beta" {
		t.Fatalf("valid relay: %v, chain %v, %v", d.Origin, chain, err)
	}
	if _, _, err := VerifyChain(pins, rd, "gamma", ok); !isReason(err, ReasonMalformed) {
		t.Errorf("relay delivered by another master: %v", err)
	}
	if _, _, err := VerifyChain(pins, rd, "beta", func() bool { return false }); !errors.Is(err, ErrBudget) {
		t.Errorf("exhausted budget: %v", err)
	}
	long := rd
	long.Hops = []wire.Signed{h, h, h, h, h}
	if _, _, err := VerifyChain(pins, long, "beta", ok); !isReason(err, ReasonHopLimit) {
		t.Errorf("five hops: %v", err)
	}
	unknown := rd
	unknown.Origin.KeyID = "ff"
	if _, _, err := VerifyChain(pins, unknown, "beta", ok); !isReason(err, ReasonUnknownOrigin) {
		t.Errorf("unknown origin key: %v", err)
	}
	// A hop that does not follow the payload it claims to bind.
	badLink, err := SignHop(beta, []byte("other"), "beta")
	if err != nil {
		t.Fatal(err)
	}
	broken := rd
	broken.Hops = []wire.Signed{badLink}
	if _, _, err := VerifyChain(pins, broken, "beta", ok); !isReason(err, ReasonMalformed) {
		t.Errorf("hop with wrong link: %v", err)
	}
	// A decision whose origin claim is another master, signed by alpha's key.
	forged := origin
	forged.Origin = "beta"
	fs, err := alpha.Sign(sign.ContextDecision, forged)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := VerifyChain(pins, wire.RelayedDecision{Origin: fs}, "alpha", ok); !isReason(err, ReasonKeyMismatch) {
		t.Errorf("origin claim of another master: %v", err)
	}
}

func isReason(err error, r Reason) bool {
	var rej *Rejected
	return errors.As(err, &rej) && rej.Reason == r
}

func TestSelfRelayAppendsOwnHop(t *testing.T) {
	alpha, beta, gamma := mustKey(t), mustKey(t), mustKey(t)
	os, err := alpha.Sign(sign.ContextDecision, wire.Decision{ID: "00112233445566778899aabbccddeeff", Origin: "alpha"})
	if err != nil {
		t.Fatal(err)
	}
	out, err := SelfRelay(beta, "beta", wire.RelayedDecision{Origin: os})
	if err != nil || len(out.Hops) != 1 {
		t.Fatalf("first relay: %d hops, %v", len(out.Hops), err)
	}
	pins := Pins{
		alpha.Public().KeyID(): {Master: "alpha", Key: alpha.Public()},
		beta.Public().KeyID():  {Master: "beta", Key: beta.Public()},
		gamma.Public().KeyID(): {Master: "gamma", Key: gamma.Public()},
	}
	out2, err := SelfRelay(gamma, "gamma", out)
	if err != nil {
		t.Fatal(err)
	}
	if _, chain, err := VerifyChain(pins, out2, "gamma", func() bool { return true }); err != nil ||
		!Chained(chain, "beta") || !Chained(chain, "alpha") {
		t.Fatalf("second relay chain %v, %v", chain, err)
	}
}

func TestAbuseCooldown(t *testing.T) {
	var a Abuse
	now := int64(1_000_000)
	for i := 0; i < AbuseThreshold-1; i++ {
		if a.Fault(now) {
			t.Fatalf("cooldown after %d faults", i+1)
		}
	}
	if !a.Fault(now) || !a.Cooling(now+1) {
		t.Fatal("no cooldown at the threshold")
	}
	if a.Cooling(now + AbuseCooldownMs) {
		t.Fatal("cooldown outlasts its time")
	}
}

func TestHandlerRefusesNonPeersAndAnswersRetry(t *testing.T) {
	ep := Endpoint{
		Peer: func(*http.Request) (string, error) { return "", errors.New("no certificate") },
		Outbox: func(_ context.Context, _ string, _ int64, _ string) (wire.PeerBatch, error) {
			return wire.PeerBatch{}, nil
		},
		Receive: func(context.Context, string, wire.PeerBatch) error { return nil },
	}
	srv := httptest.NewServer(Handler(ep))
	defer srv.Close()
	resp, err := http.Post(srv.URL+wire.PathPeer, "application/json", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("non-peer POST answered %s", resp.Status)
	}
	ep.Peer = func(*http.Request) (string, error) { return "alpha", nil }
	ep.Receive = func(context.Context, string, wire.PeerBatch) error { return ErrRetry }
	srv2 := httptest.NewServer(Handler(ep))
	defer srv2.Close()
	resp, err = http.Post(srv2.URL+wire.PathPeer, "application/json", strings.NewReader(`{"messages":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("retry answered %s, want 503", resp.Status)
	}
}

// CheckBody bounds both times before the receiver subtracts them: a negative creation time with a far expiry would
// overflow the TTL, and an expiry beyond the longest policy TTL is refused.
func TestCheckBodyBoundsTheTimes(t *testing.T) {
	const now = 1_800_000_000_000
	body := func(created, expires int64) wire.Decision {
		return wire.Decision{ID: "00112233445566778899aabbccddeeff", Target: prefix("91.198.174.0/24"),
			Action: wire.Block, Source: wire.Local, Shareable: true, Scenarios: []string{"ssh"},
			CreatedAtMs: created, ExpiresAtMs: expires, Origin: "alpha"}
	}
	cases := []struct {
		name string
		d    wire.Decision
		want Reason // empty: accepted
	}{
		{"negative creation with a far expiry", body(-5e18, math.MaxInt64-1), ReasonMalformed},
		{"zero creation", body(0, now+1000), ReasonMalformed},
		{"expiry beyond the longest TTL", body(now, now+maxPolicySecs*1000+1), ReasonTooLong},
		{"expiry at the longest TTL", body(now, now+maxPolicySecs*1000), ""},
	}
	for _, c := range cases {
		err := CheckBody(c.d, now, 0)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: refused: %v", c.name, err)
			}
			continue
		}
		if !isReason(err, c.want) {
			t.Errorf("%s: %v, want reason %s", c.name, err, c.want)
		}
	}
}
