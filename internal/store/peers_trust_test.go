package store

import (
	"context"
	"math"
	"testing"
)

// Trust moves by delta, stays within floor and ceiling, and a gain never lowers a trust above the ceiling.
func TestMoveTrustBounds(t *testing.T) {
	cases := []struct {
		name              string
		trust, delta      float64
		floor, ceil, want float64
	}{
		{"penalty", 0.5, -0.1, 0, 0.8, 0.4},
		{"penalty stops at floor", 0.05, -0.1, 0, 0.8, 0},
		{"gain", 0.5, 0.02, 0, 0.8, 0.52},
		{"gain stops at ceiling", 0.79, 0.02, 0, 0.8, 0.8},
		{"gain keeps a trust above ceiling", 1, 0.02, 0, 0.8, 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := moveTrust(tc.trust, tc.delta, tc.floor, tc.ceil); math.Abs(got-tc.want) > 1e-9 {
				t.Fatalf("moveTrust = %v, want %v", got, tc.want)
			}
		})
	}
}

// A confirmation counts once: the second one changes no trust and writes no audit event.
func TestConfirmPeerDecisionCountsOnce(t *testing.T) {
	ctx := context.Background()
	st := openPeerStore(t)
	p := testPeer("alpha")
	p.Trust = 0.5
	if err := st.PutPeer(ctx, p, AuditEvent{AtMs: 1, Actor: "t", Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	ev := AuditEvent{AtMs: 2, Actor: "t", Action: "peer.trust", Details: []byte("{}")}
	done, err := st.ConfirmPeerDecision(ctx, "zone1", peerDecisionID, []string{"alpha", "unknown"}, 0.02, 0.8, 2, ev)
	if err != nil || !done {
		t.Fatalf("first confirmation: %v, %v", done, err)
	}
	done, err = st.ConfirmPeerDecision(ctx, "zone1", peerDecisionID, []string{"alpha"}, 0.02, 0.8, 3, ev)
	if err != nil || done {
		t.Fatalf("second confirmation: %v, %v; want no change", done, err)
	}
	got, err := st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if math.Abs(got.Trust-0.52) > 1e-9 {
		t.Fatalf("trust after two confirmations = %v, want 0.52", got.Trust)
	}
}

// A penalty of an unknown peer changes nothing and reports that.
func TestAdjustPeerTrustUnknownPeer(t *testing.T) {
	st := openPeerStore(t)
	_, ok, err := st.AdjustPeerTrust(context.Background(), "nobody", -0.1, 0, 0.8,
		AuditEvent{AtMs: 1, Actor: "t", Action: "peer.trust", Details: []byte("{}")})
	if err != nil || ok {
		t.Fatalf("penalty of an unknown peer: ok=%v err=%v", ok, err)
	}
}
