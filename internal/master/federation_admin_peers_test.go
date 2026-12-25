package master

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// pollFrom sends an empty batch to the listener of to with the client of node n, as n would; it returns the error.
func pollFrom(t *testing.T, n *fedNode, to *fedNode) error {
	t.Helper()
	row, err := n.m.st.Peer(context.Background(), to.cfg.MasterID)
	if err != nil {
		t.Fatal(err)
	}
	client, err := n.m.peerClient(row)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return peer.Post(ctx, client, to.addr, wire.PeerBatch{})
}

// A master that is not a peer, and an imposter that claims a peer's ID with its own CA, are refused by the
// listener. The imposter fails the same way as the unknown master, while the real peer gets through.
func TestUnknownMasterAndImposterAreRefused(t *testing.T) {
	a, b := pair(t)
	// alpha's own sender may have a batch running; beta then answers 429 (one batch per peer at a time).
	fedWait(t, "beta to accept a batch of the real peer", func() bool {
		err := pollFrom(t, a, b)
		if err != nil && !strings.Contains(err.Error(), "429") {
			t.Fatalf("the real peer is refused: %v", err)
		}
		return err == nil
	})

	stranger := newFedNode(t, "gamma", false)
	stranger.peer(b, "none", "{}")
	if err := pollFrom(t, stranger, b); err == nil {
		t.Fatal("unknown master got through")
	}

	imposter := newFedNode(t, "alpha", false)
	imposter.peer(b, "none", "{}")
	if err := pollFrom(t, imposter, b); err == nil {
		t.Fatal("imposter with a foreign CA got through")
	}
}

// A removed peer's key is revoked: it cannot be imported again. With keep_key the key stays usable and the peer
// can be imported again.
func TestRemovedKeyStaysRevokedUntilKeepKeyReimport(t *testing.T) {
	ctx := context.Background()
	for _, keep := range []bool{false, true} {
		a, b := pair(t)
		offer := a.offer()
		_, prints, err := PreviewPeerOffer(offer)
		if err != nil {
			t.Fatal(err)
		}
		if err := b.m.RemovePeer(ctx, admin(), "alpha", keep); err != nil {
			t.Fatal(err)
		}
		_, err = b.m.AddPeer(ctx, admin(), offer, prints, PeerSpec{Receive: "apply", SendEnabled: true})
		if keep && err != nil {
			t.Fatalf("keep_key: reimport refused: %v", err)
		}
		if !keep && !errors.Is(err, ErrConflict) {
			t.Fatalf("revoked key: reimport got %v, want ErrConflict", err)
		}
	}
}

// A disabled peer is cut off: its decisions are withdrawn and nothing it sends gets through. When it is enabled
// again, what it sends from then on is adopted, and the decisions withdrawn at the cut-off come back in a full
// resync that the peer runs on its own (see TestDisabledPeerGetsDecisionsBackFromBothSides).
func TestDisabledPeerIsCutOffAndBackAgain(t *testing.T) {
	ctx := context.Background()
	a, b := pair(t)
	before := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(before) })

	off := false
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if b.active(before) {
		t.Fatal("decision of a disabled peer is still active")
	}
	during := a.share("91.198.174.8/32")
	time.Sleep(time.Second)
	if b.active(during) {
		t.Fatal("a disabled peer got a decision through")
	}

	on := true
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &on}); err != nil {
		t.Fatal(err)
	}
	fedWait(t, "beta adopts the decision sent after the cut-off", func() bool { return b.active(during) })
	fedWaitBack(t, "beta gets the withdrawn decision back", func() bool { return b.active(before) })
}

// Disabling, leaving the apply mode and removal withdraw the decisions adopted from the peer.
func TestLeavingApplyDisablingAndRemovalWithdraw(t *testing.T) {
	ctx := context.Background()
	off := false
	observe := "observe"
	cases := []struct {
		name   string
		change func(b *fedNode) error
	}{
		{"disable", func(b *fedNode) error {
			_, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &off})
			return err
		}},
		{"leave apply", func(b *fedNode) error {
			_, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Receive: &observe})
			return err
		}},
		{"remove", func(b *fedNode) error { return b.m.RemovePeer(ctx, admin(), "alpha", false) }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			a, b := pair(t)
			id := a.share("91.198.174.7/32")
			fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
			if err := c.change(b); err != nil {
				t.Fatal(err)
			}
			if b.active(id) {
				t.Fatalf("%s left the adopted decision active", c.name)
			}
		})
	}
}

// failFirstWithdraw is a store whose first withdrawal of a peer decision fails, as a store error does in the
// middle of a change.
type failFirstWithdraw struct {
	store.Store
	failed bool
}

func (s *failFirstWithdraw) WithdrawPeerDecision(ctx context.Context, zone, id string, forward, relayed bool,
	nowMs int64, audit store.AuditEvent) (bool, error) {
	if !s.failed {
		s.failed = true
		return false, errors.New("injected store error")
	}
	return s.Store.WithdrawPeerDecision(ctx, zone, id, forward, relayed, nowMs, audit)
}

// After a failed first attempt, a retry of the same change withdraws everything and applies the change. The
// peer is not changed by the failed attempt.
func TestWithdrawAfterFailedFirstAttemptIsRepeated(t *testing.T) {
	ctx := context.Background()
	off := false
	a, b := pair(t)
	id := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
	b.stop()
	// A handler of the stopped listener may still read b.m, so the store is replaced in a freshly opened master.
	if err := b.m.Close(); err != nil {
		t.Fatal(err)
	}
	b.open()

	real := b.m.st
	b.m.st = &failFirstWithdraw{Store: real}
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &off}); err == nil {
		t.Fatal("first attempt succeeded")
	}
	p, err := real.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if !p.Enabled || !b.active(id) {
		t.Fatal("a failed attempt changed the peer or withdrew the decision")
	}

	b.m.st = real
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{Enabled: &off}); err != nil {
		t.Fatal(err)
	}
	if b.active(id) {
		t.Fatal("retry left the decision active")
	}
	p, err = real.Peer(ctx, "alpha")
	if err != nil || p.Enabled {
		t.Fatalf("retry did not disable the peer: %v, enabled %v", err, p.Enabled)
	}
}

// Removal after a failed first attempt is repeated the same way, and the peer row goes last.
func TestRemovalAfterFailedFirstAttemptIsRepeated(t *testing.T) {
	ctx := context.Background()
	a, b := pair(t)
	id := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
	b.stop()
	// A handler of the stopped listener may still read b.m, so the store is replaced in a freshly opened master.
	if err := b.m.Close(); err != nil {
		t.Fatal(err)
	}
	b.open()

	real := b.m.st
	b.m.st = &failFirstWithdraw{Store: real}
	if err := b.m.RemovePeer(ctx, admin(), "alpha", false); err == nil {
		t.Fatal("first attempt succeeded")
	}
	if _, err := real.Peer(ctx, "alpha"); err != nil {
		t.Fatalf("failed removal deleted the peer: %v", err)
	}
	b.m.st = real
	if err := b.m.RemovePeer(ctx, admin(), "alpha", false); err != nil {
		t.Fatal(err)
	}
	if b.active(id) {
		t.Fatal("retried removal left the decision active")
	}
}

// WithdrawPeer withdraws the decisions of the peer, returns their number and keeps the peer.
func TestWithdrawPeerKeepsThePeer(t *testing.T) {
	ctx := context.Background()
	a, b := pair(t)
	id := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
	n, err := b.m.WithdrawPeer(ctx, admin(), "alpha")
	if err != nil || n != 1 {
		t.Fatalf("withdraw: %d, %v; want 1", n, err)
	}
	if b.active(id) {
		t.Fatal("decision still active after withdraw")
	}
	if _, err := b.m.st.Peer(ctx, "alpha"); err != nil {
		t.Fatalf("withdraw removed the peer: %v", err)
	}
}

// The view of a peer holds counts, rejections and fingerprints, and no key material.
func TestPeerViewHoldsCountsAndNoKeys(t *testing.T) {
	ctx := context.Background()
	a, b := pair(t)
	id := a.share("91.198.174.7/32")
	fedWait(t, "beta holds the decision", func() bool { return b.active(id) })
	b.m.fed.reject("alpha", string(peer.ReasonMalformed))

	v, err := b.m.PeerInfo(ctx, admin(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	if v.ActiveApplied != 1 || v.DecisionResult[string(peer.ReasonMalformed)] != 1 || !v.Connected {
		t.Fatalf("view: applied %d, rejected %v, connected %v", v.ActiveApplied, v.DecisionResult, v.Connected)
	}
	all, err := b.m.Peers(ctx, admin())
	if err != nil || len(all) != 1 {
		t.Fatalf("peers: %d, %v", len(all), err)
	}
	raw, err := json.Marshal(all)
	if err != nil {
		t.Fatal(err)
	}
	p, err := b.m.st.Peer(ctx, "alpha")
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{base64.StdEncoding.EncodeToString(p.CA), base64.StdEncoding.EncodeToString(p.PublicKey),
		"public_key", `"ca":`} {
		if strings.Contains(string(raw), secret) {
			t.Fatalf("view contains key material %q", secret[:min(len(secret), 16)])
		}
	}
	if !strings.Contains(string(raw), v.CAFingerprint) {
		t.Fatal("view has no CA fingerprint")
	}
}

// Role and canary are stored; canary is only for downstream submasters.
func TestRoleAndCanaryRules(t *testing.T) {
	ctx := context.Background()
	a := newFedNode(t, "alpha", false)
	b := newFedNode(t, "beta", false)
	raw := b.offer()
	_, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name string
		spec PeerSpec
		ok   bool
	}{
		{"peer role", PeerSpec{Role: RolePeer}, true},
		{"downstream canary", PeerSpec{Role: RoleDownstreamSubmaster, Canary: true}, true},
		{"canary on a peer", PeerSpec{Role: RolePeer, Canary: true}, false},
		{"unknown role", PeerSpec{Role: "boss"}, false},
	}
	for _, c := range cases {
		_, err := a.m.AddPeer(ctx, admin(), raw, prints, c.spec)
		if c.ok && err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if !c.ok && !errors.Is(err, ErrInvalid) {
			t.Fatalf("%s: got %v, want ErrInvalid", c.name, err)
		}
		if c.ok {
			if err := a.m.RemovePeer(ctx, admin(), "beta", true); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestRateLimitsParseWithDefaults(t *testing.T) {
	def := defaultRateLimits()
	cases := []struct {
		name string
		text string
		want RateLimits
		ok   bool
	}{
		{"empty takes the defaults", "", def, true},
		{"one field, rest default", `{"messages_per_minute":30}`,
			RateLimits{MessagesPerMinute: 30, MessageBurst: def.MessageBurst, VerifyPerMinute: def.VerifyPerMinute,
				VerifyBurst: def.VerifyBurst}, true},
		{"negative is refused", `{"message_burst":-1}`, RateLimits{}, false},
		{"above the maximum is refused", `{"verify_burst":2000000}`, RateLimits{}, false},
		{"unknown field is refused", `{"requests":5}`, RateLimits{}, false},
	}
	for _, c := range cases {
		got, err := parseRateLimits(c.text)
		if c.ok != (err == nil) {
			t.Fatalf("%s: err %v", c.name, err)
		}
		if c.ok && got != c.want {
			t.Fatalf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

// Per-peer limits set the limiters of that peer only.
func TestRateLimitsApplyPerPeer(t *testing.T) {
	ctx := context.Background()
	_, b := pair(t)
	low := `{"messages_per_minute":6,"message_burst":1}`
	if _, err := b.m.UpdatePeer(ctx, admin(), "alpha", PeerChange{RateLimits: &low}); err != nil {
		t.Fatal(err)
	}
	msgs, _ := b.m.fed.peerLimiters("alpha")
	if msgs.Burst() != 1 {
		t.Fatalf("alpha's burst %d, want 1", msgs.Burst())
	}
	other, _ := b.m.fed.peerLimiters("gamma")
	if other.Burst() != peerMessageBurst {
		t.Fatalf("gamma's burst %d, want the default %d", other.Burst(), peerMessageBurst)
	}
}
