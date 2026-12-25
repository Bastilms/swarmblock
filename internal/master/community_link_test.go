package master

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// linkFixture is an access master ("m1") with community "c1" and a small master ("m2") that joins it. The small master
// has a zone with the default single-vote policy and a zone whose community messages count as quorum.
type linkFixture struct {
	t         *testing.T
	access    *env
	acc       *Access
	community *sign.KeyPair
	small     *env
	smallKeys pki.KeyStore
	smallDir  string
	cancel    context.CancelFunc // stops RunPeers of the small master
}

func newLinkFixture(t *testing.T, run bool) *linkFixture {
	return newLinkFixtureAt(t, run, "localhost")
}

// newLinkFixtureAt is newLinkFixture with the client endpoint of the access master on host.
func newLinkFixtureAt(t *testing.T, run bool, host string) *linkFixture {
	t.Helper()
	a := newEnvID(t, "m1")
	community, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(keyFile, community.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	aks, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	enroll, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	enrollPort := enroll.Addr().(*net.TCPAddr).Port
	acc, err := a.m.StartAccess(a.ctx, aks, AccessConfig{Enabled: true, Endpoint: fmt.Sprintf("localhost:%d", enrollPort),
		ClientEndpoint: host + ":" + a.clientPort, CommunityID: "c1", CommunityKeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = a.m.ServeEnroll(a.ctx, enroll) }()

	s := newEnvID(t, "m2")
	f := &linkFixture{t: t, access: a, acc: acc, community: community, small: s}
	f.smallDir = s.cfg.DataDir
	f.smallKeys, err = pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.StartCommunity(s.ctx, f.smallKeys); err != nil {
		t.Fatal(err)
	}
	quorum := scoring.DefaultPolicy()
	quorum.Peer.CommunityCountsAsQuorum = true
	quorum.Peer.TPeer = 0.5 // the trust that a join gives the community master
	if err := s.m.CreateZone(s.ctx, admin(), "zq", quorum); err != nil {
		t.Fatal(err)
	}
	if run {
		ctx, cancel := context.WithCancel(s.ctx)
		f.cancel = cancel
		go s.m.RunPeers(ctx)
	}
	return f
}

// token issues an enrollment token of a new account of the access master.
func (f *linkFixture) token(login string) string {
	f.t.Helper()
	acct, err := f.acc.Service.CreateAccount(f.access.ctx, accessAdmin, login, false)
	if err != nil {
		f.t.Fatal(err)
	}
	tok, _, err := f.acc.Service.IssueToken(f.access.ctx, accessAdmin, acct.ID)
	if err != nil {
		f.t.Fatal(err)
	}
	return tok
}

// joinReq is a join with receive mode apply into zone zq and the zone list of the accept policy.
func joinReq(token string) CommunityJoin {
	return CommunityJoin{Token: token, SendEnabled: false, Receive: "apply", AcceptPolicy: `{"target_zones":["zq"],"scenarios":["ssh"]}`}
}

func waitUntil(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(d)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

// communityBlock is a block of the community master, signed by its key, as the access master forwards it.
func communityBlock(t *testing.T, kp *sign.KeyPair, id, target string, now int64) wire.PeerMessage {
	t.Helper()
	d := wire.Decision{ID: id, Target: netip.MustParsePrefix(target), Action: wire.Block, Source: wire.Local,
		Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"ssh"}, CreatedAtMs: now,
		ExpiresAtMs: now + time.Hour.Milliseconds(), Origin: "c1"}
	s, err := kp.Sign(sign.ContextDecision, d)
	if err != nil {
		t.Fatal(err)
	}
	return wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}
}

func newIDString(t *testing.T) string {
	t.Helper()
	id, err := newID()
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// TestCommunityJoinRelaysDecisionsAndRefusesForgery: a community block forwarded by the access master is adopted by the
// small master, a block with another signature is refused, and a revocation of the community removes the block.
func TestCommunityJoinRelaysDecisionsAndRefusesForgery(t *testing.T) {
	f := newLinkFixture(t, true)
	defer f.cancel()
	defer func() {
		if t.Failed() {
			t.Log(auditText(t, f.small))
		}
	}()
	ctx := f.small.ctx
	good := newIDString(t)
	forged := newIDString(t)
	stranger, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if err := f.acc.Service.Forward(f.access.ctx, communityBlock(t, f.community, good, "93.184.216.34/32", f.small.clock.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	if err := f.acc.Service.Forward(f.access.ctx, communityBlock(t, stranger, forged, "93.184.216.35/32", f.small.clock.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	token := f.token("alice@example.com")
	if _, err := f.small.m.JoinCommunity(ctx, admin(), joinReq(token)); err != nil {
		t.Fatalf("join: %v", err)
	}
	waitUntil(t, 10*time.Second, "the community block", func() bool {
		ds, err := f.small.m.st.ActiveByID(ctx, good)
		return err == nil && len(ds) > 0
	})
	if ds, _ := f.small.m.st.ActiveByID(ctx, forged); len(ds) > 0 {
		t.Fatal("block with a forged signature was adopted")
	}
	// The community's revocation comes in a later batch: the poll waits in between (see idleLink).
	rev := wire.Revocation{DecisionID: good, Origin: "c1", RevokedAtMs: f.small.clock.Now().UnixMilli(), Reason: "withdrawn"}
	sig, err := f.community.Sign(sign.ContextRevocation, rev)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.acc.Service.Forward(f.access.ctx, wire.PeerMessage{Revocation: &sig}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 45*time.Second, "the revocation", func() bool {
		ds, err := f.small.m.st.ActiveByID(ctx, good)
		return err == nil && len(ds) == 0
	})
	// The token and its value never reach the audit log.
	for _, action := range []string{"community.join_intended", "community.joined"} {
		n := f.small.auditCount(t, action)
		if n != 1 {
			t.Fatalf("%s: %d entries, want 1", action, n)
		}
	}
	if strings.Contains(auditText(t, f.small), token) {
		t.Fatal("the token appears in the audit log")
	}
}

// auditText is the audit log of the master as one string, for checks that a secret is absent.
func auditText(t *testing.T, e *env) string {
	t.Helper()
	evs, err := e.m.st.AuditEvents(e.ctx, store.AuditFilter{}, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	for _, ev := range evs {
		b.WriteString(ev.Action + " " + ev.Target + " " + string(ev.Details) + "\n")
	}
	return b.String()
}

// TestJoinRefusalsLeaveTheTokenUsable: every refusal before the redemption leaves the token usable, and the refusals are
// the right kinds.
func TestJoinRefusalsLeaveTheTokenUsable(t *testing.T) {
	f := newLinkFixture(t, false)
	ctx := f.small.ctx
	token := f.token("bob@example.org")
	bad := []struct {
		name string
		req  CommunityJoin
		want error
	}{
		{"receive mode", CommunityJoin{Token: token, Receive: "always"}, ErrInvalid},
		{"accept policy", CommunityJoin{Token: token, Receive: "apply", AcceptPolicy: `{"unknown":1}`}, ErrInvalid},
		{"token", CommunityJoin{Token: "swba1.garbage", Receive: "none"}, ErrInvalid},
	}
	for _, tc := range bad {
		if _, err := f.small.m.JoinCommunity(ctx, admin(), tc.req); !errors.Is(err, tc.want) {
			t.Fatalf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if _, err := f.small.m.JoinCommunity(ctx, operator(), joinReq(token)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator: %v, want ErrForbidden", err)
	}
	if _, err := f.access.m.JoinCommunity(f.access.ctx, admin(), joinReq(token)); !errors.Is(err, ErrConflict) {
		t.Fatalf("access master joins: %v, want ErrConflict", err)
	}
	// A peer that has the community's key exists: refused before the redemption.
	key := f.community.Public()
	if err := f.small.m.st.PutPeer(ctx, store.Peer{MasterID: "c9", CA: []byte("x"), PublicKey: key.Bytes(), KeyID: key.KeyID(),
		Receive: "none", TrustLevel: "observer", Role: "peer", RateLimits: []byte("{}"), AcceptPolicy: []byte("{}"),
		ForwardPolicy: []byte("{}"), EndpointSetMs: 1, AddedAtMs: 1}, store.AuditEvent{AtMs: 1, Actor: "t",
		Action: "peer.add", Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if _, err := f.small.m.JoinCommunity(ctx, admin(), joinReq(token)); !errors.Is(err, ErrConflict) {
		t.Fatalf("known key: %v, want ErrConflict", err)
	}
	if err := f.small.m.RemovePeer(ctx, admin(), "c9", true); err != nil {
		t.Fatal(err)
	}
	// The token is still usable: the join works now.
	if _, err := f.small.m.JoinCommunity(ctx, admin(), joinReq(token)); err != nil {
		t.Fatalf("join with the token of a refusal: %v", err)
	}
	if _, err := f.small.m.JoinCommunity(ctx, admin(), joinReq(f.token("carol@example.net"))); !errors.Is(err, ErrConflict) {
		t.Fatalf("second join: %v, want ErrConflict", err)
	}
}

// TestLinkSurvivesRestartAndRenews: the link is loaded after a restart with its key and certificate, and a renewal
// replaces the certificate with the same key; the new certificate is stored.
func TestLinkSurvivesRestartAndRenews(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("dan@example.com"))); err != nil {
		t.Fatal(err)
	}
	// Renewal waits ten minutes at the access master after the join: its clock moves on.
	f.acc.Service.SetClock(func() time.Time { return time.Now().Add(11 * time.Minute) })
	before, err := s.m.st.CommunityLink(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.Close(); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(s.ctx, filepath.Join(f.smallDir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	m2, err := New(Options{Config: s.cfg, Store: st, Keys: s.keys, CA: s.ca, Clock: s.clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	defer m2.Close()
	if err := m2.IssueServerCert(); err != nil {
		t.Fatal(err)
	}
	if err := m2.StartCommunity(s.ctx, f.smallKeys); err != nil {
		t.Fatalf("restart: %v", err)
	}
	if m2.linkCert(before.PeerID) == nil {
		t.Fatal("the link is not loaded after the restart")
	}
	// Certificate times have whole seconds, and a renewal must outlast the current certificate.
	time.Sleep(1100 * time.Millisecond)
	if err := m2.renewLinkOnce(s.ctx, before.PeerID); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	after, err := m2.st.CommunityLink(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(after.Cert, before.Cert) {
		t.Fatal("renewal kept the certificate")
	}
	if got := m2.linkCert(before.PeerID); got == nil || !bytes.Equal(got.Certificate[0], after.Cert) {
		t.Fatal("the new certificate is not used for the next connection")
	}
	// A message still passes the link after the restart.
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	go m2.RunPeers(ctx)
	id := newIDString(t)
	if err := f.acc.Service.Forward(f.access.ctx, communityBlock(t, f.community, id, "93.184.216.70/32", s.clock.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 60*time.Second, "the community block after the restart", func() bool {
		ds, err := m2.st.ActiveByID(s.ctx, id)
		return err == nil && len(ds) > 0
	})
}

// TestLeaveRemovesEverythingAndRejoinWorks: leave removes the peer, the link and the key, a second leave is not found,
// and a new join works. RemovePeer on the link peer removes the link as well.
func TestLeaveRemovesEverythingAndRejoinWorks(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	ctx := s.ctx
	joined, err := s.m.JoinCommunity(ctx, admin(), joinReq(f.token("erin@example.com")))
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.LeaveCommunity(ctx, admin()); err != nil {
		t.Fatalf("leave: %v", err)
	}
	if _, err := s.m.st.CommunityLink(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("link after leave: %v", err)
	}
	if s.m.isLink("c1") {
		t.Fatal("link still running after leave")
	}
	if _, err := s.m.st.Peer(ctx, "c1"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("community peer after leave: %v", err)
	}
	if seed, err := f.smallKeys.Load(ctx, linkKeyName); err != nil || len(seed) != 0 {
		t.Fatalf("link key after leave: %d bytes, %v", len(seed), err)
	}
	if err := s.m.LeaveCommunity(ctx, admin()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("second leave: %v, want ErrNotFound", err)
	}
	if n := s.auditCount(t, "community.left"); n != 1 {
		t.Fatalf("community.left entries: %d", n)
	}
	// The small master's key belongs to its account: a new join uses a new token of the same account.
	again, _, err := f.acc.Service.IssueToken(f.access.ctx, accessAdmin, joined.AccountID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.JoinCommunity(ctx, admin(), joinReq(again)); err != nil {
		t.Fatalf("rejoin: %v", err)
	}
	if err := s.m.RemovePeer(ctx, admin(), "c1", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.st.CommunityLink(ctx); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("RemovePeer left the link: %v", err)
	}
	if s.m.isLink("c1") {
		t.Fatal("RemovePeer left the link running")
	}
}

// TestLinkPeerFieldsAreFixedAndModesChange: the connection settings of the link cannot change, the modes can.
func TestLinkPeerFieldsAreFixedAndModesChange(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("fay@example.com"))); err != nil {
		t.Fatal(err)
	}
	other := "other.example:7443"
	name := "other.example"
	role := RolePeer
	for _, ch := range []PeerChange{{Endpoint: &other}, {ServerName: &name}, {Role: &role}} {
		if _, err := s.m.UpdatePeer(s.ctx, admin(), "c1", ch); !errors.Is(err, ErrConflict) {
			t.Fatalf("change %+v: %v, want ErrConflict", ch, err)
		}
	}
	observe := "observe"
	p, err := s.m.UpdatePeer(s.ctx, admin(), "c1", PeerChange{Receive: &observe})
	if err != nil || p.Receive != "observe" {
		t.Fatalf("receive mode: %+v, %v", p, err)
	}
}

// TestEmptyPollWaitsInsteadOfSpinning: an empty answer of the access master is followed by the pause, not by an
// immediate next poll.
func TestEmptyPollWaitsInsteadOfSpinning(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("gus@example.com"))); err != nil {
		t.Fatal(err)
	}
	p, err := s.m.st.Peer(s.ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(s.ctx, time.Second)
	defer cancel()
	start := time.Now()
	if err := s.m.pollStep(ctx, p, s.m.fed.resyncSeq(p.MasterID)); err != nil {
		t.Fatalf("poll: %v", err)
	}
	if waited := time.Since(start); waited < 900*time.Millisecond {
		t.Fatalf("empty poll returned after %v: the link polls in a loop", waited)
	}
}

// TestLinkSendsOnlyWhenEnabled: with send_enabled off nothing leaves the small master; switching it on sends the queued
// decisions, and the outbox cursor moves.
func TestLinkSendsOnlyWhenEnabled(t *testing.T) {
	f := newLinkFixture(t, true)
	defer f.cancel()
	s := f.small
	ctx := s.ctx
	if _, err := s.m.JoinCommunity(ctx, admin(), joinReq(f.token("hal@example.com"))); err != nil {
		t.Fatal(err)
	}
	joined, err := s.m.st.Peer(ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	id := newIDString(t)
	now := time.Now().UnixMilli()
	d := wire.Decision{ID: id, Target: netip.MustParsePrefix("203.0.113.9/32"), Action: wire.Block, Source: wire.Local,
		Shareable: true, Score: 5, Confidence: 1, Scenarios: []string{"ssh"}, CreatedAtMs: now,
		ExpiresAtMs: now + time.Hour.Milliseconds(), Origin: s.cfg.MasterID}
	if _, err := s.m.st.PutDecision(ctx, "z1", d, nil, nil); err != nil {
		t.Fatal(err)
	}
	time.Sleep(2 * time.Second)
	if p, _ := s.m.st.Peer(ctx, "c1"); p.OutCursor != joined.OutCursor {
		t.Fatalf("send disabled, but the outbox cursor moved from %d to %d", joined.OutCursor, p.OutCursor)
	}
	on := true
	if _, err := s.m.UpdatePeer(ctx, admin(), "c1", PeerChange{SendEnabled: &on}); err != nil {
		t.Fatal(err)
	}
	waitUntil(t, 10*time.Second, "the outbox cursor", func() bool {
		p, _ := s.m.st.Peer(ctx, "c1")
		return p.OutCursor > joined.OutCursor
	})
}

// linkStore wraps the store of a master: before runs ahead of PutCommunityLink, and when set, putErr replaces the write.
type linkStore struct {
	store.Store
	before func()
	putErr error
}

func (s linkStore) PutCommunityLink(ctx context.Context, p store.Peer, l store.CommunityLink, a store.AuditEvent) error {
	if s.before != nil {
		s.before()
	}
	if s.putErr != nil {
		return s.putErr
	}
	return s.Store.PutCommunityLink(ctx, p, l, a)
}

// cancelAfterDelete wraps the store of a master: after the peer row is deleted, the request context is cancelled.
type cancelAfterDelete struct {
	store.Store
	cancel context.CancelFunc
}

func (s cancelAfterDelete) DeletePeer(ctx context.Context, masterID string, a store.AuditEvent) error {
	err := s.Store.DeletePeer(ctx, masterID, a)
	s.cancel()
	return err
}

// ctxKeyStore refuses every write on a cancelled context, as a store that honours its context does.
type ctxKeyStore struct{ pki.KeyStore }

func (k ctxKeyStore) Store(ctx context.Context, name string, secret []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return k.KeyStore.Store(ctx, name, secret)
}

// The link is set before its rows are written, so a reconcile that sees the rows finds it running.
func TestJoinSetsLinkBeforeRows(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	inner := s.m.st
	var linkSet bool
	s.m.st = linkStore{Store: inner, before: func() { linkSet = s.m.isLink("c1") }}
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("ivy@example.com"))); err != nil {
		t.Fatal(err)
	}
	if !linkSet {
		t.Fatal("the link is not running when its rows are written")
	}
}

// A failed write leaves no link in memory and no key; a new join with a new token works.
func TestJoinFailedWriteLeavesNoLink(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	inner := s.m.st
	acct, err := f.acc.Service.CreateAccount(f.access.ctx, accessAdmin, "jan@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.acc.Service.IssueToken(f.access.ctx, accessAdmin, acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	s.m.st = linkStore{Store: inner, putErr: errors.New("disk full")}
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(tok)); err == nil {
		t.Fatal("join with a failed write succeeded")
	}
	if s.m.isLink("c1") || s.m.linkCert("c1") != nil {
		t.Fatal("link still running after a failed write")
	}
	if seed, err := f.smallKeys.Load(s.ctx, linkKeyName); err != nil || len(seed) != 0 {
		t.Fatalf("link key after a failed write: %d bytes, %v", len(seed), err)
	}
	s.m.st = inner
	again, _, err := f.acc.Service.IssueToken(f.access.ctx, accessAdmin, acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(again)); err != nil {
		t.Fatalf("join after a failed write: %v", err)
	}
}

// The access master cancels the request while it handles the redemption: the membership is still stored.
func TestJoinSurvivesCancelledRequest(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	token := f.token("june@example.com")
	f.acc.Service.SetClock(func() time.Time { cancel(); return time.Now() })
	if _, err := s.m.JoinCommunity(ctx, admin(), joinReq(token)); err != nil {
		t.Fatalf("join with a cancelled request: %v", err)
	}
	if _, err := s.m.st.CommunityLink(s.ctx); err != nil {
		t.Fatalf("link not stored: %v", err)
	}
	if !s.m.isLink("c1") {
		t.Fatal("link not running after the join")
	}
}

// The key is erased after the rows are deleted, even when the leave's request is cancelled meanwhile.
func TestLeaveErasesKeyAfterCancel(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("lou@example.com"))); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(s.ctx)
	defer cancel()
	s.m.st = cancelAfterDelete{Store: s.m.st, cancel: cancel}
	s.m.link.ks = ctxKeyStore{s.m.link.ks}
	if err := s.m.LeaveCommunity(ctx, admin()); err != nil {
		t.Fatalf("leave: %v", err)
	}
	if seed, err := f.smallKeys.Load(s.ctx, linkKeyName); err != nil || len(seed) != 0 {
		t.Fatalf("link key after a cancelled leave: %d bytes, %v", len(seed), err)
	}
}

// A literal client address of the access master is protected at once after the join, as for AddPeer.
func TestJoinProtectsLiteralClientAddress(t *testing.T) {
	f := newLinkFixtureAt(t, false, "91.198.174.44")
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("mia@example.com"))); err != nil {
		t.Fatal(err)
	}
	if reason, ok, err := s.m.Protection(s.ctx, "zq", netip.MustParsePrefix("91.198.174.44/32"), true); err != nil || !ok {
		t.Fatalf("client address of the link not protected at once: reason %q, ok %v, err %v", reason, ok, err)
	}
}

// By default a community block pulled over the link is one peer vote: the zone with the policy off does not adopt it,
// while the zone with community_counts_as_quorum adopts it in the same batch.
func TestCommunityBlockNotAdoptedAloneByDefault(t *testing.T) {
	f := newLinkFixture(t, true)
	defer f.cancel()
	s := f.small
	ctx := s.ctx
	if err := s.m.CreateZone(ctx, admin(), "zd", scoring.DefaultPolicy()); err != nil {
		t.Fatal(err)
	}
	req := CommunityJoin{Token: f.token("nia@example.com"), Receive: "apply",
		AcceptPolicy: `{"target_zones":["zq","zd"],"scenarios":["ssh"]}`}
	if _, err := s.m.JoinCommunity(ctx, admin(), req); err != nil {
		t.Fatal(err)
	}
	const target = "93.184.216.60/32"
	id := newIDString(t)
	if err := f.acc.Service.Forward(f.access.ctx, communityBlock(t, f.community, id, target, s.clock.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	has := func(zone string) bool {
		bs, err := s.m.activeBlocks(ctx, zone)
		if err != nil {
			t.Fatal(err)
		}
		for _, b := range bs {
			if b.Target == netip.MustParsePrefix(target) {
				return true
			}
		}
		return false
	}
	waitUntil(t, 45*time.Second, "the block in the zone that counts alone", func() bool { return has("zq") })
	if has("zd") {
		t.Fatal("community block adopted alone without community_counts_as_quorum")
	}
}
