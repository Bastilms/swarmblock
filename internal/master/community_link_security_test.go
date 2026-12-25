package master

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// fakeAccess records the resync query of every poll it answers.
type fakeAccess struct {
	mu      sync.Mutex
	resyncs []string
}

func (fa *fakeAccess) polls() []string {
	fa.mu.Lock()
	defer fa.mu.Unlock()
	return slices.Clone(fa.resyncs)
}

// serveFakeAccess serves the peer paths with the answers of answer on the TLS listener of the access master of f,
// which accepts the certificates of the access CA. It returns the endpoint and the record of the polls.
func serveFakeAccess(t *testing.T, f *linkFixture, answer func(after int64, resync string) wire.PeerBatch) (string, *fakeAccess) {
	t.Helper()
	fa := &fakeAccess{}
	caCert, err := x509.ParseCertificate(f.access.ca.DER())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	h := peer.Handler(peer.Endpoint{
		Peer: func(*http.Request) (string, error) { return "m1", nil },
		Outbox: func(_ context.Context, _ string, after int64, resync string) (wire.PeerBatch, error) {
			fa.mu.Lock()
			fa.resyncs = append(fa.resyncs, resync)
			fa.mu.Unlock()
			return answer(after, resync), nil
		},
		Receive: func(context.Context, string, wire.PeerBatch) error { return nil },
	})
	ctx, cancel := context.WithCancel(f.access.ctx)
	t.Cleanup(cancel)
	go func() { _ = f.access.m.serveTLS(ctx, ln, pki.StrictServerConfig(f.access.m.server, pool), h) }()
	return fmt.Sprintf("localhost:%d", ln.Addr().(*net.TCPAddr).Port), fa
}

// Point 1: a resync of the link is ignored, and the due flag of the link does not ask for one.
func TestLinkResyncIsIgnored(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("hal@example.com"))); err != nil {
		t.Fatal(err)
	}
	id := newIDString(t)
	if err := f.acc.Service.Forward(f.access.ctx, communityBlock(t, f.community, id, "93.184.216.70/32", s.clock.Now().UnixMilli())); err != nil {
		t.Fatal(err)
	}
	// The real access master delivers the block; the short answer pauses the link until the context ends.
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	p, err := s.m.st.Peer(s.ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.m.pollStep(ctx, p, s.m.fed.resyncSeq(p.MasterID)); err != nil {
		t.Fatalf("poll: %v", err)
	}
	if ds, err := s.m.st.ActiveByID(s.ctx, id); err != nil || len(ds) == 0 {
		t.Fatal("the community block is not adopted")
	}
	// The link is due for a resync, and the access master answers one that ends without messages.
	if err := s.m.st.SetPeerInResync(s.ctx, "c1", nil, true); err != nil {
		t.Fatal(err)
	}
	addr, fa := serveFakeAccess(t, f, func(after int64, _ string) wire.PeerBatch {
		return wire.PeerBatch{Next: after, Resync: &wire.Resync{Run: "x", End: true}}
	})
	p, err = s.m.st.Peer(s.ctx, "c1")
	if err != nil {
		t.Fatal(err)
	}
	p.Endpoint = addr
	ctx2, cancel2 := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel2()
	if err := s.m.pollStep(ctx2, p, s.m.fed.resyncSeq(p.MasterID)); err != nil {
		t.Fatalf("resync poll: %v", err)
	}
	if polls := fa.polls(); len(polls) != 1 || polls[0] != "" {
		t.Fatalf("resync queries %q, want one plain poll", polls)
	}
	if ds, err := s.m.st.ActiveByID(s.ctx, id); err != nil || len(ds) == 0 {
		t.Fatal("a resync of the link withdrew the community decision")
	}
}

// Point 3a: after an answer that is not full, the link waits before it polls again.
func TestLinkPollsPauseAfterShortAnswers(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("ian@example.com"))); err != nil {
		t.Fatal(err)
	}
	addr, fa := serveFakeAccess(t, f, func(after int64, _ string) wire.PeerBatch {
		return wire.PeerBatch{Next: after + 1}
	})
	ctx, cancel := context.WithTimeout(s.ctx, 2*time.Second)
	defer cancel()
	for ctx.Err() == nil {
		p, err := s.m.st.Peer(s.ctx, "c1")
		if err != nil {
			t.Fatal(err)
		}
		p.Endpoint = addr
		if err := s.m.pollStep(ctx, p, s.m.fed.resyncSeq(p.MasterID)); err != nil && ctx.Err() == nil {
			t.Fatalf("poll: %v", err)
		}
	}
	if n := len(fa.polls()); n != 1 {
		t.Fatalf("%d polls in 2s: the link polls in a loop", n)
	}
}

// Point 3b: a renewal that brings no later expiry than the current certificate is refused.
func TestRenewalRefusesOlderCertificate(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("jo@example.com"))); err != nil {
		t.Fatal(err)
	}
	// Renewal waits ten minutes at the access master after the join.
	f.acc.Service.SetClock(func() time.Time { return time.Now().Add(11 * time.Minute) })
	cur := s.m.link.cur.Load()
	leaf := *cur.cert.Leaf
	leaf.NotAfter = leaf.NotAfter.Add(time.Hour) // the access master issues a certificate that expires earlier
	held := &communityLink{peerID: cur.peerID, key: cur.key, cert: &tls.Certificate{
		Certificate: cur.cert.Certificate, PrivateKey: cur.key, Leaf: &leaf}}
	s.m.link.cur.Store(held)
	if err := s.m.renewLinkOnce(s.ctx, "c1"); err == nil {
		t.Fatal("renewal accepted a certificate that expires before the current one")
	}
	if s.m.link.cur.Load() != held {
		t.Fatal("the link was replaced by the refused certificate")
	}
}

// Point 4: a certificate of the link's CA, even for the community master's ID, does not authenticate at this master.
func TestLinkCAAuthenticatesNoPeer(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	if _, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("kai@example.com"))); err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := f.access.ca.IssueLeaf(csr, pki.Identity{Master: "c1", Role: pki.RoleMaster, Zone: "-", ID: "c1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool, err := s.m.peerPool(s.ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err == nil {
		t.Fatal("the peer listener trusts the CA of the link")
	}
	r := &http.Request{TLS: &tls.ConnectionState{PeerCertificates: []*x509.Certificate{cert}}}
	if id, err := s.m.authPeer(r); err == nil {
		t.Fatalf("a certificate of the link's CA authenticates %q", id)
	}
}

// Point 5: the data endpoint chosen by the access master is in the answer and in the audit event.
func TestJoinReportsTheDataEndpoint(t *testing.T) {
	f := newLinkFixtureAt(t, false, "localhost")
	s := f.small
	v, err := s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("ada@example.com")))
	if err != nil {
		t.Fatal(err)
	}
	want := "localhost:" + f.access.clientPort
	if v.DataEndpoint != want {
		t.Fatalf("data endpoint %q, want %q", v.DataEndpoint, want)
	}
	if txt := auditText(t, s); !strings.Contains(txt, `"data_endpoint":"`+want+`"`) {
		t.Fatalf("the audit event lacks the data endpoint:\n%s", txt)
	}
}

// Point 6: an endpoint without host or port is refused, and a token whose access master names one is used up.
func TestEndpointsNeedHostAndPort(t *testing.T) {
	for _, ep := range []string{"", ":443", "host:", "host"} {
		c := AccessConfig{Enabled: true, Endpoint: "localhost:7444", ClientEndpoint: ep, CommunityID: "c1", CommunityKeyFile: "k"}
		if err := c.Validate(); err == nil {
			t.Errorf("client endpoint %q accepted", ep)
		}
	}
	s := newLinkFixture(t, false).small
	for _, ep := range []string{"", ":443", "host:"} {
		mem := access.Membership{AccessMasterID: newIDString(t), AccountID: newIDString(t),
			CommunityMaster: newIDString(t), DataEndpoint: ep}
		if err := s.m.checkMembership(mem); err == nil || !strings.Contains(err.Error(), "used up") {
			t.Errorf("data endpoint %q: %v, want an error that says the token is used up", ep, err)
		}
	}
}

// Point 7: a foreign peer with the community master's ID refuses the join before the link is set or any row is written.
func TestJoinRefusesForeignPeerWithCommunityID(t *testing.T) {
	f := newLinkFixture(t, false)
	s := f.small
	fkey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	foreign := store.Peer{MasterID: "c1", PublicKey: fkey.Public().Bytes(), KeyID: fkey.Public().KeyID(),
		CA: f.access.ca.DER(), Enabled: true, Receive: "none", TrustLevel: "trusted", Trust: 0.5,
		Role: RoleUpstreamCommunity, RateLimits: []byte("{}"), AcceptPolicy: []byte("{}"), ForwardPolicy: []byte("{}"),
		AddedAtMs: 1, EndpointSetMs: 1}
	if err := s.m.st.PutPeer(s.ctx, foreign, store.AuditEvent{Actor: "test-admin", Action: "test.peer", Target: "c1", AtMs: 1, Details: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	var reached, linkSet bool
	inner := s.m.st
	s.m.st = linkStore{Store: inner, before: func() { reached, linkSet = true, s.m.isLink("c1") }}
	_, err = s.m.JoinCommunity(s.ctx, admin(), joinReq(f.token("lou@example.com")))
	if err == nil || !strings.Contains(err.Error(), "a peer with this id or key exists") {
		t.Fatalf("join over a foreign peer: %v", err)
	}
	if reached || linkSet {
		t.Fatalf("rows written over a foreign peer (reached %v, link set %v)", reached, linkSet)
	}
	if s.m.isLink("c1") {
		t.Fatal("the foreign peer is the link")
	}
}
