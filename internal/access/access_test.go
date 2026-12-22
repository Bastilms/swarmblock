package access

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// memKeys is a key store in memory for tests.
type memKeys map[string][]byte

func (m memKeys) Load(_ context.Context, name string) ([]byte, error) {
	v, ok := m[name]
	if !ok {
		return nil, fs.ErrNotExist
	}
	return v, nil
}

func (m memKeys) Store(_ context.Context, name string, secret []byte) error {
	m[name] = secret
	return nil
}

// fakeIssuer records the decisions and withdrawals of the access master.
type fakeIssuer struct {
	issued    []wire.Decision
	withdrawn []string
}

func (f *fakeIssuer) IssueDecision(_ context.Context, d wire.Decision) error {
	f.issued = append(f.issued, d)
	return nil
}

func (f *fakeIssuer) WithdrawDecision(_ context.Context, id, _ string) error {
	f.withdrawn = append(f.withdrawn, id)
	return nil
}

type fixture struct {
	t      *testing.T
	ctx    context.Context
	st     store.Store
	svc    *Service
	issuer *fakeIssuer
	now    time.Time
	ca     *pki.CA
	comm   *sign.KeyPair
}

// newFixture builds an access master with a real SQLite database. mut changes the configuration.
func newFixture(t *testing.T, mut func(*Config)) *fixture {
	t.Helper()
	ctx := context.Background()
	st, err := store.Open(ctx, ":memory:")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ca, err := pki.NewCA("access-test")
	if err != nil {
		t.Fatal(err)
	}
	signing, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	comm, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keys, err := LoadKeys(ctx, memKeys{})
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.Endpoint = "127.0.0.1:8443"
	cfg.InitialTrust, cfg.MaxTrust, cfg.KeyGrace = 0.4, 0.9, 0
	cfg.Rules, _ = NewRules([]string{"gmail.com"}, true)
	if mut != nil {
		mut(&cfg)
	}
	f := &fixture{t: t, ctx: ctx, st: st, issuer: &fakeIssuer{}, now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), ca: ca, comm: comm}
	svc, err := New(cfg, st, keys, Identity{MasterID: "access-test", CA: ca, Signing: signing.Public(),
		Community: Community{ID: "community-test", Key: comm.Public()}}, f.issuer, Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return f.now })
	f.svc = svc
	return f
}

var admin = Actor{Name: "admin:test", Kind: "admin"}

// enroll creates an account for login, issues a token and joins a new small master with it.
func (f *fixture) enroll(login string) (store.AccessAccount, *sign.KeyPair) {
	f.t.Helper()
	acc, err := f.svc.CreateAccount(f.ctx, admin, login, false)
	if err != nil {
		f.t.Fatalf("create account: %v", err)
	}
	kp, _ := sign.GenerateKeyPair()
	tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
	if err != nil {
		f.t.Fatalf("issue token: %v", err)
	}
	if _, err := f.join(tok, kp); err != nil {
		f.t.Fatalf("join: %v", err)
	}
	return acc, kp
}

// join runs the server side of a join from a fixed test address, with a fresh CSR key.
func (f *fixture) join(tok string, kp *sign.KeyPair) (wire.JoinResponse, error) {
	csrKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, err := pki.NewCSR(csrKey)
	if err != nil {
		f.t.Fatal(err)
	}
	parsed, err := ParseToken(tok)
	if err != nil {
		f.t.Fatal(err)
	}
	proof, err := kp.Sign(sign.ContextJoin, proofFor(parsed.Secret, csr))
	if err != nil {
		f.t.Fatal(err)
	}
	return f.svc.Join(f.ctx, netip.MustParseAddr("192.0.2.1"), wire.JoinRequest{
		Token: tok, CSR: csr, PublicKey: kp.Public().Bytes(), Proof: proof,
	})
}

func keyIDOf(t *testing.T, kp *sign.KeyPair) []byte {
	t.Helper()
	b, err := hex.DecodeString(kp.Public().KeyID())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// report builds a decision of a small master, signed with its key, as it arrives in a batch.
func report(t *testing.T, kp *sign.KeyPair, id string, target string, now time.Time) wire.PeerMessage {
	t.Helper()
	d := wire.Decision{
		ID: id, Target: netip.MustParsePrefix(target), Action: wire.Block, Source: wire.Local, Shareable: true,
		Scenarios: []string{"ssh-bruteforce"}, CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(),
	}
	s, err := kp.Sign(sign.ContextDecision, d)
	if err != nil {
		t.Fatal(err)
	}
	return wire.PeerMessage{Decision: &wire.RelayedDecision{Origin: s}}
}

// newID32 returns a decision ID of 16 bytes in hex.
func newID32(n int) string {
	return fmt.Sprintf("%032x", n)
}

func TestParseEmail(t *testing.T) {
	rules, _ := NewRules([]string{"gmail.com"}, true)
	noRules, _ := NewRules(nil, false)
	cases := []struct {
		name  string
		raw   string
		rules Rules
		want  string // canonical, "" for rejected
	}{
		{"plus and case", "  Alice+spam@Example.COM ", rules, "alice@example.com"},
		{"trailing dot of domain", "alice@example.com.", rules, "alice@example.com"},
		{"fullwidth local", "\uff41\uff4cice@example.com", rules, "alice@example.com"},
		{"idna domain", "alice@b\u00fccher.example", rules, "alice@xn--bcher-kva.example"},
		{"dots kept outside the list", "a.l.i.c.e@example.com", rules, "a.l.i.c.e@example.com"},
		{"dots ignored for gmail", "a.l.i.c.e@gmail.com", rules, "alice@gmail.com"},
		{"googlemail is gmail", "al.ice@googlemail.com", rules, "alice@gmail.com"},
		{"plus kept when off", "Alice+shop@example.com", noRules, "alice+shop@example.com"},
		{"plus only tag is empty", "+tag@example.com", rules, ""},
		{"plus only tag ok when off", "+tag@example.com", noRules, "+tag@example.com"},
		{"no dot in domain", "a@b", rules, ""},
		{"double dot", "a..b@example.com", rules, ""},
		{"quoted", "\"a b\"@example.com", rules, ""},
		{"ip literal", "a@127.0.0.1", rules, ""},
		{"numeric tld", "a@example.123", rules, ""},
		{"control character", "a\r\nBcc: x@example.com", rules, ""},
		{"two at signs", "a@b@example.com", rules, ""},
		{"too long local", strings.Repeat("a", 65) + "@example.com", rules, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p, ok := ParseEmail(c.raw, c.rules)
			if !ok {
				if c.want != "" {
					t.Fatalf("rejected %q", c.raw)
				}
				return
			}
			if c.want == "" {
				t.Fatalf("accepted %q as %q", c.raw, p.Canonical)
			}
			if p.Canonical != c.want {
				t.Fatalf("canonical = %q, want %q", p.Canonical, c.want)
			}
		})
	}
}

func TestMaskShowsOnlyInitials(t *testing.T) {
	if got := Mask("alice@example.com"); got != "a***@e***.com" {
		t.Fatalf("Mask = %q", got)
	}
}

func TestSealIsBoundToItsUse(t *testing.T) {
	k, err := LoadKeys(context.Background(), memKeys{})
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := k.Seal([]byte("alice@example.com"), "contact")
	if err != nil {
		t.Fatal(err)
	}
	if pt, err := k.Open(sealed, "contact"); err != nil || string(pt) != "alice@example.com" {
		t.Fatalf("open: %q %v", pt, err)
	}
	if _, err := k.Open(sealed, "link"); err == nil {
		t.Fatal("value opened under another use")
	}
}

func TestLoadKeysKeepsTheRootSecret(t *testing.T) {
	ks := memKeys{}
	a, _ := LoadKeys(context.Background(), ks)
	b, _ := LoadKeys(context.Background(), ks)
	if hex.EncodeToString(a.IdentityHash("x@example.com")) != hex.EncodeToString(b.IdentityHash("x@example.com")) {
		t.Fatal("identity hash changed after a restart")
	}
	if hex.EncodeToString(LoadKeysMust(t, memKeys{}).IdentityHash("x@example.com")) == hex.EncodeToString(a.IdentityHash("x@example.com")) {
		t.Fatal("two key stores share one key")
	}
}

func LoadKeysMust(t *testing.T, ks memKeys) *Keys {
	t.Helper()
	k, err := LoadKeys(context.Background(), ks)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func TestAccountCreationBansAndRemovalAreAudited(t *testing.T) {
	f := newFixture(t, nil)
	acc, err := f.svc.CreateAccount(f.ctx, admin, "Alice+x@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if acc.Masked != "a***@e***.com" || acc.Status != store.AccessActive {
		t.Fatalf("account = %+v", acc)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false); !errors.Is(err, store.ErrExists) {
		t.Fatalf("second account for one identity: %v", err)
	}
	if err := f.svc.Remove(f.ctx, admin, acc.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false); !errors.Is(err, store.ErrBanned) {
		t.Fatalf("banned identity registered: %v", err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", true); err != nil {
		t.Fatalf("approved registration: %v", err)
	}
	if err := f.svc.Unban(f.ctx, admin, "bob@example.org"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("unban of unknown identity: %v", err)
	}
	evs, err := f.st.AuditEvents(f.ctx, store.AuditFilter{}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	var actions []string
	for _, e := range evs {
		actions = append(actions, e.Action)
		if strings.Contains(string(e.Details), "alice") || strings.Contains(string(e.Details), "example.com") {
			t.Fatalf("address in audit: %+v", e)
		}
	}
	if !strings.Contains(strings.Join(actions, " "), "access.account_removed") {
		t.Fatalf("removal not audited: %v", actions)
	}
}

func TestSelfDeletionWaitsAndRemovesEverything(t *testing.T) {
	f := newFixture(t, nil)
	acc, kp := f.enroll("alice@example.com")
	if err := f.svc.SelfDelete(f.ctx, acc.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Authorize(f.ctx, acc.ID, keyIDOf(t, kp)); !errors.Is(err, ErrDenied) {
		t.Fatalf("removed account still authorized: %v", err)
	}
	active, err := f.st.AccessCooldownActive(f.ctx, f.svc.IdentityHash("alice@example.com"), f.now.UnixMilli())
	if err != nil || !active {
		t.Fatalf("no waiting time after self-deletion: %v %v", active, err)
	}
	if _, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false); err != nil {
		t.Fatalf("registration after removal (cooldown is enforced by the portal): %v", err)
	}
}

func TestTokenIsSingleUseAndKeysAreLimited(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.MaxKeys = 1 })
	acc, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	first, _ := sign.GenerateKeyPair()
	resp, err := f.join(tok, first)
	if err != nil {
		t.Fatalf("first join: %v", err)
	}
	if resp.Account != acc.ID || resp.CommunityMaster != "community-test" || resp.AccessMaster != "access-test" {
		t.Fatalf("answer = %+v", resp)
	}
	if _, err := f.join(tok, first); !errors.Is(err, ErrDenied) {
		t.Fatalf("token used twice: %v", err)
	}
	// A second token of the same account: the key limit refuses, and the token stays unused.
	tok2, _, _ := f.svc.IssueToken(f.ctx, admin, acc.ID)
	second, _ := sign.GenerateKeyPair()
	if _, err := f.join(tok2, second); !errors.Is(err, ErrDenied) {
		t.Fatalf("key over the limit accepted: %v", err)
	}
	if _, err := f.svc.Authorize(f.ctx, acc.ID, keyIDOf(t, first)); err != nil {
		t.Fatalf("first key lost: %v", err)
	}
}

func TestJoinRefusesWhatIsNotProvenOrUsable(t *testing.T) {
	f := newFixture(t, nil)
	acc, _ := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	tok, _, _ := f.svc.IssueToken(f.ctx, admin, acc.ID)
	parsed, _ := ParseToken(tok)
	kp, _ := sign.GenerateKeyPair()
	other, _ := sign.GenerateKeyPair()
	csrKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, _ := pki.NewCSR(csrKey)
	goodProof, _ := kp.Sign(sign.ContextJoin, proofFor(parsed.Secret, csr))
	wrongProof, _ := other.Sign(sign.ContextJoin, proofFor(parsed.Secret, csr))
	otherCSR, _ := pki.NewCSR(csrKey)
	staleProof, _ := kp.Sign(sign.ContextJoin, proofFor(parsed.Secret, otherCSR))
	cases := []struct {
		name  string
		token string
		proof wire.Signed
		want  error
	}{
		{"proof by another key", tok, wrongProof, ErrDenied},
		{"proof for another csr", tok, staleProof, ErrDenied},
		{"unknown token", "swba1.bm90IGEgdG9rZW4", goodProof, ErrDenied},
		{"malformed token", "swba1.!!", goodProof, ErrDenied},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := f.svc.Join(f.ctx, netip.MustParseAddr("192.0.2.9"), wire.JoinRequest{
				Token: c.token, CSR: csr, PublicKey: kp.Public().Bytes(), Proof: c.proof,
			})
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
		})
	}
	// The token is still usable after the refusals: nothing was consumed.
	if _, err := f.svc.Join(f.ctx, netip.MustParseAddr("192.0.2.9"), wire.JoinRequest{
		Token: tok, CSR: csr, PublicKey: kp.Public().Bytes(), Proof: goodProof,
	}); err != nil {
		t.Fatalf("good join after refusals: %v", err)
	}
}

func TestJoinOverTLSPinsTheCA(t *testing.T) {
	f := newFixture(t, nil)
	acc, _ := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	tok, _, _ := f.svc.IssueToken(f.ctx, admin, acc.ID)

	// The enrollment listener of the access master: TLS 1.3, ML-DSA-65 certificate from its CA.
	sc := &pki.ServerCert{}
	der, key, err := f.ca.IssueServer(pki.Identity{Master: "access-test", Role: pki.RoleMaster, Zone: "-", ID: "access-test"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key, f.ca.DER()); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f.svc.JoinHandler(), TLSConfig: pki.EnrollServerConfig(sc), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	tokenText := rebindEndpoint(t, tok, ln.Addr().String())

	kp, _ := sign.GenerateKeyPair()
	csrKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	m, err := Join(f.ctx, tokenText, kp, csrKey)
	if err != nil {
		t.Fatalf("join over tls: %v", err)
	}
	if m.AccountID != acc.ID || m.CommunityKey.KeyID() != f.comm.Public().KeyID() || len(m.Cert) == 0 {
		t.Fatalf("membership = %+v", m)
	}

	// A token whose CA pin is wrong is refused before anything is sent.
	bad, _ := ParseToken(tokenText)
	bad.CAFinger[0] ^= 1
	if _, err := Join(f.ctx, bad.Encode(), kp, csrKey); err == nil {
		t.Fatal("join accepted a CA that is not pinned")
	}
	// A plain HTTP refusal is reported, not decoded as success.
	rec := httptest.NewRecorder()
	f.svc.JoinHandler().ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/v1/join", nil))
	if rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("GET join = %d", rec.Code)
	}
}

// rebindEndpoint replaces the endpoint of a token with the address of a test listener.
func rebindEndpoint(t *testing.T, text, host string) string {
	t.Helper()
	tok, err := ParseToken(text)
	if err != nil {
		t.Fatal(err)
	}
	tok.Endpoint = host
	return tok.Encode()
}

func TestTwoAccountsFormAQuorumAndOneIsSingleSource(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	_, b := f.enroll("bob@example.org")
	ctx := f.ctx
	recv := func(kp *sign.KeyPair, remote string, msgs ...wire.PeerMessage) map[string]int {
		t.Helper()
		m, err := f.svc.Authorize(ctx, accountOf(t, f, kp), keyIDOf(t, kp))
		if err != nil {
			t.Fatal(err)
		}
		out, err := f.svc.Receive(ctx, m, netip.MustParseAddr(remote), wire.PeerBatch{Messages: msgs})
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	target := "203.0.113.7/32"
	if out := recv(a, "192.0.2.10", report(t, a, newID32(1), target, f.now)); out[OutcomeApplied] != 1 {
		t.Fatalf("one trusted account reaches the threshold: %v", out)
	}
	if !f.issuer.issued[0].SingleSource || f.issuer.issued[0].Access != nil {
		t.Fatalf("single account decision = %+v", f.issuer.issued[0])
	}
	if out := recv(b, "198.51.100.10", report(t, b, newID32(2), target, f.now)); out[OutcomeApplied] != 1 {
		t.Fatalf("two independent accounts: %v", out)
	}
	d := f.issuer.issued[1]
	if d.SingleSource || d.Access == nil || d.Access.Accounts != 2 || d.Access.Subnets != 2 {
		t.Fatalf("quorum decision = %+v", d)
	}
	if d.Source != wire.Local || d.Origin != "access-test" || d.Zone != "access" {
		t.Fatalf("decision origin/zone/source = %+v", d)
	}
}

func TestLowTrustAccountsDoNotDecideAlone(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.InitialTrust = 0.1 })
	_, a := f.enroll("alice@example.com")
	_, b := f.enroll("bob@example.org")
	for i, kp := range []*sign.KeyPair{a, b} {
		m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, kp), keyIDOf(t, kp))
		out, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr([]string{"192.0.2.1", "198.51.100.1"}[i]),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, kp, newID32(40+i), "203.0.113.5/32", f.now)}})
		if err != nil || out[OutcomePending] != 1 {
			t.Fatalf("vote %d: %v %v", i, out, err)
		}
	}
	if len(f.issuer.issued) != 0 {
		t.Fatal("0.1 trust reached the threshold of 0.3")
	}
}

func TestSingleAccountDecisionIsMarkedSingleSource(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, a), keyIDOf(t, a))
	if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.10"),
		wire.PeerBatch{Messages: []wire.PeerMessage{report(t, a, newID32(3), "203.0.113.8/32", f.now)}}); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.issued) != 1 || !f.issuer.issued[0].SingleSource || f.issuer.issued[0].Access != nil {
		t.Fatalf("issued = %+v", f.issuer.issued)
	}
}

func accountOf(t *testing.T, f *fixture, kp *sign.KeyPair) string {
	t.Helper()
	k, err := f.st.AccessKey(f.ctx, keyIDOf(t, kp))
	if err != nil {
		t.Fatal(err)
	}
	return k.AccountID
}

func TestGraceKeysCarryMinimalWeight(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.KeyGrace = 24 * time.Hour })
	_, a := f.enroll("alice@example.com")
	_, b := f.enroll("bob@example.org")
	for i, kp := range []*sign.KeyPair{a, b} {
		m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, kp), keyIDOf(t, kp))
		if !m.Graced {
			t.Fatal("new key is not in the waiting period")
		}
		out, _ := f.svc.Receive(f.ctx, m, netip.MustParseAddr([]string{"192.0.2.1", "198.51.100.1"}[i]),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, kp, newID32(5+i), "203.0.113.9/32", f.now)}})
		if out[OutcomeApplied] != 0 {
			t.Fatalf("graced keys formed a decision: %v", out)
		}
	}
	if len(f.issuer.issued) != 0 {
		t.Fatal("decision from graced keys")
	}
}

func TestSuspensionWithdrawsOnlyTheDecisionsThatLoseTheirQuorum(t *testing.T) {
	f := newFixture(t, nil)
	alice, a := f.enroll("alice@example.com")
	_, b := f.enroll("bob@example.org")
	recv := func(kp *sign.KeyPair, remote, target string, id int) {
		t.Helper()
		m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, kp), keyIDOf(t, kp))
		if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr(remote),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, kp, newID32(id), target, f.now)}}); err != nil {
			t.Fatal(err)
		}
	}
	recv(a, "192.0.2.10", "203.0.113.20/32", 10)
	recv(b, "198.51.100.10", "203.0.113.20/32", 11) // quorum of alice and bob
	recv(a, "192.0.2.10", "203.0.113.21/32", 12)    // single source, alice alone
	if len(f.issuer.issued) != 3 {
		t.Fatalf("issued %d decisions, want 3", len(f.issuer.issued))
	}
	if err := f.svc.Suspend(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	// Each decision lost its only supporting vote or its quorum: all three are withdrawn.
	if len(f.issuer.withdrawn) != 3 {
		t.Fatalf("withdrawn %v, want all three decisions", f.issuer.withdrawn)
	}
	if _, err := f.svc.Authorize(f.ctx, alice.ID, keyIDOf(t, a)); !errors.Is(err, ErrDenied) {
		t.Fatalf("suspended account authorized: %v", err)
	}
	if err := f.svc.Resume(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
}

func TestRemovalKeepsDecisionsThatHoldWithoutTheAccount(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	_, b := f.enroll("bob@example.org")
	_, c := f.enroll("carol@example.net")
	recv := func(kp *sign.KeyPair, remote string, id int) {
		t.Helper()
		m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, kp), keyIDOf(t, kp))
		if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr(remote),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, kp, newID32(id), "203.0.113.30/32", f.now)}}); err != nil {
			t.Fatal(err)
		}
	}
	recv(a, "192.0.2.10", 20)
	recv(b, "198.51.100.10", 21)
	recv(c, "192.0.2.200", 22) // covered by the quorum decision; carol's vote is kept with it
	if len(f.issuer.issued) != 2 {
		t.Fatalf("issued %d, want the single decision of alice and the quorum", len(f.issuer.issued))
	}
	accA := accountOf(t, f, a)
	if err := f.svc.Remove(f.ctx, admin, accA, false); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.withdrawn) != 0 {
		t.Fatalf("decision withdrawn although it holds without alice: %v", f.issuer.withdrawn)
	}
	// Bob and carol still make a quorum: the decision lives on with their votes.
}

func TestRelayedAndForgedDecisionsAreRefused(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	other, _ := sign.GenerateKeyPair()
	m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, a), keyIDOf(t, a))
	forged := report(t, other, newID32(30), "203.0.113.40/32", f.now)
	relayed := report(t, a, newID32(31), "203.0.113.41/32", f.now)
	relayed.Decision.Hops = []wire.Signed{relayed.Decision.Origin}
	notBlock := report(t, a, newID32(32), "203.0.113.42/32", f.now)
	out, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.1"),
		wire.PeerBatch{Messages: []wire.PeerMessage{forged, relayed, notBlock, {Revocation: &wire.Signed{}}}})
	if err != nil {
		t.Fatal(err)
	}
	if out[OutcomeDenied] != 1 || out[OutcomeInvalid] != 1 || out["not_accepted"] != 1 {
		t.Fatalf("outcomes = %v", out)
	}
	if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.1"),
		wire.PeerBatch{Messages: make([]wire.PeerMessage, wire.MaxPeerMessages+1)}); !errors.Is(err, ErrInput) {
		t.Fatalf("oversized batch: %v", err)
	}
}

func TestPullReturnsCommunityMessagesAfterTheCursor(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, a), keyIDOf(t, a))
	for i := 0; i < 3; i++ {
		if err := f.svc.Forward(f.ctx, wire.PeerMessage{Revocation: &wire.Signed{KeyID: string(rune('a' + i))}}); err != nil {
			t.Fatal(err)
		}
	}
	first, err := f.svc.Pull(f.ctx, m, 0, 2)
	if err != nil || len(first.Messages) != 2 {
		t.Fatalf("first page: %v %+v", err, first)
	}
	second, err := f.svc.Pull(f.ctx, m, first.Next, 10)
	if err != nil || len(second.Messages) != 1 || second.Messages[0].Revocation.KeyID != "c" {
		t.Fatalf("second page: %v %+v", err, second)
	}
	empty, _ := f.svc.Pull(f.ctx, m, second.Next, 10)
	if len(empty.Messages) != 0 || empty.Next != second.Next {
		t.Fatalf("empty page moved the cursor: %+v", empty)
	}
	if err := f.svc.Suspend(f.ctx, admin, accountOf(t, f, a)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Pull(f.ctx, m, 0, 10); !errors.Is(err, ErrDenied) {
		t.Fatalf("suspended member pulled: %v", err)
	}
}

func TestLimiterRefusesAboveBurstAndAfterTheKeyLimit(t *testing.T) {
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	l := NewLimiter(1, 2)
	if !l.Allow("a", now) || !l.Allow("a", now) {
		t.Fatal("burst refused")
	}
	if l.Allow("a", now) {
		t.Fatal("above burst accepted")
	}
	if !l.Allow("b", now) {
		t.Fatal("other key refused")
	}
	r, burst := PerHour(3)
	if burst != 3 || r <= 0 {
		t.Fatalf("PerHour = %v %d", r, burst)
	}
}

func TestConfigValidationRefusesTheSmallQuorum(t *testing.T) {
	c := DefaultConfig()
	c.Endpoint = "127.0.0.1:1"
	if err := c.Validate(); err != nil {
		t.Fatalf("defaults invalid: %v", err)
	}
	c.MinAccounts = 1
	if err := c.Validate(); err == nil {
		t.Fatal("one account accepted as quorum")
	}
}

// A classical client (X25519 only) is refused by the join listener and never reaches the handler.
func TestJoinListenerRefusesClassicalKeyExchange(t *testing.T) {
	f := newFixture(t, nil)
	sc := &pki.ServerCert{}
	der, key, err := f.ca.IssueServer(pki.Identity{Master: "access-test", Role: pki.RoleMaster, Zone: "-", ID: "access-test"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key, f.ca.DER()); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f.svc.JoinHandler(), TLSConfig: pki.EnrollServerConfig(sc), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	conn, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{
		MinVersion:         tls.VersionTLS13,
		CurvePreferences:   []tls.CurveID{tls.X25519},
		InsecureSkipVerify: true, //nolint:gosec // only the handshake is under test
	})
	if err == nil {
		_ = conn.Close()
		t.Fatal("classical key exchange accepted by the join listener")
	}
}

// The join client refuses a server that answers with classical key exchange.
func TestJoinClientRefusesClassicalServer(t *testing.T) {
	f := newFixture(t, nil)
	acc, _ := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	tok, _, _ := f.svc.IssueToken(f.ctx, admin, acc.ID)
	sc := &pki.ServerCert{}
	der, key, err := f.ca.IssueServer(pki.Identity{Master: "access-test", Role: pki.RoleMaster, Zone: "-", ID: "access-test"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key, f.ca.DER()); err != nil {
		t.Fatal(err)
	}
	// Server offering only X25519: the pinned client must not complete the handshake with it.
	classical := pki.EnrollServerConfig(sc)
	classical.CurvePreferences = []tls.CurveID{tls.X25519}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: f.svc.JoinHandler(), TLSConfig: classical, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	kp, _ := sign.GenerateKeyPair()
	csrKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if _, err := Join(f.ctx, rebindEndpoint(t, tok, ln.Addr().String()), kp, csrKey); err == nil {
		t.Fatal("join completed with a classical server")
	}
}

func TestCanonicalStateRefusesChangedRules(t *testing.T) {
	f := newFixture(t, nil)
	gmail, _ := NewRules([]string{"gmail.com"}, true)
	none, _ := NewRules(nil, true)
	if err := CheckCanonicalState(f.ctx, f.st, gmail); err != nil {
		t.Fatalf("first start: %v", err)
	}
	if err := CheckCanonicalState(f.ctx, f.st, gmail); err != nil {
		t.Fatalf("same rules: %v", err)
	}
	if err := CheckCanonicalState(f.ctx, f.st, none); err == nil {
		t.Fatal("changed dot rule accepted: identities would no longer match")
	}
}

// The certificate of a joined small master authorizes it; revoking its key ends that.
func TestCertificateSerialAuthorizesTheMemberUntilItsKeyIsRevoked(t *testing.T) {
	f := newFixture(t, nil)
	acc, _ := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	tok, _, _ := f.svc.IssueToken(f.ctx, admin, acc.ID)
	kp, _ := sign.GenerateKeyPair()
	resp, err := f.join(tok, kp)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(resp.Cert)
	if err != nil {
		t.Fatal(err)
	}
	m, err := f.svc.AuthorizeCert(f.ctx, cert.SerialNumber.Bytes())
	if err != nil || m.Account.ID != acc.ID {
		t.Fatalf("certificate of a joined master: %v", err)
	}
	if err := f.svc.RevokeKey(f.ctx, admin, acc.ID, keyIDOf(t, kp)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.AuthorizeCert(f.ctx, cert.SerialNumber.Bytes()); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked key still authorized: %v", err)
	}
}
