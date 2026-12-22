package portal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

func TestForgedIDTokensAreRefused(t *testing.T) {
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name  string
		setup func(idp *fakeIdP)
	}{
		{"signature from another key", func(idp *fakeIdP) { idp.signer = other }},
		{"alg none", func(idp *fakeIdP) { idp.unsigned = true }},
		{"audience of another client", func(idp *fakeIdP) {
			idp.mutate = func(c map[string]any) { c["aud"] = "other-client" }
		}},
		{"issuer of another provider", func(idp *fakeIdP) {
			idp.mutate = func(c map[string]any) { c["iss"] = "https://evil.example" }
		}},
		{"expired", func(idp *fakeIdP) {
			idp.mutate = func(c map[string]any) { c["exp"] = time.Now().Add(-time.Hour).Unix() }
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			idp := newFakeIdP(t)
			idp.verify = ptrBool(true)
			c.setup(idp)
			f := oidcFixture(t, idp, nil)
			if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
				t.Fatalf("forged token accepted: %q", body)
			}
			if n, _ := f.st.AccessAccountByOIDC(f.ctx, f.keys.OIDCHash(idp.srv.URL, "user-1")); n.ID != "" {
				t.Fatal("account created from a forged token")
			}
		})
	}
}

func TestUnknownProviderIsNotFound(t *testing.T) {
	idp := newFakeIdP(t)
	f := oidcFixture(t, idp, nil)
	if resp, _ := f.do(http.MethodGet, "/oidc/unknown/start", nil, ""); resp.StatusCode != http.StatusNotFound {
		t.Fatalf("unknown provider: %d, want 404", resp.StatusCode)
	}
}

func TestStateStoreFullRefusesSignIns(t *testing.T) {
	idp := newFakeIdP(t)
	f := oidcFixture(t, idp, nil)
	f.p.oidc.mu.Lock()
	for i := range oidcStateMax {
		f.p.oidc.pending[[32]byte{byte(i), byte(i >> 8)}] = pendingLogin{expires: f.now.Add(time.Hour)}
	}
	f.p.oidc.mu.Unlock()
	resp, _ := f.do(http.MethodGet, "/oidc/test/start", nil, "")
	if resp.StatusCode != http.StatusServiceUnavailable || resp.Header.Get("Location") != "" {
		t.Fatalf("start with a full state store: %d", resp.StatusCode)
	}
	if n := len(f.p.oidc.pending); n != oidcStateMax {
		t.Fatalf("state store grew beyond its limit: %d", n)
	}
}

func TestProviderConfigurationRules(t *testing.T) {
	ok := OIDCProvider{Name: "idp", Issuer: "https://idp.example", ClientID: "c", AllowedDomains: []string{"example.com"}}
	cases := []struct {
		name string
		mut  func(*OIDCProvider)
	}{
		{"http issuer", func(p *OIDCProvider) { p.Issuer = "http://idp.example" }},
		{"no allowed domains", func(p *OIDCProvider) { p.AllowedDomains = nil }},
		{"name with a slash", func(p *OIDCProvider) { p.Name = "a/b" }},
		{"no client id", func(p *OIDCProvider) { p.ClientID = "" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := ok
			c.mut(&p)
			if _, err := newOIDCState([]OIDCProvider{p}, "https://portal.example.org"); err == nil {
				t.Fatal("configuration accepted")
			}
		})
	}
	if _, err := newOIDCState([]OIDCProvider{ok, ok}, "https://portal.example.org"); err == nil {
		t.Fatal("two providers with one name accepted")
	}
	if _, err := newOIDCState([]OIDCProvider{ok}, "https://portal.example.org"); err != nil {
		t.Fatalf("valid configuration refused: %v", err)
	}
}

func TestFailingDiscoveryLeavesTheProviderUnreadyUntilItRecovers(t *testing.T) {
	idp := newFakeIdP(t)
	idp.failDiscovery = true
	pc := OIDCProvider{Name: "test", Issuer: idp.srv.URL, ClientID: "client-1", AllowedDomains: []string{"example.com"},
		allowLoopback: true, allowHTTP: true}
	f := newFixture(t, func(c *Config) { c.OIDC = []OIDCProvider{pc} })
	f.p.oidc.refresh(f.ctx, f.now)
	if f.p.oidc.providers["test"].ready {
		t.Fatal("provider ready after a failed discovery")
	}
	if resp, _ := f.do(http.MethodGet, "/oidc/test/start", nil, ""); resp.StatusCode == http.StatusSeeOther {
		t.Fatal("sign-in started with an unready provider")
	}
	idp.failDiscovery = false
	f.now = f.now.Add(2 * oidcRetry)
	f.p.oidc.refresh(f.ctx, f.now)
	if !f.p.oidc.providers["test"].ready {
		t.Fatal("provider not ready after the retry")
	}
}

func TestNoProviderMeansNoOIDCRoutes(t *testing.T) {
	f := newFixture(t, nil)
	for _, path := range []string{"/oidc/test/start", "/oidc/callback?state=x&code=y"} {
		if resp, _ := f.do(http.MethodGet, path, nil, ""); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s without providers: %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestFailedCallbackKeepsTheExistingSession(t *testing.T) {
	idp := newFakeIdP(t)
	f := oidcFixture(t, idp, nil)
	cookie := f.signIn("alice@example.com")
	if _, body := f.do(http.MethodGet, "/oidc/callback?state=forged&code=x", nil, cookie); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("forged callback accepted")
	}
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != http.StatusOK {
		t.Fatalf("session after a failed callback: %d", resp.StatusCode)
	}
}

func TestCooldownSubjectCannotBindToAnotherAccount(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	f.oidcLogin(idp)
	subject := f.keys.OIDCHash(idp.srv.URL, "user-1")
	a, err := f.st.AccessAccountByOIDC(f.ctx, subject)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.SelfDelete(f.ctx, a.ID); err != nil {
		t.Fatal(err)
	}
	// Another account of the same address; the subject is in its cooldown.
	b, err := f.svc.CreateAccount(f.ctx, f.admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	f.oidcLogin(idp)
	if n, err := f.st.AccessAccountByOIDC(f.ctx, subject); err == nil && n.ID == b.ID {
		t.Fatal("a subject in cooldown bound to another account")
	}
}

func TestSelfDeletionRacingABindLeavesNoUsableSubject(t *testing.T) {
	f := newFixture(t, nil)
	for i := range 20 {
		acc, err := f.svc.CreateAccount(f.ctx, f.admin, fmt.Sprintf("race%d@example.com", i), false)
		if err != nil {
			t.Fatal(err)
		}
		subject := []byte(fmt.Sprintf("%032d", i))
		var wg sync.WaitGroup
		wg.Add(2)
		go func() { defer wg.Done(); _ = f.svc.SelfDelete(f.ctx, acc.ID) }()
		go func() { defer wg.Done(); _ = f.svc.BindOIDC(f.ctx, f.admin, acc.ID, subject) }()
		wg.Wait()
		n, err := f.st.AccessAccountByOIDC(f.ctx, subject)
		if err == nil && n.Status != store.AccessActive {
			t.Fatalf("round %d: subject bound to an account in status %s", i, n.Status)
		}
	}
}

func TestBindingSendsOneNoticeAndVerifiedAddressSignsInToTheExistingAccount(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	existing, err := f.svc.CreateAccount(f.ctx, f.admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	before := len(f.mail.all())
	if resp, _ := f.oidcLogin(idp); !signedIn(resp) {
		t.Fatalf("login with a verified address: %d", resp.StatusCode)
	}
	n, err := f.st.AccessAccountByOIDC(f.ctx, f.keys.OIDCHash(idp.srv.URL, "user-1"))
	if err != nil || n.ID != existing.ID {
		t.Fatalf("subject bound to %+v (%v), want the existing account", n, err)
	}
	time.Sleep(50 * time.Millisecond)
	notices := 0
	for _, m := range f.mail.all()[before:] {
		if m.to == "alice@example.com" {
			notices++
		}
	}
	if notices != 1 {
		t.Fatalf("binding sent %d notices, want 1", notices)
	}
}

func TestMissingEmailVerifiedNeedsTheOptionAndItsDomains(t *testing.T) {
	cases := []struct {
		name    string
		trust   bool
		email   string
		allowed []string
		signIn  bool
	}{
		{"option, allowed domain", true, "alice@example.com", []string{"example.com"}, true},
		{"option, other domain", true, "alice@other.test", []string{"example.com"}, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			idp := newFakeIdP(t)
			idp.verify, idp.email = nil, c.email
			f := oidcFixture(t, idp, func(o *OIDCProvider) {
				o.TrustUnverifiedEmail = c.trust
				o.AllowedDomains = c.allowed
			})
			resp, _ := f.oidcLogin(idp)
			if got := signedIn(resp); got != c.signIn {
				t.Fatalf("sign-in %v, want %v", got, c.signIn)
			}
		})
	}
}

// testProvider is a provider whose connections use the real dial path; only the policy and the resolver are set.
func testProvider(issuer string, allowLoopback bool) *oidcProvider {
	return &oidcProvider{
		cfg:    OIDCProvider{Name: "test", Issuer: issuer},
		policy: newHostPolicy(issuer, allowLoopback),
		lookup: lookupIP,
	}
}

func TestInternalAddressesAreRefusedOnTheDialPath(t *testing.T) {
	ctx := context.Background()
	// A loopback listener must not be dialed without the test opt-out.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	if c, err := testProvider("https://idp.example", false).dial(ctx, "tcp", ln.Addr().String()); err == nil {
		_ = c.Close()
		t.Fatal("dial to a loopback address allowed")
	}
	// Other internal ranges are refused before any connection is attempted.
	pr := testProvider("https://idp.example", false)
	for _, addr := range []string{"169.254.169.254:443", "10.0.0.1:443", "100.64.0.1:443", "[fe80::1]:443", "0.0.0.0:443"} {
		if _, err := pr.dial(ctx, "tcp", addr); !errors.Is(err, errForbiddenAddr) {
			t.Fatalf("dial to %s: %v, want refusal", addr, err)
		}
	}
	// Discovery of a provider on link-local space fails before any request.
	pc := OIDCProvider{Name: "test", Issuer: "https://169.254.169.254", ClientID: "client-1", AllowedDomains: []string{"example.com"}}
	f := newFixture(t, func(c *Config) { c.OIDC = []OIDCProvider{pc} })
	f.p.oidc.refresh(f.ctx, f.now)
	if f.p.oidc.providers["test"].ready {
		t.Fatal("provider on link-local space is ready")
	}
}

// The policy: private addresses only for the issuer host, loopback only with the test opt-out, link-local and
// unspecified never.
func TestAddressPolicyPerHostAndClass(t *testing.T) {
	cases := []struct {
		name          string
		issuer        string
		allowLoopback bool
		host          string
		addr          string
		want          bool
	}{
		{"issuer host on private space", "https://idp.internal:8443/realms/x", false, "idp.internal", "10.0.0.5", true},
		{"issuer host name in other case with dot", "https://idp.internal:8443/realms/x", false, "IDP.internal.", "10.0.0.5", true},
		{"other host on private space", "https://idp.internal:8443/realms/x", false, "other.internal", "10.0.0.5", false},
		{"issuer host on metadata address", "https://idp.internal:8443/realms/x", false, "idp.internal", "169.254.169.254", false},
		{"issuer host on loopback without opt-out", "https://idp.internal:8443/realms/x", false, "idp.internal", "127.0.0.1", false},
		{"issuer host on loopback with opt-out", "https://idp.internal:8443/realms/x", true, "idp.internal", "127.0.0.1", true},
		{"literal issuer", "https://10.0.0.5/", false, "10.0.0.5", "10.0.0.5", true},
		{"other literal", "https://10.0.0.5/", false, "10.0.0.6", "10.0.0.6", false},
		{"cgnat for other host", "https://idp.example", false, "other.example", "100.64.0.1", false},
		{"ipv4 mapped private for issuer", "https://10.0.0.5/", false, "::ffff:10.0.0.5", "::ffff:10.0.0.5", true},
		{"unspecified even for issuer", "https://0.0.0.0/", true, "0.0.0.0", "0.0.0.0", false},
		{"public address", "https://idp.example", false, "other.example", "8.8.8.8", true},
		{"ula for other host", "https://idp.example", false, "other.example", "fd12:3456::1", false},
		{"ula for issuer host", "https://[fd12:3456::1]/", false, "fd12:3456::1", "fd12:3456::1", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			pol := newHostPolicy(c.issuer, c.allowLoopback)
			if got := pol.allows(c.host, netip.MustParseAddr(c.addr)); got != c.want {
				t.Fatalf("allows(%s, %s) = %v, want %v", c.host, c.addr, got, c.want)
			}
		})
	}
}

func TestRefusalAuditIsDeduplicatedPerHourAndBounded(t *testing.T) {
	r := &refusalAudit{last: map[[32]byte]time.Time{}}
	now := time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC)
	id := [32]byte{1}
	if !r.due(id, now) || r.due(id, now.Add(59*time.Minute)) {
		t.Fatal("second entry of an identity within the hour")
	}
	if !r.due(id, now.Add(time.Hour)) {
		t.Fatal("no entry after an hour")
	}
	// A full table of recent entries stops storing, the entries keep coming (as in the reference).
	for i := range refusalAuditMax {
		r.due([32]byte{byte(i), byte(i >> 8), 2}, now)
	}
	if len(r.last) != refusalAuditMax {
		t.Fatalf("table size %d, want %d", len(r.last), refusalAuditMax)
	}
	r.due([32]byte{9, 9, 9}, now)
	if len(r.last) != refusalAuditMax {
		t.Fatalf("table grew beyond its bound: %d", len(r.last))
	}
	// Old entries are swept when the table is full.
	if !r.due([32]byte{8, 8, 8}, now.Add(2*time.Hour)) || len(r.last) > refusalAuditMax {
		t.Fatal("expired entries not swept")
	}
}

func TestRateLimitedSignInIsAuditedOncePerIdentityAndHour(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, func(o *OIDCProvider) { o.AllowedDomains = []string{"*"} })
	// The new-account limit of the source address is ten per hour: the eleventh new address is refused.
	for i := range 10 {
		idp.email, idp.sub = fmt.Sprintf("n%d@example.com", i), fmt.Sprintf("u%d", i)
		f.oidcLogin(idp)
	}
	auditRefusals := func() int {
		events, err := f.st.AuditEvents(f.ctx, store.AuditFilter{Action: "access.oidc_rejected"}, 100, 0)
		if err != nil {
			t.Fatal(err)
		}
		return len(events)
	}
	idp.email, idp.sub = "late@example.com", "late-1"
	f.oidcLogin(idp)
	idp.sub = "late-2" // the same address again within the hour: no second entry
	f.oidcLogin(idp)
	if n := auditRefusals(); n != 1 {
		t.Fatalf("refusals audited: %d, want 1", n)
	}
	events, _ := f.st.AuditEvents(f.ctx, store.AuditFilter{Action: "access.oidc_rejected"}, 1, 0)
	if s := string(events[0].Details); strings.Contains(s, "late") || strings.Contains(s, "example.com") {
		t.Fatalf("audit carries the address: %s", s)
	}
}
