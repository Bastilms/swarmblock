package portal

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// memKeys is a key store in memory for tests.
type memKeys map[string][]byte

func (m memKeys) Load(_ context.Context, name string) ([]byte, error) {
	if v, ok := m[name]; ok {
		return v, nil
	}
	return nil, fs.ErrNotExist
}

func (m memKeys) Store(_ context.Context, name string, secret []byte) error {
	m[name] = secret
	return nil
}

// fakeMailer records the mails of a test.
type fakeMailer struct {
	mu   sync.Mutex
	mail []mailRec
	fail error // if set, every delivery fails
}

type mailRec struct{ to, subject, body string }

func (f *fakeMailer) Send(_ context.Context, to, subject, body string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.fail != nil {
		return f.fail
	}
	f.mail = append(f.mail, mailRec{to, subject, body})
	return nil
}

func (f *fakeMailer) all() []mailRec {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]mailRec(nil), f.mail...)
}

// waitMails waits until n mails were delivered (delivery runs in the background).
func waitMails(t *testing.T, f *fakeMailer, n int) []mailRec {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if got := f.all(); len(got) >= n {
			return got
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("want %d mails, got %d", n, len(f.all()))
	return nil
}

type fixture struct {
	t      *testing.T
	ctx    context.Context
	dbPath string
	now    time.Time
	p      *Portal
	svc    *access.Service
	st     store.Store
	mail   *fakeMailer
	srv    *httptest.Server
	keys   *access.Keys
	admin  access.Actor
	cookie string // session cookie of the browser of the test
	csrf   string
}

func newFixture(t *testing.T, mut func(*Config)) *fixture {
	t.Helper()
	return newFixtureWith(t, mut, nil)
}

// newFixtureWith is newFixture; wrap, if set, wraps the store the access service uses.
func newFixtureWith(t *testing.T, mut func(*Config), wrap func(store.AccessStore) store.AccessStore) *fixture {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := filepath.Join(t.TempDir(), "db")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "portal.db")
	st, err := store.Open(ctx, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	ca, err := pki.NewCA("portal-test")
	if err != nil {
		t.Fatal(err)
	}
	signing, _ := sign.GenerateKeyPair()
	comm, _ := sign.GenerateKeyPair()
	keys, err := access.LoadKeys(ctx, memKeys{})
	if err != nil {
		t.Fatal(err)
	}
	acfg := access.DefaultConfig()
	acfg.Endpoint = "127.0.0.1:8443"
	acfg.KeyGrace = 0
	acfg.InitialTrust, acfg.MaxTrust = 0.4, 0.9
	acfg.Rules, _ = access.NewRules([]string{"gmail.com"}, true)
	f := &fixture{t: t, ctx: ctx, dbPath: dbPath, now: time.Date(2026, 12, 22, 10, 0, 0, 0, time.UTC), st: st, mail: &fakeMailer{}, keys: keys,
		admin: access.Actor{Name: "admin:test", Kind: "admin"}}
	svcStore := store.AccessStore(st)
	if wrap != nil {
		svcStore = wrap(st)
	}
	svc, err := access.New(acfg, svcStore, keys, access.Identity{MasterID: "portal-test", CA: ca, Signing: signing.Public(),
		Community: access.Community{ID: "community-test", Key: comm.Public()}}, nopIssuer{}, access.Hooks{})
	if err != nil {
		t.Fatal(err)
	}
	svc.SetClock(func() time.Time { return f.now })
	cfg := Config{PublicURL: "https://portal.example.org", Mailer: f.mail, LinkTTL: 15 * time.Minute,
		SessionTTL: 8 * time.Hour, SessionIdle: 30 * time.Minute}
	if mut != nil {
		mut(&cfg)
	}
	p, err := New(cfg, svc, st, keys)
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return f.now }
	svc.SetHooks(p.Hooks())
	go p.Run(ctx)
	f.p, f.svc = p, svc
	f.srv = httptest.NewServer(p.Handler())
	t.Cleanup(f.srv.Close)
	return f
}

type nopIssuer struct{}

func (nopIssuer) IssueDecision(context.Context, wire.Decision) error     { return nil }
func (nopIssuer) WithdrawDecision(context.Context, string, string) error { return nil }

// do sends a request with the cookie of the test browser; it keeps no cookie jar, so the attributes of
// the cookies are checked explicitly.
func (f *fixture) do(method, path string, form url.Values, cookie string) (*http.Response, string) {
	f.t.Helper()
	var body io.Reader
	if form != nil {
		body = strings.NewReader(form.Encode())
	}
	req, err := http.NewRequest(method, f.srv.URL+path, body)
	if err != nil {
		f.t.Fatal(err)
	}
	if form != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	if cookie != "" {
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	}
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

// signIn requests a link for email, takes the link from the mail and confirms it; it returns the session cookie.
func (f *fixture) signIn(email string) string {
	f.t.Helper()
	before := len(f.mail.all())
	f.do(http.MethodPost, "/login", url.Values{"email": {email}}, "")
	mails := waitMails(f.t, f.mail, before+1)
	token := tokenFromMail(f.t, mails[len(mails)-1].body)
	resp, _ := f.do(http.MethodPost, "/confirm", url.Values{"t": {token}}, "")
	if resp.StatusCode != http.StatusSeeOther {
		f.t.Fatalf("confirm: status %d", resp.StatusCode)
	}
	return sessionOf(f.t, resp)
}

var linkRe = regexp.MustCompile(`/confirm\?t=([A-Za-z0-9_-]+)`)

func tokenFromMail(t *testing.T, body string) string {
	t.Helper()
	m := linkRe.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("no link in mail: %q", body)
	}
	return m[1]
}

func sessionOf(t *testing.T, resp *http.Response) string {
	t.Helper()
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			return c.Value
		}
	}
	t.Fatal("no session cookie")
	return ""
}

// csrfOf returns the CSRF token of the account page of a session.
func (f *fixture) csrfOf(cookie string) string {
	f.t.Helper()
	_, body := f.do(http.MethodGet, "/account", nil, cookie)
	m := regexp.MustCompile(`name="csrf" value="([^"]+)"`).FindStringSubmatch(body)
	if m == nil {
		f.t.Fatalf("no csrf token on the account page")
	}
	return m[1]
}

func TestLinkAnswersAreTheSameForNewKnownBannedAndDisposableAddresses(t *testing.T) {
	f := newFixture(t, func(c *Config) {
		c.Disposable, _ = ParseDisposable(strings.NewReader("mailinator.test\n# comment\n"))
	})
	f.signIn("known@example.com") // a known address
	acc, _ := f.svc.CreateAccount(f.ctx, f.admin, "banned@example.net", false)
	if err := f.svc.Remove(f.ctx, f.admin, acc.ID, true); err != nil {
		t.Fatal(err)
	}
	_, newBody := f.do(http.MethodPost, "/login", url.Values{"email": {"new@example.org"}}, "")
	_, knownBody := f.do(http.MethodPost, "/login", url.Values{"email": {"known@example.com"}}, "")
	_, bannedBody := f.do(http.MethodPost, "/login", url.Values{"email": {"banned@example.net"}}, "")
	_, disposableBody := f.do(http.MethodPost, "/login", url.Values{"email": {"x@sub.mailinator.test"}}, "")
	if newBody != knownBody || newBody != bannedBody || newBody != disposableBody {
		t.Fatal("answers differ between new, known, banned and disposable addresses")
	}
	// The first sign-in, then the new and the known address get a link; banned and disposable get none.
	mails := waitMails(t, f.mail, 3)
	time.Sleep(20 * time.Millisecond)
	if n := len(f.mail.all()); n != 3 {
		t.Fatalf("mails = %d, want 3", n)
	}
	if mails[1].to != "new@example.org" || mails[2].to != "known@example.com" {
		t.Fatalf("recipients = %q %q", mails[1].to, mails[2].to)
	}
	if resp, body := f.do(http.MethodPost, "/login", url.Values{"email": {"not an address"}}, ""); resp.StatusCode != http.StatusOK || !strings.Contains(body, "gültige E-Mail") {
		t.Fatalf("malformed address: %d %q", resp.StatusCode, body)
	}
}

func TestLinkIsInertOnGetAndSingleUse(t *testing.T) {
	f := newFixture(t, nil)
	f.do(http.MethodPost, "/login", url.Values{"email": {"alice@example.com"}}, "")
	token := tokenFromMail(t, waitMails(t, f.mail, 1)[0].body)

	resp, body := f.do(http.MethodGet, "/confirm?t="+token, nil, "")
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, `action="/confirm"`) {
		t.Fatalf("GET confirm: %d", resp.StatusCode)
	}
	if len(resp.Cookies()) != 0 {
		t.Fatal("GET of a link set a session")
	}
	if resp, _ := f.do(http.MethodPost, "/confirm", url.Values{"t": {token}}, ""); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("first use: %d", resp.StatusCode)
	}
	if _, body := f.do(http.MethodPost, "/confirm", url.Values{"t": {token}}, ""); !strings.Contains(body, "bereits verwendet") {
		t.Fatal("second use accepted")
	}
	if _, body := f.do(http.MethodGet, "/confirm?t=AAAA", nil, ""); !strings.Contains(body, "Link ungültig") {
		t.Fatal("unknown link not refused")
	}
}

func TestLinkExpires(t *testing.T) {
	f := newFixture(t, nil)
	f.do(http.MethodPost, "/login", url.Values{"email": {"alice@example.com"}}, "")
	token := tokenFromMail(t, waitMails(t, f.mail, 1)[0].body)
	f.now = f.now.Add(16 * time.Minute)
	if _, body := f.do(http.MethodPost, "/confirm", url.Values{"t": {token}}, ""); !strings.Contains(body, "bereits verwendet") && !strings.Contains(body, "ungültig") {
		t.Fatal("expired link accepted")
	}
}

func TestLinkRequestsAreLimitedPerAddress(t *testing.T) {
	f := newFixture(t, nil)
	for i := 0; i < 5; i++ {
		f.do(http.MethodPost, "/login", url.Values{"email": {"alice@example.com"}}, "")
	}
	// Three links per address and hour; the rest is answered the same way without a mail.
	waitMails(t, f.mail, 3)
	time.Sleep(20 * time.Millisecond)
	if n := len(f.mail.all()); n != 3 {
		t.Fatalf("mails = %d, want 3", n)
	}
}

func TestCSRFAndOriginAreChecked(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	csrf := f.csrfOf(cookie)
	if resp, _ := f.do(http.MethodPost, "/account/token", url.Values{}, cookie); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("token without csrf: %d", resp.StatusCode)
	}
	if resp, _ := f.do(http.MethodPost, "/account/token", url.Values{"csrf": {"wrong"}}, cookie); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("token with wrong csrf: %d", resp.StatusCode)
	}
	if resp, _ := f.do(http.MethodPost, "/account/token", url.Values{"csrf": {csrf}}, ""); resp.StatusCode != http.StatusForbidden {
		t.Fatalf("token without session: %d", resp.StatusCode)
	}
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/account/token", strings.NewReader("csrf="+csrf))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Origin", "https://evil.example")
	req.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("foreign origin: %d", resp.StatusCode)
	}
	resp2, body := f.do(http.MethodPost, "/account/token", url.Values{"csrf": {csrf}}, cookie)
	if resp2.StatusCode != http.StatusOK || !strings.Contains(body, "nur einmal angezeigt") {
		t.Fatalf("token with csrf: %d", resp2.StatusCode)
	}
}

func TestSecurityHeadersAndCookieAttributes(t *testing.T) {
	f := newFixture(t, nil)
	resp, _ := f.do(http.MethodGet, "/", nil, "")
	if got := resp.Header.Get("Content-Security-Policy"); !strings.Contains(got, "default-src 'none'") || !strings.Contains(got, "frame-ancestors 'none'") {
		t.Fatalf("CSP = %q", got)
	}
	if resp.Header.Get("X-Content-Type-Options") != "nosniff" || resp.Header.Get("Cache-Control") != "no-store" {
		t.Fatalf("headers = %v", resp.Header)
	}
	f.do(http.MethodPost, "/login", url.Values{"email": {"alice@example.com"}}, "")
	token := tokenFromMail(t, waitMails(t, f.mail, 1)[0].body)
	first, _ := f.do(http.MethodPost, "/confirm", url.Values{"t": {token}}, "")
	var c *http.Cookie
	for _, x := range first.Cookies() {
		if x.Name == SessionCookie {
			c = x
		}
	}
	if c == nil || !c.HttpOnly || !c.Secure || c.SameSite != http.SameSiteStrictMode || c.Path != "/" {
		t.Fatalf("cookie attributes: %+v", c)
	}
	second := f.signIn("alice@example.com")
	if second == c.Value {
		t.Fatal("session identifier reused at login")
	}
}

func TestSessionsExpireWhenIdleAndAfterTheAbsoluteLifetime(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	f.now = f.now.Add(29 * time.Minute)
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != http.StatusOK {
		t.Fatalf("active session: %d", resp.StatusCode)
	}
	f.now = f.now.Add(31 * time.Minute)
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("idle session still open: %d", resp.StatusCode)
	}
	cookie = f.signIn("alice@example.com")
	for i := 0; i < 20; i++ { // keeps it active by use, but the absolute lifetime ends it
		f.now = f.now.Add(25 * time.Minute)
		f.do(http.MethodGet, "/account", nil, cookie)
	}
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("session past its absolute lifetime: %d", resp.StatusCode)
	}
}

func TestHTMLOutputIsEscaped(t *testing.T) {
	f := newFixture(t, nil)
	_, body := f.do(http.MethodPost, "/login", url.Values{"email": {`"><script>alert(1)</script>`}}, "")
	if strings.Contains(body, "<script>") {
		t.Fatal("unescaped markup in the start page")
	}
}

func TestSuspendedAccountSignsInButGetsNoToken(t *testing.T) {
	f := newFixture(t, nil)
	acc, _ := f.svc.CreateAccount(f.ctx, f.admin, "alice@example.com", false)
	if err := f.svc.Suspend(f.ctx, f.admin, acc.ID); err != nil {
		t.Fatal(err)
	}
	cookie := f.signIn("alice@example.com")
	_, body := f.do(http.MethodGet, "/account", nil, cookie)
	if !strings.Contains(body, "gesperrt") {
		t.Fatal("suspension not shown")
	}
	csrf := f.csrfOf(cookie)
	_, body = f.do(http.MethodPost, "/account/token", url.Values{"csrf": {csrf}}, cookie)
	if !strings.Contains(body, "nicht aktiv") {
		t.Fatal("suspended account got a token")
	}
}

func TestAdminRemovalEndsTheSession(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	accs := f.mustAccountOf(cookie)
	if err := f.svc.Remove(f.ctx, f.admin, accs, false); err != nil {
		t.Fatal(err)
	}
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != http.StatusSeeOther {
		t.Fatalf("session of a removed account: %d", resp.StatusCode)
	}
}

// mustAccountOf returns the account ID of a session (through the portal's own lookup).
func (f *fixture) mustAccountOf(cookie string) string {
	f.t.Helper()
	v, ok := f.p.sess.get(cookie, f.now)
	if !ok {
		f.t.Fatal("no session")
	}
	return v.accountID
}

func TestSelfDeletionRemovesEverythingAndTheCooldownApplies(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	csrf := f.csrfOf(cookie)
	resp, body := f.do(http.MethodPost, "/account/delete", url.Values{"csrf": {csrf}}, cookie)
	if resp.StatusCode != http.StatusOK || !strings.Contains(body, "gelöscht") {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	if resp, _ := f.do(http.MethodGet, "/account", nil, cookie); resp.StatusCode != http.StatusSeeOther {
		t.Fatal("session survived the deletion")
	}
	before := len(f.mail.all())
	f.do(http.MethodPost, "/login", url.Values{"email": {"alice@example.com"}}, "")
	token := tokenFromMail(t, waitMails(t, f.mail, before+1)[before].body)
	if _, body := f.do(http.MethodPost, "/confirm", url.Values{"t": {token}}, ""); !strings.Contains(body, "vor Kurzem gelöscht") {
		t.Fatal("cooldown not applied to a new registration")
	}
}

func TestChangeNotificationGoesToTheContactAddress(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	before := len(f.mail.all())
	csrf := f.csrfOf(cookie)
	f.do(http.MethodPost, "/account/token", url.Values{"csrf": {csrf}}, cookie)
	mails := waitMails(t, f.mail, before+1)
	last := mails[len(mails)-1]
	if last.to != "alice@example.com" || !strings.Contains(last.subject, "Änderung") {
		t.Fatalf("notification = %+v", last)
	}
	if strings.Contains(last.body, "@") {
		t.Fatal("address in the notification body")
	}
}

func TestDisposableListCoversSubdomains(t *testing.T) {
	d, err := ParseDisposable(strings.NewReader("# list\nMailinator.test.\n\n"))
	if err != nil {
		t.Fatal(err)
	}
	for domain, want := range map[string]bool{"mailinator.test": true, "a.mailinator.test": true, "xmailinator.test": false, "example.com": false} {
		if d.Listed(domain) != want {
			t.Fatalf("Listed(%q) = %v", domain, !want)
		}
	}
}

func TestPortalNeedsHTTPSPublicURL(t *testing.T) {
	f := newFixture(t, nil)
	if _, err := New(Config{PublicURL: "http://portal.example.org"}, f.svc, f.st, f.keys); err == nil {
		t.Fatal("http public URL accepted")
	}
	if _, err := New(Config{PublicURL: "https://portal.example.org/path"}, f.svc, f.st, f.keys); err == nil {
		t.Fatal("public URL with a path accepted")
	}
}

// blockingMailer holds every mail until release is closed, so the queue stays full.
type blockingMailer struct {
	release chan struct{}
	sent    fakeMailer
}

func (b *blockingMailer) Send(ctx context.Context, to, subject, body string) error {
	select {
	case <-b.release:
	case <-ctx.Done():
		return ctx.Err()
	}
	return b.sent.Send(ctx, to, subject, body)
}

func TestFullQueueRefusesMailAndLeavesNoLink(t *testing.T) {
	bm := &blockingMailer{release: make(chan struct{})}
	f := newFixture(t, func(c *Config) { c.Mailer = bm; c.QueueSize = 1 })
	// First mail: taken by the sender, which blocks. Second: waits in the one slot. Third: refused.
	for _, email := range []string{"a@example.com", "b@example.org", "c@example.net"} {
		resp, _ := f.do(http.MethodPost, "/login", url.Values{"email": {email}}, "")
		if resp.StatusCode != http.StatusOK {
			t.Fatalf("status %d", resp.StatusCode)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !f.p.queue.Refuses(false) {
		t.Fatal("queue not full")
	}
	close(bm.release)
	waitMails(t, &bm.sent, 2)
	time.Sleep(30 * time.Millisecond)
	if n := len(bm.sent.all()); n != 2 {
		t.Fatalf("mails delivered = %d, want 2 (the refused one never leaves)", n)
	}
}

// ------------------------------------------------------------ SMTP

// fakeSMTP is a relay that offers STARTTLS and accepts one mail after the handshake.
type fakeSMTP struct {
	ln       net.Listener
	withTLS  bool
	received chan string
}

func startFakeSMTP(t *testing.T, cert *tls.Config, withTLS bool) *fakeSMTP {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSMTP{ln: ln, withTLS: withTLS, received: make(chan string, 4)}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go f.serve(c, cert)
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return f
}

func (f *fakeSMTP) serve(c net.Conn, cert *tls.Config) {
	defer c.Close()
	w := func(s string) { _, _ = io.WriteString(c, s+"\r\n") }
	buf := make([]byte, 0, 4096)
	read := func() string {
		tmp := make([]byte, 1)
		for {
			n, err := c.Read(tmp)
			if err != nil || n == 0 {
				return string(buf)
			}
			buf = append(buf, tmp[0])
			if len(buf) >= 2 && string(buf[len(buf)-2:]) == "\r\n" {
				line := string(buf)
				buf = buf[:0]
				return line
			}
		}
	}
	w("220 relay ready")
	for {
		line := strings.TrimRight(read(), "\r\n")
		switch {
		case strings.HasPrefix(line, "EHLO"), strings.HasPrefix(line, "HELO"):
			if f.withTLS {
				w("250-relay")
				w("250 STARTTLS")
			} else {
				w("250 relay")
			}
		case line == "STARTTLS":
			w("220 go ahead")
			tc := tls.Server(c, cert)
			if err := tc.Handshake(); err != nil {
				return
			}
			c = tc
			buf = buf[:0]
		case strings.HasPrefix(line, "MAIL"), strings.HasPrefix(line, "RCPT"):
			w("250 ok")
		case line == "DATA":
			w("354 end with dot")
			var data strings.Builder
			for {
				l := strings.TrimRight(read(), "\r\n")
				if l == "." {
					break
				}
				data.WriteString(l + "\n")
			}
			f.received <- data.String()
			w("250 queued")
		case line == "QUIT":
			w("221 bye")
			return
		default:
			w("502 unknown")
		}
	}
}

func TestSMTPMailerUsesSTARTTLSAndRefusesARelayWithoutIt(t *testing.T) {
	ca, err := pki.NewCA("smtp-test")
	if err != nil {
		t.Fatal(err)
	}
	der, key, err := ca.IssueServer(pki.Identity{Master: "smtp-test", Role: pki.RoleMaster, Zone: "-", ID: "smtp-test"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sc := &pki.ServerCert{}
	if err := sc.Set(der, key, ca.DER()); err != nil {
		t.Fatal(err)
	}
	serverTLS := &tls.Config{MinVersion: tls.VersionTLS13, GetCertificate: func(*tls.ClientHelloInfo) (*tls.Certificate, error) {
		return &tls.Certificate{Certificate: [][]byte{der, ca.DER()}, PrivateKey: key}, nil
	}}
	pool := x509.NewCertPool()
	pool.AddCert(mustParse(t, ca.DER()))
	relay := startFakeSMTP(t, serverTLS, true)
	port := relay.ln.Addr().(*net.TCPAddr).Port
	m, err := NewSMTPMailer(SMTPConfig{Host: "localhost", Port: port, From: "portal@example.org", RootCAs: pool, Timeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Send(context.Background(), "alice@example.com", "Betreff ä", "Hallo\nLink"); err != nil {
		t.Fatalf("send over STARTTLS: %v", err)
	}
	msg := <-relay.received
	if !strings.Contains(msg, "To: alice@example.com") || !strings.Contains(msg, "Subject: =?utf-8?") {
		t.Fatalf("message = %q", msg)
	}
	if m.Classical() != 0 {
		t.Fatalf("classical connections = %d", m.Classical())
	}

	plain := startFakeSMTP(t, serverTLS, false)
	pm, _ := NewSMTPMailer(SMTPConfig{Host: "localhost", Port: plain.ln.Addr().(*net.TCPAddr).Port, From: "portal@example.org", RootCAs: pool, Timeout: 5 * time.Second})
	if err := pm.Send(context.Background(), "alice@example.com", "x", "y"); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Fatalf("relay without STARTTLS accepted: %v", err)
	}
}

func mustParse(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// ------------------------------------------------------------ OIDC

// fakeIdP is an identity provider with an ES256 key. It runs over plain HTTP on loopback: tests only.
type fakeIdP struct {
	srv           *httptest.Server
	key           *ecdsa.PrivateKey
	nonce         string
	sub           string
	email         string
	verify        *bool
	mutate        func(claims map[string]any) // changes the claims of the next ID token
	forged        string                      // if set, returned as the ID token as it is
	signer        *ecdsa.PrivateKey           // if set, signs the ID token instead of key
	unsigned      bool                        // alg none
	failDiscovery bool
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeIdP{key: key, sub: "user-1", email: "alice@example.com"}
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		if f.failDiscovery {
			http.Error(w, "down", http.StatusInternalServerError)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.srv.URL, "authorization_endpoint": f.srv.URL + "/auth", "token_endpoint": f.srv.URL + "/token",
			"jwks_uri": f.srv.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"ES256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"keys": []any{map[string]any{
			"kty": "EC", "crv": "P-256", "alg": "ES256", "use": "sig", "kid": "k1",
			"x": b64(key.X), "y": b64(key.Y),
		}}})
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, _ *http.Request) {
		claims := map[string]any{
			"iss": f.srv.URL, "sub": f.sub, "aud": "client-1", "nonce": f.nonce,
			"exp": time.Now().Add(time.Hour).Unix(), "iat": time.Now().Unix(), "email": f.email,
		}
		if f.verify != nil {
			claims["email_verified"] = *f.verify
		}
		if f.mutate != nil {
			f.mutate(claims)
		}
		idToken := f.forged
		if idToken == "" {
			idToken = f.jwt(claims)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": "at", "token_type": "Bearer", "expires_in": 3600, "id_token": idToken,
		})
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	return f
}

func b64(n *big.Int) string {
	b := make([]byte, 32)
	n.FillBytes(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// jwt signs claims with ES256 (JWS compact form).
func (f *fakeIdP) jwt(claims map[string]any) string {
	if f.unsigned {
		h, _ := json.Marshal(map[string]string{"alg": "none", "typ": "JWT"})
		p, _ := json.Marshal(claims)
		return base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p) + "."
	}
	key := f.key
	if f.signer != nil {
		key = f.signer
	}
	return signES256(key, claims)
}

// signES256 returns claims signed with key as a JWS compact token.
func signES256(key *ecdsa.PrivateKey, claims map[string]any) string {
	h, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1", "typ": "JWT"})
	p, _ := json.Marshal(claims)
	signed := base64.RawURLEncoding.EncodeToString(h) + "." + base64.RawURLEncoding.EncodeToString(p)
	digest := sha256.Sum256([]byte(signed))
	r, s, _ := ecdsa.Sign(rand.Reader, key, digest[:])
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signed + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// oidcLogin runs start and callback against the portal; the state and cookie come from the start response.
// signedIn reports whether an OIDC callback signed the owner in: it sets the session cookie. The answer is a page
// of this site, not a redirect, so the status says nothing.
func signedIn(resp *http.Response) bool {
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie && c.Value != "" {
			return true
		}
	}
	return false
}

func (f *fixture) oidcLogin(idp *fakeIdP) (*http.Response, string) {
	f.t.Helper()
	resp, _ := f.do(http.MethodGet, "/oidc/test/start", nil, "")
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil {
		f.t.Fatalf("start: %v", err)
	}
	idp.nonce = loc.Query().Get("nonce")
	var binding string
	for _, c := range resp.Cookies() {
		if c.Name == OIDCCookie {
			binding = c.Value
		}
	}
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/oidc/callback?state="+url.QueryEscape(loc.Query().Get("state"))+"&code=code-1", nil)
	req.AddCookie(&http.Cookie{Name: OIDCCookie, Value: binding})
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	out, err := client.Do(req)
	if err != nil {
		f.t.Fatal(err)
	}
	defer out.Body.Close()
	b, _ := io.ReadAll(out.Body)
	return out, string(b)
}

func oidcFixture(t *testing.T, idp *fakeIdP, mut func(*OIDCProvider)) *fixture {
	t.Helper()
	pc := OIDCProvider{Name: "test", Issuer: idp.srv.URL, ClientID: "client-1", ClientSecret: "s",
		AllowedDomains: []string{"example.com"}, allowLoopback: true, allowHTTP: true}
	if mut != nil {
		mut(&pc)
	}
	f := newFixture(t, func(c *Config) { c.OIDC = []OIDCProvider{pc} })
	f.p.oidc.refresh(f.ctx, f.now)
	if !f.p.oidc.providers["test"].ready {
		t.Fatal("provider not discovered")
	}
	return f
}

func TestOIDCSignInCreatesTheAccountOnceAndBindsTheSubject(t *testing.T) {
	idp := newFakeIdP(t)
	f := oidcFixture(t, idp, nil)
	idp.verify = ptrBool(true)
	resp, _ := f.oidcLogin(idp)
	if !signedIn(resp) {
		t.Fatalf("callback: %d", resp.StatusCode)
	}
	acc, err := f.st.AccessAccountByOIDC(f.ctx, f.keys.OIDCHash(idp.srv.URL, "user-1"))
	if err != nil || acc.Masked != "a***@e***.com" {
		t.Fatalf("account for the subject: %+v %v", acc, err)
	}
	// The next login lands in the same account.
	resp, _ = f.oidcLogin(idp)
	if !signedIn(resp) {
		t.Fatalf("second login: %d", resp.StatusCode)
	}
	// A different subject with the same address is refused and creates nothing.
	idp.sub = "user-2"
	if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("second subject for the same address accepted")
	}
}

func TestOIDCRefusalsCreateNothing(t *testing.T) {
	cases := []struct {
		name     string
		verified *bool
		email    string
		allowed  []string
		disposed bool
	}{
		{"unverified email", ptrBool(false), "alice@example.com", []string{"example.com"}, false},
		{"missing email_verified", nil, "alice@example.com", []string{"example.com"}, false},
		{"domain not allowed", ptrBool(true), "alice@other.test", []string{"example.com"}, false},
		{"disposable domain", ptrBool(true), "alice@mailinator.test", []string{"*"}, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			idp := newFakeIdP(t)
			idp.verify, idp.email = c.verified, c.email
			f := oidcFixture(t, idp, func(o *OIDCProvider) { o.AllowedDomains = c.allowed })
			if c.disposed {
				f.p.cfg.Disposable, _ = ParseDisposable(strings.NewReader("mailinator.test\n"))
			}
			_, body := f.oidcLogin(idp)
			if !strings.Contains(body, "fehlgeschlagen") {
				t.Fatalf("refused page missing: %q", body)
			}
			if n, _ := f.st.AccessAccountByOIDC(f.ctx, f.keys.OIDCHash(idp.srv.URL, "user-1")); n.ID != "" {
				t.Fatal("account created for a refused sign-in")
			}
		})
	}
}

func TestOIDCForgedStateAndNonceAreRefused(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	// A callback without the start is refused (unknown state).
	if _, body := f.do(http.MethodGet, "/oidc/callback?state=forged&code=x", nil, ""); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("unknown state accepted")
	}
	// A nonce that the provider did not get from the request is refused.
	idp.nonce = "other"
	resp, _ := f.do(http.MethodGet, "/oidc/test/start", nil, "")
	loc, _ := url.Parse(resp.Header.Get("Location"))
	var binding string
	for _, c := range resp.Cookies() {
		if c.Name == OIDCCookie {
			binding = c.Value
		}
	}
	req, _ := http.NewRequest(http.MethodGet, f.srv.URL+"/oidc/callback?state="+url.QueryEscape(loc.Query().Get("state"))+"&code=x", nil)
	req.AddCookie(&http.Cookie{Name: OIDCCookie, Value: binding})
	out, _ := http.DefaultClient.Do(req)
	b, _ := io.ReadAll(out.Body)
	_ = out.Body.Close()
	if !strings.Contains(string(b), "fehlgeschlagen") {
		t.Fatal("nonce mismatch accepted")
	}
	// The binding cookie of another browser is refused.
	resp, _ = f.do(http.MethodGet, "/oidc/test/start", nil, "")
	loc, _ = url.Parse(resp.Header.Get("Location"))
	req, _ = http.NewRequest(http.MethodGet, f.srv.URL+"/oidc/callback?state="+url.QueryEscape(loc.Query().Get("state"))+"&code=x", nil)
	req.AddCookie(&http.Cookie{Name: OIDCCookie, Value: "stolen"})
	out, _ = http.DefaultClient.Do(req)
	b, _ = io.ReadAll(out.Body)
	_ = out.Body.Close()
	if !strings.Contains(string(b), "fehlgeschlagen") {
		t.Fatal("state used from another browser")
	}
}

func TestOIDCBannedSubjectBlocksTheLogin(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	acc, err := f.svc.CreateAccount(f.ctx, f.admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.BindOIDC(f.ctx, f.admin, acc.ID, f.keys.OIDCHash(idp.srv.URL, "user-1")); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, f.admin, acc.ID, true); err != nil {
		t.Fatal(err)
	}
	if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("banned subject signed in")
	}
}

func ptrBool(b bool) *bool { return &b }

// ------------------------------------------------------------ listener

// The browser listener is an external path: classical key exchange is counted, not refused.
func TestBrowserListenerCountsClassicalConnections(t *testing.T) {
	ca, err := pki.NewCA("portal-listener")
	if err != nil {
		t.Fatal(err)
	}
	der, key, err := ca.IssueServer(pki.Identity{Master: "portal-listener", Role: pki.RoleMaster, Zone: "-", ID: "portal-listener"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	leaf := &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
	certs := &Certs{}
	certs.cur.Store(leaf)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var count ClassicalCount
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- Serve(ctx, ln, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) }), certs, &count, nil)
	}()
	pool := x509.NewCertPool()
	pool.AddCert(mustParse(t, ca.DER()))
	client := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "localhost",
		CurvePreferences: []tls.CurveID{tls.X25519}}}}
	resp, err := client.Get(fmt.Sprintf("https://%s/", ln.Addr().String()))
	if err != nil {
		t.Fatalf("classical client refused by the browser listener: %v", err)
	}
	_ = resp.Body.Close()
	if count.Load() != 1 {
		t.Fatalf("classical connections counted = %d", count.Load())
	}
	cancel()
	<-done
}

// A known subject that shows another address is refused; the account keeps its address.
func TestOIDCSubjectWithAnotherAddressIsRefused(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	if resp, _ := f.oidcLogin(idp); !signedIn(resp) {
		t.Fatalf("first login: %d", resp.StatusCode)
	}
	idp.email = "alice@example.org"
	if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("subject with another address signed in")
	}
	// Only the notice of the first binding goes out; the refused sign-in sends nothing.
	if n := len(waitMails(t, f.mail, 1)); n != 1 {
		t.Fatalf("mails = %d, want 1", n)
	}
}

// A provider answer above the cap fails the request instead of being read in full.
func TestOversizedProviderAnswerFails(t *testing.T) {
	big := &limitedBody{rc: io.NopCloser(strings.NewReader(strings.Repeat("x", 2<<20))), left: maxProviderBytes}
	b, err := io.ReadAll(big)
	if err == nil || len(b) != maxProviderBytes {
		t.Fatalf("read %d bytes, err %v", len(b), err)
	}
}
