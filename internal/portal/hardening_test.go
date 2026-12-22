package portal

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

func TestNoAdminRoutesOnThePortalListener(t *testing.T) {
	f := newFixture(t, nil)
	for _, path := range []string{"/admin", "/api/v1/access/accounts", "/api/v1/zones", "/accounts"} {
		if resp, _ := f.do(http.MethodGet, path, nil, ""); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("GET %s: %d, want 404", path, resp.StatusCode)
		}
		if resp, _ := f.do(http.MethodPost, path, url.Values{}, ""); resp.StatusCode != http.StatusNotFound {
			t.Fatalf("POST %s: %d, want 404", path, resp.StatusCode)
		}
	}
}

func TestNewSessionAtLoginAndForeignSessionsRefused(t *testing.T) {
	f := newFixture(t, nil)
	first := f.signIn("alice@example.com")
	second := f.signIn("alice@example.com")
	if first == second {
		t.Fatal("the session ID did not change between two logins")
	}
	// A session ID that the portal never issued is refused, even when it is well formed.
	if resp, _ := f.do(http.MethodGet, "/account", nil, "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"); resp.StatusCode == http.StatusOK {
		t.Fatal("foreign session ID accepted")
	}
	// Fixation: a cookie the browser had before the login is not kept as the session.
	req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/login", strings.NewReader("email=bob%40example.com"))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	if _, err := http.DefaultClient.Do(req); err != nil {
		t.Fatal(err)
	}
	mails := waitMails(t, f.mail, 3) // alice twice, then bob
	token := tokenFromMail(t, mails[2].body)
	body := url.Values{"t": {token}}
	creq, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/confirm", strings.NewReader(body.Encode()))
	creq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	creq.AddCookie(&http.Cookie{Name: SessionCookie, Value: second})
	resp, err := (&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}).Do(creq)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if got := sessionOf(t, resp); got == second {
		t.Fatal("the login kept the cookie the browser had before")
	}
}

// failingRelay is a mailer whose deliveries fail, like an SMTP relay that is down.
func TestFailingRelayNeverBlocksAnAction(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	csrf := f.csrfOf(cookie)
	f.mail.mu.Lock()
	f.mail.fail = errors.New("relay down")
	f.mail.mu.Unlock()
	f.do(http.MethodPost, "/account/token", url.Values{"csrf": {csrf}}, cookie)
	resp, _ := f.do(http.MethodPost, "/account/delete", url.Values{"csrf": {csrf}}, cookie)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("self-deletion with a failing relay: %d", resp.StatusCode)
	}
	accs, err := f.svc.AccountPage(f.ctx, "", 100)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range accs {
		if a.Status != store.AccessRemoved {
			t.Fatalf("account %s not removed: %s", a.ID, a.Status)
		}
	}
}

// pausingStore pauses the first read of an account after a round is armed. The read is the snapshot that a
// self-deletion takes; a suspension that runs in the pause must not be able to succeed on that snapshot.
type pausingStore struct {
	store.AccessStore
	armed   atomic.Bool
	read    chan struct{}
	release chan struct{}
}

func (p *pausingStore) AccessAccount(ctx context.Context, id string) (store.AccessAccount, error) {
	a, err := p.AccessStore.AccessAccount(ctx, id)
	if p.armed.CompareAndSwap(true, false) {
		close(p.read)
		<-p.release
	}
	return a, err
}

// Suspension and self-deletion of one account never both succeed, even when the self-deletion reads its snapshot
// first and the suspension runs in between: the service lock makes the suspension wait for the self-deletion.
func TestSuspensionAndSelfDeletionNeverBothSucceed(t *testing.T) {
	ps := &pausingStore{}
	f := newFixtureWith(t, nil, func(st store.AccessStore) store.AccessStore { ps.AccessStore = st; return ps })
	for i := range 3 {
		acc, err := f.svc.CreateAccount(f.ctx, f.admin, fmt.Sprintf("race%d@example.com", i), false)
		if err != nil {
			t.Fatal(err)
		}
		ps.read, ps.release = make(chan struct{}), make(chan struct{})
		ps.armed.Store(true)
		var okSuspend, okDelete atomic.Bool
		deleted := make(chan struct{})
		go func() {
			defer close(deleted)
			okDelete.Store(f.svc.SelfDelete(f.ctx, acc.ID) == nil)
		}()
		<-ps.read
		suspended := make(chan struct{})
		go func() {
			defer close(suspended)
			okSuspend.Store(f.svc.Suspend(f.ctx, f.admin, acc.ID) == nil)
		}()
		// Without the lock the suspension finishes at once while the self-deletion is paused.
		select {
		case <-suspended:
		case <-time.After(200 * time.Millisecond):
		}
		close(ps.release)
		<-deleted
		<-suspended
		if okSuspend.Load() && okDelete.Load() {
			t.Fatalf("round %d: suspension and self-deletion both succeeded", i)
		}
	}
}

func TestPlainAddressIsInNoAuditAPIOrLog(t *testing.T) {
	var logs bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(old) })

	f := newFixture(t, nil)
	f.signIn("secret.person@example.com")
	f.do(http.MethodPost, "/login", url.Values{"email": {"secret.person@example.com"}}, "")
	f.svc.CreateAccount(f.ctx, f.admin, "secret.person@example.com", false) // refused: exists

	for _, needle := range []string{"secret.person", "example.com"} {
		events, err := f.st.AuditEvents(f.ctx, store.AuditFilter{}, 500, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, e := range events {
			if strings.Contains(string(e.Details)+e.Target+e.Actor+e.Action, needle) {
				t.Fatalf("audit event %s carries %q", e.Action, needle)
			}
		}
		accs, err := f.svc.AccountPage(f.ctx, "", 100)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := json.Marshal(accs)
		if strings.Contains(string(b), needle) {
			t.Fatalf("admin API page carries %q", needle)
		}
	}
	if strings.Contains(logs.String(), "secret.person") {
		t.Fatalf("log carries the address: %s", logs.String())
	}
}

func TestSecurityHeadersOnTimeoutAnswers(t *testing.T) {
	slow := http.HandlerFunc(func(http.ResponseWriter, *http.Request) { time.Sleep(200 * time.Millisecond) })
	srv := httptest.NewServer(withSecurity(20*time.Millisecond, slow))
	t.Cleanup(srv.Close)
	resp, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("timeout answer: %d", resp.StatusCode)
	}
	for name, want := range map[string]string{"Content-Security-Policy": csp, "Cache-Control": "no-store", "X-Content-Type-Options": "nosniff"} {
		if got := resp.Header.Get(name); got != want {
			t.Fatalf("%s on the timeout answer = %q", name, got)
		}
	}
}

func TestRateLimitedClientDoesNotUseUpAForeignAddressBudget(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")} })
	post := func(xff, email string) {
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/login", strings.NewReader(url.Values{"email": {email}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("X-Forwarded-For", xff)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
	}
	// Client A exhausts its address limit with another address; its refused requests for alice are not charged.
	for range 30 {
		post("198.51.100.7", "dave@example.com")
	}
	for range 10 {
		post("198.51.100.7", "alice@example.com")
	}
	// Client B, a stranger to A, still gets alice's three links.
	for range 3 {
		post("203.0.113.9", "alice@example.com")
	}
	waitMails(t, f.mail, 6) // three for dave, three for alice
	time.Sleep(30 * time.Millisecond)
	got := 0
	for _, m := range f.mail.all() {
		if m.to == "alice@example.com" {
			got++
		}
	}
	if got != 3 {
		t.Fatalf("links for alice from the foreign client: %d, want 3", got)
	}
}

func TestIdleConnectionsAreClosed(t *testing.T) {
	ca, err := pki.NewCA("portal-idle")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	certPath, keyPath, _ := certPair(t, ca, dir, "idle")
	certs, err := LoadCerts(certPath, keyPath)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = Serve(ctx, ln, http.NotFoundHandler(), certs, nil, nil) }()
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	// A connection that sends nothing is closed by the server (header read timeout 10 s). Only the close
	// counts: a read that runs into our own deadline means the connection is still open.
	_ = conn.SetReadDeadline(time.Now().Add(15 * time.Second))
	_, err = conn.Read(make([]byte, 1))
	var ne net.Error
	if err == nil || errors.As(err, &ne) && ne.Timeout() {
		t.Fatalf("idle connection still open: %v", err)
	}
}
