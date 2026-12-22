package portal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// SessionCookie is the cookie of the signed-in owner. The __Host- prefix binds it to this origin.
const SessionCookie = "__Host-swb_portal"

// Config is the [access.portal] configuration.
type Config struct {
	PublicURL   string        // https://host[:port]: origin of the pages, forms and OIDC redirects
	LinkTTL     time.Duration // lifetime of a sign-in link (default 15 min)
	SessionTTL  time.Duration // absolute lifetime of a session (default 8 h)
	SessionIdle time.Duration // idle lifetime of a session (default 30 min)
	MaxSessions int           // sessions held at once (default 10000)
	QueueSize   int           // mails waiting for delivery (default 256)
	MailPerHour int           // sign-in mails per hour, in total (default 500; notifications are not limited)
	Disposable  *Disposable   // nil: no disposable domain check
	Mailer      Mailer        // nil: no sign-in links, OIDC only
	OIDC        []OIDCProvider
	// TrustedProxies are the reverse proxies whose X-Forwarded-For names the client. Without them all clients
	// share the address of the proxy.
	TrustedProxies []netip.Prefix
}

// Portal is the public web side of the access master. Its handler is served on its own listener.
type Portal struct {
	cfg    Config
	svc    *access.Service
	st     store.AccessStore
	keys   *access.Keys
	rules  access.Rules
	queue  *Queue
	sess   *sessions
	lim    limits
	oidc   *oidcState
	tpl    templates
	origin string
	now    func() time.Time
	// refusals throttles the audit of refused sign-ins per identity.
	refusals *refusalAudit
	// linkJobs holds the sign-in links to work on after their answer; runLinks works them off (see requestLink).
	linkJobs chan linkJob
}

// limits are the rate limits of the portal (per source address, per network, per address, per account).
type limits struct {
	request  *access.Limiter // all requests of an address, per minute
	linkIP   *access.Limiter
	linkNet  *access.Limiter
	linkAddr *access.Limiter
	domain   *access.Limiter // alarm only: sign-in links per target domain
	token    *access.Limiter // enrollment tokens per account
	newOIDC  *access.Limiter // new accounts from OIDC per source address
}

// New creates the portal. svc must be created with the hooks of the portal (see Hooks).
func New(cfg Config, svc *access.Service, st store.AccessStore, keys *access.Keys) (*Portal, error) {
	u, err := url.Parse(cfg.PublicURL)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.Path != "" {
		return nil, errors.New("portal: public_url must be https://host[:port] without a path")
	}
	if cfg.LinkTTL <= 0 {
		cfg.LinkTTL = 15 * time.Minute
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 8 * time.Hour
	}
	if cfg.SessionIdle <= 0 {
		cfg.SessionIdle = 30 * time.Minute
	}
	if cfg.MaxSessions <= 0 {
		cfg.MaxSessions = 10_000
	}
	if cfg.QueueSize <= 0 {
		cfg.QueueSize = 256
	}
	if cfg.MailPerHour <= 0 {
		cfg.MailPerHour = 500
	}
	linkNet, linkNetBurst := access.PerHour(60)
	linkAddr, linkAddrBurst := access.PerHour(3)
	linkIP, linkIPBurst := access.PerHour(10)
	domain, domainBurst := access.PerHour(60)
	token, tokenBurst := access.PerHour(6)
	newOIDC, newOIDCBurst := access.PerHour(10)
	req, reqBurst := access.PerMinute(120)
	p := &Portal{
		cfg: cfg, svc: svc, st: st, keys: keys, rules: svc.Rules(), origin: cfg.PublicURL, now: time.Now,
		refusals: &refusalAudit{last: map[[32]byte]time.Time{}},
		linkJobs: make(chan linkJob, maxLinkJobs),
		sess:     newSessions(cfg.MaxSessions, cfg.SessionTTL, cfg.SessionIdle),
		lim: limits{
			request:  access.NewLimiter(req, reqBurst),
			linkIP:   access.NewLimiter(linkIP, linkIPBurst),
			linkNet:  access.NewLimiter(linkNet, linkNetBurst),
			linkAddr: access.NewLimiter(linkAddr, linkAddrBurst),
			domain:   access.NewLimiter(domain, domainBurst),
			token:    access.NewLimiter(token, tokenBurst),
			newOIDC:  access.NewLimiter(newOIDC, newOIDCBurst),
		},
	}
	if p.tpl, err = newTemplates(); err != nil {
		return nil, err
	}
	if cfg.Mailer != nil {
		p.queue = NewQueue(cfg.Mailer, cfg.QueueSize)
		p.queue.setHourly(cfg.MailPerHour)
	}
	if len(cfg.OIDC) > 0 {
		if p.oidc, err = newOIDCState(cfg.OIDC, cfg.PublicURL); err != nil {
			return nil, err
		}
	}
	return p, nil
}

// Hooks returns the notifications of the access master for this portal: change mails and the end of
// sessions. Set them with access.Service.SetHooks.
func (p *Portal) Hooks() access.Hooks {
	return access.Hooks{Notify: p.notify, EndSessions: p.sess.endAccount}
}

// Run delivers mails and discovers the OIDC providers until ctx ends.
func (p *Portal) Run(ctx context.Context) {
	if p.oidc != nil {
		go p.runOIDC(ctx)
	}
	go p.runLinks(ctx)
	if p.queue != nil {
		p.queue.Run(ctx)
	}
}

// Handler is the portal's HTTP handler. Every response carries the security headers; pages are not cached.
func (p *Portal) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", p.index)
	mux.HandleFunc("POST /login", p.loginPost)
	mux.HandleFunc("GET /confirm", p.confirmGet)
	mux.HandleFunc("POST /confirm", p.confirmPost)
	mux.HandleFunc("GET /account", p.accountGet)
	mux.HandleFunc("POST /account/token", p.tokenPost)
	mux.HandleFunc("POST /account/invalidate", p.invalidatePost)
	mux.HandleFunc("POST /account/revoke", p.revokePost)
	mux.HandleFunc("GET /account/delete", p.deleteGet)
	mux.HandleFunc("POST /account/delete", p.deletePost)
	mux.HandleFunc("POST /logout", p.logoutPost)
	mux.HandleFunc("GET /style.css", styleCSS)
	if p.oidc != nil {
		mux.HandleFunc("GET /oidc/{name}/start", p.oidcStart)
		mux.HandleFunc("GET /oidc/callback", p.oidcCallback)
	}
	return withSecurity(requestTimeout, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, bad := p.clientAddr(r); bad {
			// A malformed forwarded address is refused before any limit counts it.
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if _, pattern := mux.Handler(r); pattern == "" {
			p.notFound(w)
			return
		}
		if r.Method == http.MethodPost && !p.sourceOK(r) {
			p.writeHTML(w, http.StatusForbidden, p.render(lang(r), "denied", nil))
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 16<<10)
		mux.ServeHTTP(w, r)
	}))
}

// requestTimeout bounds one request; the answer of a timeout carries the security headers too.
const requestTimeout = 15 * time.Second

// withSecurity puts the security headers on every answer, timeouts included, and bounds the handler's time.
func withSecurity(timeout time.Duration, next http.Handler) http.Handler {
	return securityHeaders(http.TimeoutHandler(next, timeout, ""))
}

// securityHeaders sets the headers of every response: a strict CSP and no caching of pages.
func securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		// same-origin, not no-referrer: no-referrer makes browsers send "Origin: null" with own form posts.
		h.Set("Referrer-Policy", "same-origin")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cache-Control", "no-store")
		next.ServeHTTP(w, r)
	})
}

// csp allows only the own stylesheet and own forms; nothing embeds the portal.
const csp = "default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"

// sourceOK refuses form posts whose Origin is another site (cross-site request forgery, second line of defence
// beside the CSRF token).
func (p *Portal) sourceOK(r *http.Request) bool {
	o := r.Header.Get("Origin")
	return o == "" || o == p.origin
}

// newToken returns n random bytes, base64url without padding.
func newToken(n int) (string, []byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", nil, err
	}
	return base64.RawURLEncoding.EncodeToString(b), b, nil
}

// clientAddr returns the address of the client. If the TCP peer is a trusted proxy, it is the first untrusted
// address of X-Forwarded-For read from the right. bad reports a malformed entry in such a header.
func (p *Portal) clientAddr(r *http.Request) (addr netip.Addr, bad bool) {
	peer := netip.IPv4Unspecified()
	if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
		peer = ap.Addr().Unmap()
	}
	if !trusted(p.cfg.TrustedProxies, peer) {
		return peer, false
	}
	var entries []string
	for _, line := range r.Header.Values("X-Forwarded-For") {
		entries = append(entries, strings.Split(line, ",")...)
	}
	for i := len(entries) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(entries[i]))
		if err != nil {
			return peer, true
		}
		if a = a.Unmap(); !trusted(p.cfg.TrustedProxies, a) {
			return a, false
		}
	}
	return peer, false
}

func trusted(proxies []netip.Prefix, a netip.Addr) bool {
	for _, p := range proxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- sessions

// session is one signed-in owner. Only a hash of the cookie is kept.
type session struct {
	accountID string
	csrf      string
	created   time.Time
	seen      time.Time
}

type sessions struct {
	mu   sync.Mutex
	m    map[[32]byte]*session
	max  int
	ttl  time.Duration
	idle time.Duration
}

// maxSessionsPerAccount is the number of sessions one account holds at once.
const maxSessionsPerAccount = 5

func newSessions(max int, ttl, idle time.Duration) *sessions {
	return &sessions{m: map[[32]byte]*session{}, max: max, ttl: ttl, idle: idle}
}

func cookieKey(cookie string) [32]byte {
	return sha256.Sum256([]byte("swarmblock portal session v1 " + cookie))
}

// create starts a new session with a new cookie; an old session of the browser is never reused.
func (s *sessions) create(accountID string, now time.Time) (cookie, csrf string, err error) {
	cookie, _, err = newToken(32)
	if err != nil {
		return "", "", err
	}
	csrf, _, err = newToken(32)
	if err != nil {
		return "", "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if !s.live(v, now) {
			delete(s.m, k)
		}
	}
	// The oldest sessions give way: first those of the account, then the oldest of all.
	var mine []*session
	var keys [][32]byte
	for k, v := range s.m {
		if v.accountID == accountID {
			keys = append(keys, k)
			mine = append(mine, v)
		}
	}
	for len(mine) >= maxSessionsPerAccount {
		oldest := 0
		for i := range mine {
			if mine[i].created.Before(mine[oldest].created) {
				oldest = i
			}
		}
		delete(s.m, keys[oldest])
		keys = append(keys[:oldest], keys[oldest+1:]...)
		mine = append(mine[:oldest], mine[oldest+1:]...)
	}
	for len(s.m) >= s.max {
		var oldestKey [32]byte
		var oldest *session
		for k, v := range s.m {
			if oldest == nil || v.created.Before(oldest.created) {
				oldestKey, oldest = k, v
			}
		}
		delete(s.m, oldestKey)
	}
	s.m[cookieKey(cookie)] = &session{accountID: accountID, csrf: csrf, created: now, seen: now}
	return cookie, csrf, nil
}

func (s *sessions) live(v *session, now time.Time) bool {
	return now.Sub(v.created) < s.ttl && now.Sub(v.seen) < s.idle
}

// get returns the live session of a cookie and refreshes its idle time.
func (s *sessions) get(cookie string, now time.Time) (*session, bool) {
	if cookie == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := cookieKey(cookie)
	v, ok := s.m[k]
	if !ok {
		return nil, false
	}
	if !s.live(v, now) {
		delete(s.m, k)
		return nil, false
	}
	v.seen = now
	return v, true
}

func (s *sessions) delete(cookie string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.m, cookieKey(cookie))
}

// endAccount ends every session of an account (suspension, removal, admin revocation).
func (s *sessions) endAccount(accountID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.m {
		if v.accountID == accountID {
			delete(s.m, k)
		}
	}
}

// setCookie writes the session cookie; MaxAge follows the absolute lifetime.
func (p *Portal) setCookie(w http.ResponseWriter, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: value, Path: "/", MaxAge: maxAge,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
}

// current returns the live session of the request, with its account checked for status.
func (p *Portal) current(r *http.Request) (*session, bool) {
	c, err := r.Cookie(SessionCookie)
	if err != nil {
		return nil, false
	}
	v, ok := p.sess.get(c.Value, p.now())
	if !ok {
		return nil, false
	}
	return v, true
}

// logIn starts a session for an account and writes its cookie.
func (p *Portal) logIn(w http.ResponseWriter, accountID string) error {
	cookie, _, err := p.sess.create(accountID, p.now())
	if err != nil {
		return err
	}
	p.setCookie(w, cookie, int(p.cfg.SessionTTL.Seconds()))
	return nil
}

// csrfOK compares the token of a form with the session's token.
func csrfOK(v *session, presented string) bool {
	return v != nil && subtle.ConstantTimeCompare([]byte(v.csrf), []byte(presented)) == 1
}

// accountOf returns the account of the session if it may still act (not suspended, not removed).
func (p *Portal) accountOf(r *http.Request) (store.AccessAccount, *session, bool) {
	v, ok := p.current(r)
	if !ok {
		return store.AccessAccount{}, nil, false
	}
	a, err := p.st.AccessAccount(r.Context(), v.accountID)
	if err != nil || a.Status == store.AccessRemoved {
		return store.AccessAccount{}, nil, false
	}
	return a, v, true
}

// notify sends a change mail to the owner, if the owner has a contact address. It never blocks: the access
// master calls it while it holds its lock.
func (p *Portal) notify(accountID, event string) {
	if p.queue == nil {
		return
	}
	sealed, err := p.st.AccessContact(context.Background(), accountID)
	if err != nil || sealed == nil {
		return
	}
	to, err := p.keys.Open(sealed, "contact")
	if err != nil {
		slog.Error("contact address unreadable", "account", accountID)
		return
	}
	subject, body := notification(event)
	if !p.queue.EnqueuePriority(string(to), subject, body) {
		slog.Warn("change mail dropped: queue full", "event", event)
	}
}

// ---------------------------------------------------------------- fixed pages

func (p *Portal) notFound(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusNotFound)
	_, _ = io.WriteString(w, p.render(lang(nil), "notfound", nil))
}

func styleCSS(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/css; charset=utf-8")
	_, _ = io.WriteString(w, stylesheet)
}

// redirect answers with 303 See Other; the POST form is never repeated by the browser.
func redirect(w http.ResponseWriter, r *http.Request, to string) {
	http.Redirect(w, r, to, http.StatusSeeOther)
}

// formValue returns a form field, or "" if the request is not a valid form.
func formValue(r *http.Request, name string) string {
	if err := r.ParseForm(); err != nil {
		return ""
	}
	return strings.TrimSpace(r.PostForm.Get(name))
}
