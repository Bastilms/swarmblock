package portal

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// OIDCCookie binds a sign-in attempt to the browser that started it.
const OIDCCookie = "__Host-swb_oidc"

const (
	oidcStateTTL  = 10 * time.Minute
	oidcStateMax  = 10_000
	oidcOpenPerIP = 10 // open sign-in attempts per client address
	oidcHTTPTime  = 10 * time.Second
	oidcRetry     = time.Minute
)

// oidcSigningAlgs are the asymmetric algorithms an ID token may use: no "none" and no shared-secret HMAC.
var oidcSigningAlgs = []string{"ES256", "ES384", "RS256", "EdDSA"}

var (
	errOIDCStateFull = errors.New("oidc: too many open sign-in attempts")
	errOIDCAddrBusy  = errors.New("oidc: too many open sign-in attempts from this address")
	errForbiddenAddr = errors.New("oidc: provider address not allowed")
)

// OIDCProvider is one external identity provider. Its address is public: discovery, keys and the token
// endpoint are only reached on public addresses.
type OIDCProvider struct {
	Name                 string
	Issuer               string // https URL
	ClientID             string
	ClientSecret         string   // loaded by the caller from a secret file
	Scopes               []string // default: openid, email
	AllowedDomains       []string // domains of the address; "*" allows all (required)
	TrustUnverifiedEmail bool     // accept a missing or false email_verified claim

	allowLoopback bool // tests only: provider on a loopback address
	allowHTTP     bool // tests only: issuer over plain HTTP
}

// hostPolicy decides which addresses a provider connection may reach. Private addresses are allowed only for the
// issuer host itself, so a discovery document cannot point the master at the internal network.
type hostPolicy struct {
	issuer        string // normalized host of the issuer URL
	allowLoopback bool
}

func newHostPolicy(issuerURL string, allowLoopback bool) hostPolicy {
	u, _ := url.Parse(issuerURL)
	host := ""
	if u != nil {
		host = normHost(u.Hostname())
	}
	return hostPolicy{issuer: host, allowLoopback: allowLoopback}
}

// normHost lower-cases a host name, drops a trailing dot and canonicalizes IP literals.
func normHost(h string) string {
	h = strings.TrimSuffix(strings.ToLower(h), ".")
	if ip, err := netip.ParseAddr(h); err == nil {
		return ip.Unmap().String()
	}
	return h
}

// allows reports whether a connection to host (name or literal) at address ip is allowed.
func (h hostPolicy) allows(host string, ip netip.Addr) bool {
	ip = ip.Unmap()
	switch {
	case !ip.IsValid(), ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalUnicast():
		return false
	case ip.IsLoopback():
		return h.allowLoopback
	case publicAddr(ip):
		return true
	default:
		return normHost(host) == h.issuer
	}
}

// oidcState holds the providers and the sign-in attempts in flight.
type oidcState struct {
	mu        sync.Mutex // guards providers' ready flags and pending
	refreshMu sync.Mutex // one discovery at a time; writes provider fields before ready is set
	providers map[string]*oidcProvider
	pending   map[[32]byte]pendingLogin
}

type oidcProvider struct {
	cfg             OIDCProvider
	classical       atomic.Int64
	classicalWarned atomic.Bool
	redirect        string
	client          *http.Client
	ready           bool
	retryAt         time.Time
	verifier        *oidc.IDTokenVerifier
	oauth           oauth2.Config
	policy          hostPolicy
	// lookup resolves a host name for each new connection (a test replaces it to simulate rebinding).
	lookup func(ctx context.Context, host string) ([]netip.Addr, error)
}

// pendingLogin is one sign-in attempt. Only hashes of the state and the browser binding are kept.
type pendingLogin struct {
	provider string
	verifier string
	nonce    string
	binding  [32]byte
	expires  time.Time
	ip       netip.Addr // client address that started the attempt
}

func newOIDCState(providers []OIDCProvider, publicURL string) (*oidcState, error) {
	s := &oidcState{providers: map[string]*oidcProvider{}, pending: map[[32]byte]pendingLogin{}}
	for _, c := range providers {
		if err := checkProvider(c); err != nil {
			return nil, err
		}
		if _, dup := s.providers[c.Name]; dup {
			return nil, fmt.Errorf("oidc: provider %q configured twice", c.Name)
		}
		s.providers[c.Name] = &oidcProvider{
			cfg: c, redirect: publicURL + "/oidc/callback",
			policy: newHostPolicy(c.Issuer, c.allowLoopback), lookup: lookupIP,
		}
	}
	return s, nil
}

func checkProvider(c OIDCProvider) error {
	u, err := url.Parse(c.Issuer)
	switch {
	case err != nil || c.Name == "" || strings.Contains(c.Name, "/") || c.ClientID == "":
		return errors.New("oidc: name, issuer and client_id are required")
	case u.Scheme != "https" && !c.allowHTTP:
		return fmt.Errorf("oidc %s: issuer must use https", c.Name)
	case len(c.AllowedDomains) == 0:
		return fmt.Errorf("oidc %s: allowed_email_domains is required", c.Name)
	}
	return nil
}

// providerNames returns the names of the providers that are ready, for the start page.
func (p *Portal) providerNames() []string {
	if p.oidc == nil {
		return nil
	}
	p.oidc.mu.Lock()
	defer p.oidc.mu.Unlock()
	var names []string
	for name, pr := range p.oidc.providers {
		if pr.ready {
			names = append(names, name)
		}
	}
	slices.Sort(names)
	return names
}

// runOIDC discovers the providers and retries the ones that failed. The portal runs without them meanwhile.
func (p *Portal) runOIDC(ctx context.Context) {
	for {
		p.oidc.refresh(ctx, p.now())
		select {
		case <-ctx.Done():
			return
		case <-time.After(oidcRetry):
		}
	}
}

// refresh runs discovery for providers that are not ready yet.
func (s *oidcState) refresh(ctx context.Context, now time.Time) {
	s.refreshMu.Lock()
	defer s.refreshMu.Unlock()
	for _, pr := range s.providers {
		s.mu.Lock()
		skip := pr.ready || now.Before(pr.retryAt)
		s.mu.Unlock()
		if skip {
			continue
		}
		if err := pr.discover(ctx); err != nil {
			slog.Warn("oidc provider unavailable", "provider", pr.cfg.Name, "err", err)
			s.mu.Lock()
			pr.retryAt = now.Add(oidcRetry)
			s.mu.Unlock()
			continue
		}
		s.mu.Lock()
		pr.ready = true
		s.mu.Unlock()
	}
}

func (pr *oidcProvider) discover(ctx context.Context) error {
	pr.client = pr.httpClient()
	ctx = oidc.ClientContext(ctx, pr.client)
	provider, err := oidc.NewProvider(ctx, pr.cfg.Issuer)
	if err != nil {
		return err
	}
	scopes := pr.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "email"}
	}
	pr.verifier = provider.VerifierContext(ctx, &oidc.Config{
		ClientID: pr.cfg.ClientID,
		// Asymmetric algorithms only: no "none" and no shared-secret HMAC.
		SupportedSigningAlgs: oidcSigningAlgs,
	})
	pr.oauth = oauth2.Config{
		ClientID: pr.cfg.ClientID, ClientSecret: pr.cfg.ClientSecret, Endpoint: provider.Endpoint(),
		RedirectURL: pr.redirect, Scopes: scopes,
	}
	return nil
}

// httpClient talks to the provider over TLS 1.2 or 1.3 with Go's defaults (post-quantum preferred). Connections
// to non-public addresses are refused; a classical connection is counted once per provider.
func (pr *oidcProvider) httpClient() *http.Client {
	return &http.Client{
		Timeout: oidcHTTPTime,
		// Redirects are not followed: the answer of the provider names its own endpoints.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		Transport: capBody{&http.Transport{
			Proxy:       nil,
			DialContext: pr.dial,
			DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				raw, err := pr.dial(ctx, network, addr)
				if err != nil {
					return nil, err
				}
				host, _, _ := net.SplitHostPort(addr)
				conn := tls.Client(raw, &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12})
				if err := conn.HandshakeContext(ctx); err != nil {
					_ = raw.Close()
					return nil, err
				}
				if !pki.IsPostQuantum(conn.ConnectionState()) {
					pr.noteClassical()
				}
				return conn, nil
			},
		}}}
}

// capBody limits the answers of a provider (discovery, keys, tokens) to maxProviderBytes.
type capBody struct {
	rt http.RoundTripper
}

const maxProviderBytes = 1 << 20

func (c capBody) RoundTrip(r *http.Request) (*http.Response, error) {
	resp, err := c.rt.RoundTrip(r)
	if err != nil {
		return nil, err
	}
	resp.Body = &limitedBody{rc: resp.Body, left: maxProviderBytes}
	return resp, nil
}

type limitedBody struct {
	rc   io.ReadCloser
	left int64
}

func (b *limitedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		return 0, errors.New("provider answer too large")
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *limitedBody) Close() error { return b.rc.Close() }

// noteClassical counts a connection of the provider that used a classical key exchange and logs the first one.
func (pr *oidcProvider) noteClassical() {
	pr.classical.Add(1)
	if pr.classicalWarned.CompareAndSwap(false, true) {
		slog.Warn("oidc provider used a classical key exchange", "provider", pr.cfg.Name)
	}
}

// ClassicalOIDC returns the provider connections that used a classical key exchange, over all providers.
func (p *Portal) ClassicalOIDC() int64 {
	if p.oidc == nil {
		return 0
	}
	p.oidc.mu.Lock()
	defer p.oidc.mu.Unlock()
	var n int64
	for _, pr := range p.oidc.providers {
		n += pr.classical.Load()
	}
	return n
}

// lookupIP resolves a host name (or IP literal) on every connection, so a name cannot change its address after
// the check.
func lookupIP(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// dial connects to the first allowed address of addr. Every resolved address is checked; a refused one is
// never dialed.
func (pr *oidcProvider) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ips, err := pr.lookup(ctx, host)
	if err != nil {
		return nil, err
	}
	var d net.Dialer
	var refused int
	var last error
	for _, ip := range ips {
		if !pr.policy.allows(host, ip) {
			refused++
			continue
		}
		c, err := d.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return c, nil
		}
		last = err
	}
	if refused > 0 {
		slog.Warn("oidc: forbidden provider address refused", "provider", pr.cfg.Name, "refused", refused)
	}
	if last != nil {
		return nil, last
	}
	return nil, errForbiddenAddr
}

var sharedSpace = netip.MustParsePrefix("100.64.0.0/10")

func publicAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsMulticast() || ip.IsUnspecified() || !ip.IsValid() {
		return false
	}
	return !sharedSpace.Contains(ip)
}

// oidcStart begins a sign-in: state, nonce and PKCE verifier are random; the browser gets a binding cookie.
func (p *Portal) oidcStart(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	s := p.oidc
	s.mu.Lock()
	pr, ok := s.providers[name]
	ready := ok && pr.ready
	var oauthCfg oauth2.Config
	if ready {
		oauthCfg = pr.oauth
	}
	s.mu.Unlock()
	if !ready {
		p.writeHTML(w, http.StatusNotFound, p.render(lang(r), "oidc_failed", nil))
		return
	}
	state, _, err := newToken(32)
	nonce, _, err2 := newToken(32)
	binding, _, err3 := newToken(32)
	if err != nil || err2 != nil || err3 != nil {
		p.writeHTML(w, http.StatusServiceUnavailable, p.render(lang(r), "unavailable", nil))
		return
	}
	verifier := oauth2.GenerateVerifier()
	now := p.now()
	ip, _ := p.clientAddr(r)
	pl := pendingLogin{provider: name, verifier: verifier, nonce: nonce, binding: sha256.Sum256([]byte(binding)), expires: now.Add(oidcStateTTL), ip: ip}
	if err := s.put(state, pl, now); err != nil {
		slog.Warn("oidc sign-in not started", "err", err)
		p.writeHTML(w, http.StatusServiceUnavailable, p.render(lang(r), "unavailable", nil))
		return
	}
	http.SetCookie(w, &http.Cookie{Name: OIDCCookie, Value: binding, Path: "/", MaxAge: int(oidcStateTTL.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	redirect(w, r, oauthCfg.AuthCodeURL(state, oidc.Nonce(nonce), oauth2.S256ChallengeOption(verifier)))
}

// put stores an attempt. Expired attempts are removed first. A full table or an address with too many open
// attempts refuses the new one.
func (s *oidcState) put(state string, pl pendingLogin, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	open := 0
	for k, v := range s.pending {
		if now.After(v.expires) {
			delete(s.pending, k)
		} else if ipKey(v.ip) == ipKey(pl.ip) { // one host counts once per /64
			open++
		}
	}
	if open >= oidcOpenPerIP {
		return errOIDCAddrBusy
	}
	if len(s.pending) >= oidcStateMax {
		return errOIDCStateFull
	}
	s.pending[sha256.Sum256([]byte(state))] = pl
	return nil
}

// take returns and removes an attempt: a state is single use.
func (s *oidcState) take(state string, now time.Time) (pendingLogin, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := sha256.Sum256([]byte(state))
	pl, ok := s.pending[k]
	delete(s.pending, k)
	if !ok || now.After(pl.expires) {
		return pendingLogin{}, false
	}
	return pl, true
}

// oidcCallback completes a sign-in. Every failure gives the same neutral page; the reason goes to the log.
func (p *Portal) oidcCallback(w http.ResponseWriter, r *http.Request) {
	fail := func(reason string) {
		slog.Info("oidc sign-in refused", "reason", reason)
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "oidc_failed", nil))
	}
	now := p.now()
	pl, ok := p.oidc.take(r.URL.Query().Get("state"), now)
	if !ok {
		fail("state")
		return
	}
	c, err := r.Cookie(OIDCCookie)
	bind := sha256.Sum256([]byte(valueOf(c, err)))
	if subtle.ConstantTimeCompare(bind[:], pl.binding[:]) != 1 {
		fail("binding")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: OIDCCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode})
	p.oidc.mu.Lock()
	pr := p.oidc.providers[pl.provider]
	ready := pr != nil && pr.ready
	p.oidc.mu.Unlock()
	if !ready || r.URL.Query().Get("error") != "" {
		fail("provider")
		return
	}
	ip, _ := p.clientAddr(r)
	acc, res, reason := p.oidcFinish(r.Context(), r.URL.Query().Get("code"), pl, pr, ip, now)
	if reason != "" {
		fail(reason)
		return
	}
	if res == loginCooldown {
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "cooldown", nil))
		return
	}
	if res != loginOK {
		fail("account")
		return
	}
	if err := p.logIn(w, acc.ID); err != nil {
		slog.Error("session not created", "err", err)
		p.writeHTML(w, http.StatusServiceUnavailable, p.render(lang(r), "unavailable", nil))
		return
	}
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "signed_in", nil))
}

func valueOf(c *http.Cookie, err error) string {
	if err != nil {
		return ""
	}
	return c.Value
}

// oidcFinish exchanges the code, verifies the ID token and maps the subject to an account.
func (p *Portal) oidcFinish(ctx context.Context, code string, pl pendingLogin, pr *oidcProvider, ip netip.Addr, now time.Time) (store.AccessAccount, loginResult, string) {
	ctx = context.WithValue(ctx, oauth2.HTTPClient, pr.client)
	tok, err := pr.oauth.Exchange(ctx, code, oauth2.VerifierOption(pl.verifier))
	if err != nil {
		return store.AccessAccount{}, 0, "exchange"
	}
	raw, _ := tok.Extra("id_token").(string)
	id, err := pr.verifier.Verify(oidc.ClientContext(ctx, pr.client), raw)
	if err != nil {
		return store.AccessAccount{}, 0, "id_token"
	}
	if subtle.ConstantTimeCompare([]byte(id.Nonce), []byte(pl.nonce)) != 1 {
		return store.AccessAccount{}, 0, "nonce"
	}
	var claims struct {
		Email         string `json:"email"`
		EmailVerified *bool  `json:"email_verified"`
	}
	if err := id.Claims(&claims); err != nil || id.Subject == "" {
		return store.AccessAccount{}, 0, "claims"
	}
	if claims.EmailVerified != nil && !*claims.EmailVerified || claims.EmailVerified == nil && !pr.cfg.TrustUnverifiedEmail {
		return store.AccessAccount{}, 0, "email_unverified"
	}
	parsed, ok := access.ParseEmail(claims.Email, p.rules)
	if !ok {
		return store.AccessAccount{}, 0, "email"
	}
	if !domainAllowed(pr.cfg.AllowedDomains, parsed.Domain) {
		return store.AccessAccount{}, 0, "domain"
	}
	if p.cfg.Disposable != nil && p.cfg.Disposable.Listed(parsed.Domain) {
		return store.AccessAccount{}, 0, "disposable"
	}
	subject := p.keys.OIDCHash(pr.cfg.Issuer, id.Subject)
	return p.oidcSignIn(ctx, pr.cfg.Name, parsed.Canonical, parsed.Delivery, subject, ip, now)
}

// oidcSignIn maps a verified subject to an account. A subject belongs to one account; an account has one
// subject. A subject in its waiting time cannot register.
func (p *Portal) oidcSignIn(ctx context.Context, provider, canonical, delivery string, subject []byte, ip netip.Addr, now time.Time) (store.AccessAccount, loginResult, string) {
	identity := p.keys.IdentityHash(canonical)
	// refuse audits a refused sign-in with the same throttle as the rate limit; the address is never recorded.
	refuse := func(res loginResult, reason string) (store.AccessAccount, loginResult, string) {
		p.auditRefusal(ctx, identity, provider, reason, now)
		if res == loginCooldown {
			return store.AccessAccount{}, res, "" // the cooldown page is shown, not the neutral failure
		}
		return store.AccessAccount{}, res, reason
	}
	if acc, err := p.st.AccessAccountByOIDC(ctx, subject); err == nil {
		if banned, err := p.st.AccessBanned(ctx, nil, subject, now.UnixMilli()); err != nil || banned {
			return refuse(loginInvalid, "banned")
		}
		// A subject that now shows another address is refused: the address of the account does not change.
		if !bytes.Equal(acc.IdentityHash, identity) {
			return refuse(loginInvalid, "other_address")
		}
		return acc, loginOK, ""
	}
	if cool, err := p.st.AccessCooldownActive(ctx, subject, now.UnixMilli()); err != nil || cool {
		return refuse(loginCooldown, "cooldown")
	}
	// New accounts are limited per source address; sign-ins of known accounts are not.
	if _, err := p.st.AccessAccountByIdentity(ctx, identity); errors.Is(err, store.ErrNotFound) &&
		!p.lim.newOIDC.Allow(ipKey(ip), now) {
		return refuse(loginInvalid, "rate_limited")
	}
	acc, res, err := p.signIn(ctx, canonical, delivery, subject, now)
	if err != nil {
		return store.AccessAccount{}, loginInvalid, "store"
	}
	if res != loginOK {
		return store.AccessAccount{}, res, "account"
	}
	if len(acc.OIDCHash) == 0 {
		if err := p.svc.BindOIDC(ctx, access.Actor{Name: "portal:" + acc.ID, Kind: "owner"}, acc.ID, subject); err != nil {
			return store.AccessAccount{}, loginInvalid, "bind"
		}
		acc.OIDCHash = subject
		return acc, loginOK, ""
	}
	if subtle.ConstantTimeCompare(acc.OIDCHash, subject) != 1 {
		return refuse(loginInvalid, "other_subject")
	}
	return acc, loginOK, ""
}

// refusalAudit allows one audit entry per identity and hour for refused sign-ins. The table is bounded: when it is
// full of entries from the last hour, no throttling happens (one entry too many rather than one too few).
type refusalAudit struct {
	mu   sync.Mutex
	last map[[32]byte]time.Time
}

const (
	refusalAuditEvery = time.Hour
	refusalAuditMax   = 10_000
)

func (r *refusalAudit) due(identity [32]byte, now time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if t, ok := r.last[identity]; ok && now.Sub(t) < refusalAuditEvery {
		return false
	}
	if len(r.last) >= refusalAuditMax {
		for h, t := range r.last {
			if now.Sub(t) >= refusalAuditEvery {
				delete(r.last, h)
			}
		}
	}
	if len(r.last) < refusalAuditMax {
		r.last[identity] = now
	}
	return true
}

// auditRefusal records a refused sign-in in the audit log. It never holds the address, only a short hash prefix.
func (p *Portal) auditRefusal(ctx context.Context, identity []byte, provider, reason string, now time.Time) {
	var h [32]byte
	copy(h[:], identity)
	if !p.refusals.due(h, now) {
		return
	}
	details, _ := json.Marshal(map[string]string{
		"provider": provider, "reason": reason, "identity_ref": hex.EncodeToString(h[:8]),
	})
	ev := store.AuditEvent{AtMs: now.UnixMilli(), Actor: "portal", Action: "access.oidc_rejected", Details: details}
	if _, err := p.st.AppendAudit(ctx, ev); err != nil {
		slog.Warn("refused sign-in not audited", "err", err)
	}
}

// domainAllowed matches the address domain exactly, or any domain for "*".
func domainAllowed(allowed []string, domain string) bool {
	for _, d := range allowed {
		if d == "*" || strings.EqualFold(d, domain) {
			return true
		}
	}
	return false
}
