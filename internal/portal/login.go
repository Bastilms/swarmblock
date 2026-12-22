package portal

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// linkTokenLen is the length of a sign-in link secret: 256 bits.
const linkTokenLen = 32

// linkOpenPerAddress is how many links of one address may be open at once; older ones give way.
const linkOpenPerAddress = 3

// linkOpenTotal bounds the open links of the whole table.
const linkOpenTotal = 100_000

// who is the outcome of a sign-in by link or OIDC.
type loginResult int

const (
	loginOK loginResult = iota + 1
	loginInvalid
	loginCooldown
)

// maxLinkJobs bounds the sign-in links waiting for their work; a full queue gives the same answer and no link.
const maxLinkJobs = 64

// linkJob is one sign-in link to work on after its answer.
type linkJob struct {
	parsed access.Parsed
}

// requestLink answers the start page. The answer is the same for new, known, blocked, disposable and limited
// addresses, and it comes before any work for the address: the time of the answer does not tell them apart.
// Only a malformed address is reported.
func (p *Portal) requestLink(ip netip.Addr, raw string) (malformed bool) {
	parsed, ok := access.ParseEmail(raw, p.rules)
	if !ok {
		return true
	}
	if p.queue == nil {
		return false
	}
	// Before the queue, so that one source cannot fill it; these limits say nothing about the address.
	now := p.now()
	if !p.lim.linkIP.Allow(ipKey(ip), now) || !p.lim.linkNet.Allow(netKey(ip), now) {
		return false
	}
	select {
	case p.linkJobs <- linkJob{parsed: parsed}:
	default:
		slog.Warn("sign-in link not worked on: queue full")
	}
	return false
}

// runLinks works off the sign-in links until ctx ends: one at a time, each with its own timeout.
func (p *Portal) runLinks(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case j := <-p.linkJobs:
			jctx, cancel := context.WithTimeout(ctx, requestTimeout)
			p.issueLink(jctx, j.parsed)
			cancel()
		}
	}
}

// issueLink does the work of a sign-in link for an address: the checks and the mail.
func (p *Portal) issueLink(ctx context.Context, parsed access.Parsed) {
	now := p.now()
	if p.cfg.Disposable != nil && p.cfg.Disposable.Listed(parsed.Domain) {
		slog.Info("sign-in refused: disposable domain")
		return
	}
	if !p.lim.domain.Allow(parsed.Domain, now) {
		slog.Warn("sign-in links for one domain above the alert rate", "domain_ref", domainRef(parsed.Domain))
	}
	hash := p.keys.IdentityHash(parsed.Canonical)
	banned, err := p.st.AccessBanned(ctx, hash, nil, now.UnixMilli())
	if err != nil {
		slog.Error("sign-in link not worked on", "err", err)
		return
	}
	if banned {
		return
	}
	_, err = p.st.AccessAccountByIdentity(ctx, hash)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.Error("sign-in link not worked on", "err", err)
		return
	}
	registration := errors.Is(err, store.ErrNotFound)
	// Nothing is charged to the address while the mail budget is used up: a stranger cannot drain it.
	if p.queue.Refuses(registration) || !p.lim.linkAddr.AllowFailOpen(string(hash), now) {
		return
	}
	token, secret, err := newToken(linkTokenLen)
	if err != nil {
		slog.Error("sign-in link not created", "err", err)
		return
	}
	sealed, err := p.keys.Seal([]byte(parsed.Delivery), "link")
	if err != nil {
		slog.Error("sign-in link not created", "err", err)
		return
	}
	// The link is stored before its mail is queued. A link whose mail is refused is never sent: the secret is
	// not kept, and the row expires unused.
	th := sha256.Sum256(secret)
	exp := now.Add(p.cfg.LinkTTL)
	if err := p.st.PutAccessLink(ctx, th[:], hash, sealed, now.UnixMilli(), exp.UnixMilli(), linkOpenPerAddress, linkOpenTotal); err != nil {
		slog.Error("sign-in link not stored", "err", err)
		return
	}
	subject, body := linkMail(p.origin, token, p.cfg.LinkTTL)
	if !p.queue.Enqueue(parsed.Delivery, subject, body, registration) {
		slog.Warn("sign-in mail not queued; its link expires unused")
	}
}

// netKey is the network (/24 or /48) of an address, the key of the per-network limit.
func netKey(ip netip.Addr) string {
	if ip.Is4() {
		return netip.PrefixFrom(ip, 24).Masked().String()
	}
	return netip.PrefixFrom(ip, 48).Masked().String()
}

// domainRef is a short, non-reversible reference of a domain for logs.
func domainRef(d string) string {
	h := sha256.Sum256([]byte(d))
	return base64.RawURLEncoding.EncodeToString(h[:6])
}

// confirmLink consumes a sign-in link and returns the account of its address, creating it if the address is new.
func (p *Portal) confirmLink(ctx context.Context, token string) (store.AccessAccount, loginResult, error) {
	secret, err := base64.RawURLEncoding.DecodeString(token)
	if err != nil || len(secret) != linkTokenLen {
		return store.AccessAccount{}, loginInvalid, nil
	}
	th := sha256.Sum256(secret)
	now := p.now()
	sealed, err := p.st.ConsumeAccessLink(ctx, th[:], now.UnixMilli())
	if errors.Is(err, store.ErrTokenInvalid) {
		return store.AccessAccount{}, loginInvalid, nil
	}
	if err != nil {
		return store.AccessAccount{}, loginInvalid, err
	}
	delivery, err := p.keys.Open(sealed, "link")
	if err != nil {
		return store.AccessAccount{}, loginInvalid, nil
	}
	parsed, ok := access.ParseEmail(string(delivery), p.rules)
	if !ok {
		return store.AccessAccount{}, loginInvalid, nil
	}
	return p.signIn(ctx, parsed.Canonical, string(delivery), nil, now)
}

// signIn finds or creates the account of a login identity (and binds an OIDC subject, if given).
func (p *Portal) signIn(ctx context.Context, canonical, delivery string, oidcHash []byte, now time.Time) (store.AccessAccount, loginResult, error) {
	hash := p.keys.IdentityHash(canonical)
	if banned, err := p.st.AccessBanned(ctx, hash, oidcHash, now.UnixMilli()); err != nil || banned {
		return store.AccessAccount{}, loginInvalid, err
	}
	acc, err := p.st.AccessAccountByIdentity(ctx, hash)
	switch {
	case err == nil:
	case errors.Is(err, store.ErrNotFound):
		if cool, err := p.st.AccessCooldownActive(ctx, hash, now.UnixMilli()); err != nil || cool {
			return store.AccessAccount{}, loginCooldown, err
		}
		acc, err = p.svc.CreateAccount(ctx, access.Actor{Name: "portal", Kind: "owner"}, delivery, false)
		if errors.Is(err, store.ErrBanned) || errors.Is(err, store.ErrExists) {
			return store.AccessAccount{}, loginInvalid, nil
		}
		if err != nil {
			return store.AccessAccount{}, loginInvalid, err
		}
		if err := p.st.AddAccessEvent(ctx, acc.ID, "registered", "owner", now.UnixMilli()); err != nil {
			slog.Warn("event not recorded", "event", "registered", "err", err)
		}
	default:
		return store.AccessAccount{}, loginInvalid, err
	}
	if err := p.st.AddAccessEvent(ctx, acc.ID, "login", "owner", now.UnixMilli()); err != nil {
		slog.Warn("event not recorded", "event", "login", "err", err)
	}
	return acc, loginOK, nil
}

// lang chooses German or English from the Accept-Language header; German is the default.
func lang(r *http.Request) string {
	if r == nil {
		return "de"
	}
	tag := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Accept-Language"), ",")[0]))
	if strings.HasPrefix(tag, "en") {
		return "en"
	}
	return "de"
}

func (p *Portal) index(w http.ResponseWriter, r *http.Request) {
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "index", map[string]any{"Providers": p.providerNames()}))
}

func (p *Portal) loginPost(w http.ResponseWriter, r *http.Request) {
	if !p.sourceOK(r) {
		p.writeHTML(w, http.StatusForbidden, p.render(lang(r), "denied", nil))
		return
	}
	ip, _ := p.clientAddr(r)
	if !p.lim.request.Allow(ipKey(ip), p.now()) {
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "linksent", map[string]any{"Minutes": int(p.cfg.LinkTTL.Minutes())}))
		return
	}
	email := formValue(r, "email")
	if p.requestLink(ip, email) {
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "index", map[string]any{
			"Malformed": true, "Email": email, "Providers": p.providerNames(),
		}))
		return
	}
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "linksent", map[string]any{"Minutes": int(p.cfg.LinkTTL.Minutes())}))
}

func (p *Portal) confirmGet(w http.ResponseWriter, r *http.Request) {
	t := r.URL.Query().Get("t")
	if raw, err := base64.RawURLEncoding.DecodeString(t); err != nil || len(raw) != linkTokenLen {
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "invalid", nil))
		return
	}
	// The link itself changes nothing: a mail scanner that fetches it does not use it up.
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "confirm", map[string]any{"Token": t}))
}

func (p *Portal) confirmPost(w http.ResponseWriter, r *http.Request) {
	if !p.sourceOK(r) {
		p.writeHTML(w, http.StatusForbidden, p.render(lang(r), "denied", nil))
		return
	}
	acc, res, err := p.confirmLink(r.Context(), formValue(r, "t"))
	if err != nil {
		slog.Error("sign-in failed", "err", err)
		p.writeHTML(w, http.StatusInternalServerError, p.render(lang(r), "invalid", nil))
		return
	}
	switch res {
	case loginOK:
		if err := p.logIn(w, acc.ID); err != nil {
			slog.Error("session not created", "err", err)
			p.writeHTML(w, http.StatusServiceUnavailable, p.render(lang(r), "unavailable", nil))
			return
		}
		redirect(w, r, "/account")
	case loginCooldown:
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "cooldown", nil))
	default:
		p.writeHTML(w, http.StatusOK, p.render(lang(r), "invalid", nil))
	}
}

func (p *Portal) writeHTML(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body)
}

// ipKey is the key of the per-address limits: an IPv4 address, or the /64 of an IPv6 address (one host cannot
// escape the limit with the addresses of its own /64).
func ipKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		return ip.String()
	}
	return netip.PrefixFrom(ip, 64).Masked().String()
}
