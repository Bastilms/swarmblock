package bouncer

import (
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Pull is the HTTPS endpoint for consumers that hold a bearer token (reverse proxies, providers). Formats:
// /v1/snapshot and /v1/deltas carry the master's signed messages unchanged, /v1/blocklist.txt is the plain
// list (one prefix per line, unsigned).
type Pull struct {
	zone    string
	tokens  string // pull-tokens file
	allowed []netip.Prefix
	eng     *Engine
	text    *textList
	byIP    *rateLimiter
	byToken *rateLimiter
	nowFunc func() time.Time
}

// textList is the last published plain list.
type textList struct {
	mu    sync.Mutex
	lines string
}

func (t *textList) set(s string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.lines = s
}

func (t *textList) get() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.lines
}

// NewPull returns the handler of the pull endpoint.
func NewPull(zone, tokensFile string, allowed []netip.Prefix, perMin int, eng *Engine, text *textList) *Pull {
	return &Pull{zone: zone, tokens: tokensFile, allowed: allowed, eng: eng, text: text,
		byIP: newRateLimiter(perMin), byToken: newRateLimiter(perMin), nowFunc: time.Now}
}

// ServeHTTP authenticates, applies the limits and then answers. Rate and network checks come before any
// query parsing, so that a refused request costs little.
func (p *Pull) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	peer, err := sourceOf(r)
	if err != nil {
		http.Error(w, "bad source", http.StatusForbidden)
		return
	}
	if !p.byIP.allow(limitKey(peer).String()) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	if len(p.allowed) > 0 && !containsAddr(p.allowed, peer) {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	secret, ok := bearer(r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Bearer realm="swarmblock"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	tok, err := AuthenticatePull(p.tokens, secret, p.zone, peer, p.nowFunc())
	if err != nil {
		slog.Info("pull request refused", "peer", peer, "reason", err)
		w.Header().Set("WWW-Authenticate", `Bearer realm="swarmblock"`)
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if !p.byToken.allow(tok.Name) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	switch r.URL.Path {
	case "/v1/blocklist.txt":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte(p.text.get()))
	case "/v1/snapshot":
		snap := p.eng.Snapshot()
		if snap == nil {
			http.Error(w, "no list accepted yet", http.StatusServiceUnavailable)
			return
		}
		writeJSON(w, snap)
	case "/v1/deltas":
		from, err := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
		if err != nil {
			http.Error(w, "from must be a version", http.StatusBadRequest)
			return
		}
		deltas, ok := p.eng.DeltasFrom(from)
		if !ok {
			http.Error(w, "snapshot needed", http.StatusConflict)
			return
		}
		writeJSON(w, deltas)
	default:
		http.NotFound(w, r)
	}
}

// bearer returns the secret of an Authorization: Bearer header.
func bearer(r *http.Request) (string, bool) {
	h := r.Header.Get("Authorization")
	const pfx = "Bearer "
	if !strings.HasPrefix(h, pfx) || len(h) > 256 {
		return "", false
	}
	return strings.TrimSpace(h[len(pfx):]), true
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(v); err != nil {
		slog.Warn("pull answer not written", "err", err)
	}
}

func containsAddr(nets []netip.Prefix, a netip.Addr) bool {
	for _, p := range nets {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
