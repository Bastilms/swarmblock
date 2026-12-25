package api

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const (
	sessionCookie   = "__Host-swb_session"
	csrfHeader      = "X-CSRF-Token"
	tokenPrefix     = "swbt1"
	sessionIdle     = 30 * time.Minute
	sessionAbsolute = 8 * time.Hour
	touchInterval   = time.Minute
	sessionDomain   = "swarmblock session v1"
)

// scope is what a principal may see: the whole master, or one zone.
type scope struct {
	master bool
	zone   string
}

// parseScope reads "master" or "zone:<id>".
func parseScope(text string) (scope, error) {
	if text == "master" {
		return scope{master: true}, nil
	}
	if z, ok := strings.CutPrefix(text, "zone:"); ok && master.ValidZoneID(z) {
		return scope{zone: z}, nil
	}
	return scope{}, fmt.Errorf("scope must be master or zone:<id>: %w", store.ErrInvalid)
}

func (sc scope) covers(zone string) bool { return sc.master || sc.zone == zone }

func (sc scope) text() string {
	if sc.master {
		return "master"
	}
	return "zone:" + sc.zone
}

// principal is the authenticated caller of one request.
type principal struct {
	kind        string // "token" or "session"
	limitKey    string // budget key of writes
	name        string
	role        store.Role
	scope       scope
	expiresMs   int64
	csrf        string // session only
	sessionHash [32]byte
	ip          netip.Addr
}

func rank(r store.Role) int {
	switch r {
	case store.RoleViewer:
		return 1
	case store.RoleOperator:
		return 2
	case store.RoleAdmin:
		return 3
	}
	return 0
}

// authorize is the one check of a route: it authenticates the caller, checks the zone of the path
// (foreign zones are 404), the master scope if the route needs it, and the minimum role (403).
func authorize(c *call, min store.Role, master bool) (*principal, error) {
	p, err := authenticate(c)
	if err != nil {
		return nil, err
	}
	if zone := c.r.PathValue("zone"); zone != "" && (!validID(zone) || !p.scope.covers(zone)) {
		return nil, errNotFound()
	}
	if master && !p.scope.master {
		return nil, errForbidden()
	}
	if rank(p.role) < rank(min) {
		return nil, errForbidden()
	}
	return p, nil
}

// authenticate resolves the caller and, for writes, checks the budget, the Origin and the CSRF token.
func authenticate(c *call) (*principal, error) {
	s := c.s
	now := s.now()
	// No lock check here: a locked source may still use a valid credential. A failing one is charged in failAuth.
	p, err := s.principalOf(c.r, c.ip, now)
	if err != nil {
		return nil, err
	}
	if !isWrite(c.r.Method) {
		return p, nil
	}
	if !s.guard.takeWrite(c.ip, p.limitKey, now) {
		return nil, errRateLimited()
	}
	origin := c.r.Header.Get("Origin")
	switch {
	case origin != "" && !s.origins[strings.ToLower(origin)]:
		return nil, refuseOrigin(c.ip, origin)
	case origin == "" && p.kind == "session":
		return nil, errForbidden()
	}
	if p.csrf != "" && subtle.ConstantTimeCompare([]byte(p.csrf), []byte(c.r.Header.Get(csrfHeader))) != 1 {
		return nil, errForbidden()
	}
	return p, nil
}

// maxLoggedOrigin bounds the untrusted Origin header in the log.
const maxLoggedOrigin = 200

// refuseOrigin logs a refused Origin once and returns its 403.
func refuseOrigin(ip netip.Addr, origin string) error {
	slog.Warn("admin api: origin not allowed", "client", ip, "origin", truncate(origin, maxLoggedOrigin))
	return errOriginNotAllowed()
}

func isWrite(method string) bool {
	return method != http.MethodGet && method != http.MethodHead && method != http.MethodOptions
}

// principalOf reads the session cookie or the bearer token. Malformed credentials count as failures.
func (s *Server) principalOf(r *http.Request, ip netip.Addr, now time.Time) (*principal, error) {
	cookies := r.CookiesNamed(sessionCookie)
	_, hasAuth := r.Header["Authorization"]
	switch {
	case len(cookies) > 1:
		return nil, s.failAuth(ip, now)
	case len(cookies) == 1:
		if hasAuth {
			return nil, errBadRequest("send either an Authorization header or a session cookie, not both")
		}
		return s.sessionPrincipal(r.Context(), cookies[0].Value, ip, now)
	case hasAuth:
		return s.tokenPrincipal(r.Context(), r.Header.Get("Authorization"), ip, now)
	default:
		return nil, errUnauthorized()
	}
}

// failAuth counts a failed authentication against the source address.
func (s *Server) failAuth(ip netip.Addr, now time.Time) error {
	if !s.guard.chargeIP(ip, now) {
		slog.Warn("admin api: too many failed authentications, source locked", "client", ip)
		return errRateLimited()
	}
	return errUnauthorized()
}

// tokenPrincipal checks "Bearer swbt1.<id>.<secret>" against the stored SHA-256 of the secret.
func (s *Server) tokenPrincipal(ctx context.Context, header string, ip netip.Addr, now time.Time) (*principal, error) {
	id, secret, ok := parseToken(header)
	if !ok {
		return nil, s.failAuth(ip, now)
	}
	rec, err := s.st.APIToken(ctx, id)
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("api token: %w", err)
	}
	var stored [32]byte
	if err == nil {
		stored = rec.Hash
	}
	h := sha256.Sum256(secret)
	match := subtle.ConstantTimeCompare(h[:], stored[:]) == 1
	nowMs := now.UnixMilli()
	if err != nil || !match || rec.RevokedMs != 0 || rec.ExpiresMs <= nowMs {
		return nil, s.failAuth(ip, now)
	}
	if nowMs-rec.LastUsedMs >= touchInterval.Milliseconds() {
		if err := s.st.TouchAPIToken(ctx, id, nowMs); err != nil {
			slog.Warn("admin api: cannot update token usage", "error", err)
		}
	}
	sc, err := parseScope(rec.Scope)
	if err != nil {
		return nil, fmt.Errorf("stored token scope: %w", err)
	}
	return &principal{
		kind: "token", limitKey: "token:" + id, name: rec.Name, role: rec.Role,
		scope: sc, expiresMs: rec.ExpiresMs, ip: ip,
	}, nil
}

// sessionPrincipal looks up the session by the hash of its cookie value (32 random bytes).
func (s *Server) sessionPrincipal(ctx context.Context, value string, ip netip.Addr, now time.Time) (*principal, error) {
	if len(value) > 64 {
		return nil, s.failAuth(ip, now)
	}
	raw, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(raw) != 32 {
		return nil, s.failAuth(ip, now)
	}
	hash := sessionHash(raw)
	sess, user, err := s.st.SessionUser(ctx, hash)
	if errors.Is(err, store.ErrNotFound) {
		return nil, errUnauthorized()
	}
	if err != nil {
		return nil, fmt.Errorf("session: %w", err)
	}
	nowMs := now.UnixMilli()
	if user.Disabled || sess.ExpiresMs <= nowMs || nowMs-sess.LastSeenMs >= sessionIdle.Milliseconds() {
		return nil, errUnauthorized()
	}
	if nowMs-sess.LastSeenMs >= touchInterval.Milliseconds() {
		if err := s.st.TouchSession(ctx, hash, nowMs); err != nil {
			slog.Warn("admin api: cannot update session activity", "error", err)
		}
	}
	sc, err := parseScope(user.Scope)
	if err != nil {
		return nil, fmt.Errorf("stored user scope: %w", err)
	}
	return &principal{
		kind: "session", limitKey: "user:" + user.Name, name: user.Name, role: user.Role,
		scope: sc, expiresMs: sess.ExpiresMs, csrf: sess.CSRFToken, sessionHash: hash, ip: ip,
	}, nil
}

func sessionHash(raw []byte) [32]byte {
	return sha256.Sum256(append([]byte(sessionDomain+"\x00"), raw...))
}

// parseToken splits "swbt1.<id>.<secret>"; the id is 8..64 characters of [a-z0-9-], the secret 32 bytes.
func parseToken(header string) (id string, secret []byte, ok bool) {
	text, found := strings.CutPrefix(header, "Bearer ")
	if !found {
		return "", nil, false
	}
	text = strings.TrimSpace(text)
	if len(text) > 128 {
		return "", nil, false
	}
	parts := strings.Split(text, ".")
	if len(parts) != 3 || parts[0] != tokenPrefix || len(parts[1]) < 8 || len(parts[1]) > 64 || !validIDChars(parts[1]) {
		return "", nil, false
	}
	secret, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(secret) != 32 {
		return "", nil, false
	}
	return parts[1], secret, true
}

// validID is the id form of zones and users' scopes: 1..64 characters of [a-z0-9-] (store rule).
func validID(id string) bool {
	return len(id) >= 1 && len(id) <= 64 && validIDChars(id)
}

func validIDChars(s string) bool {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// parseRole accepts viewer, operator or admin.
func parseRole(text string) (store.Role, error) {
	r := store.Role(text)
	if rank(r) == 0 {
		return "", fmt.Errorf("role must be viewer, operator or admin: %w", store.ErrInvalid)
	}
	return r, nil
}
