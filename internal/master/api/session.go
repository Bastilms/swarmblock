package api

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const maxTOTPInput = 16

// meBody is the body of /me and of a successful login.
type meBody struct {
	Kind         string  `json:"kind"`
	Name         string  `json:"name"`
	Role         string  `json:"role"`
	Scope        string  `json:"scope"`
	ExpiresAtMs  int64   `json:"expires_at_ms"`
	IdleTimeoutS *int64  `json:"idle_timeout_secs"`
	CSRFToken    *string `json:"csrf_token"`
}

func (s *Server) me(c *call) error {
	p := c.p
	body := meBody{Kind: p.kind, Name: p.name, Role: string(p.role), Scope: p.scope.text(), ExpiresAtMs: p.expiresMs}
	if p.kind == "session" {
		idle := int64(sessionIdle / time.Second)
		body.IdleTimeoutS = &idle
		body.CSRFToken = &p.csrf
	}
	return c.json(http.StatusOK, body)
}

type loginRequest struct {
	Name     string `json:"name"`
	Password string `json:"password"`
	TOTPCode string `json:"totp_code"`
}

// login checks origin, budgets, password and TOTP (replay-protected) and starts a session. All failures
// except busy and rate limit answer the same 401.
func (s *Server) login(c *call) error {
	var req loginRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	now := s.now()
	ip := c.ip
	if s.guard.ipLocked(ip, now) {
		return errRateLimited()
	}
	origin := c.r.Header.Get("Origin")
	if origin != "" && !s.origins[lower(origin)] {
		return refuseOrigin(ip, origin)
	}
	if origin == "" {
		return errForbidden()
	}
	nameOK := validUserName(req.Name)
	key := ""
	if nameOK {
		key = req.Name
	}
	if s.guard.loginLocked(key, ip, now) {
		return errRateLimited()
	}
	res, ok := s.guard.reserve(key, ip, now)
	if !ok {
		slog.Warn("admin api: too many failed logins, source or name locked", "client", ip)
		return errRateLimited()
	}
	ctx := c.r.Context()
	user, found, err := s.lookupUser(ctx, req.Name, nameOK)
	if err != nil {
		return err
	}
	inputOK := len(req.Password) <= maxPassword && len(req.TOTPCode) <= maxTOTPInput
	pwOK := false
	if inputOK {
		if err := s.acquireHash(ctx.Done()); err != nil {
			s.guard.refund(res, now)
			return err
		}
		stored := s.dummyHash
		if found {
			stored = user.PasswordHash
		}
		pwOK = verifyPassword(req.Password, stored)
		s.releaseHash()
	}
	reason, err := s.checkSecondFactor(ctx, user, found, pwOK, inputOK, req.TOTPCode, now)
	if err != nil {
		return err
	}
	if reason != "" {
		s.appendLoginFailure(ctx, ip, req.Name, nameOK, reason)
		return errUnauthorized()
	}
	s.guard.succeed(res, now)
	if err := s.appendAudit(ctx, user.Name, "session.login", userTarget(user.Name), map[string]any{
		"role": string(user.Role), "scope": user.Scope, "source_ip": ip.String(), "user_agent": userAgent(c.r),
	}); err != nil {
		return err
	}
	sid, err := randomBytes(32)
	if err != nil {
		return err
	}
	csrf, err := randomBytes(32)
	if err != nil {
		return err
	}
	hash := sessionHash(sid)
	nowMs := now.UnixMilli()
	expires := now.Add(sessionAbsolute).UnixMilli()
	if err := s.st.CreateSession(ctx, store.Session{
		Hash: hash, UserName: user.Name, CSRFToken: b64(csrf), IP: ip.String(), UserAgent: userAgent(c.r),
		CreatedMs: nowMs, LastSeenMs: nowMs, ExpiresMs: expires,
	}); err != nil {
		return fmt.Errorf("create session: %w", err)
	}
	if err := s.st.RecordLogin(ctx, user.Name, nowMs); err != nil {
		return fmt.Errorf("record login: %w", err)
	}
	http.SetCookie(c.w, &http.Cookie{
		Name: sessionCookie, Value: b64(sid), Path: "/", MaxAge: int(sessionAbsolute / time.Second),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	idle := int64(sessionIdle / time.Second)
	token := b64(csrf)
	return c.json(http.StatusOK, meBody{
		Kind: "session", Name: user.Name, Role: string(user.Role), Scope: user.Scope,
		ExpiresAtMs: expires, IdleTimeoutS: &idle, CSRFToken: &token,
	})
}

// lookupUser reads the user for a valid name; unknown names are not an error.
func (s *Server) lookupUser(ctx context.Context, name string, valid bool) (store.User, bool, error) {
	if !valid {
		return store.User{}, false, nil
	}
	u, err := s.st.User(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return store.User{}, false, nil
	}
	if err != nil {
		return store.User{}, false, fmt.Errorf("user: %w", err)
	}
	return u, true, nil
}

// checkSecondFactor returns the failure reason, or "" if the TOTP code is accepted and consumed.
func (s *Server) checkSecondFactor(ctx context.Context, u store.User, found, pwOK, inputOK bool,
	code string, now time.Time) (string, error) {
	switch {
	case !found:
		return "unknown_user", nil
	case !pwOK || !inputOK:
		return "bad_password", nil
	}
	secret, err := s.seal.open(u.Name, u.TOTPSecret)
	if err != nil {
		return "", fmt.Errorf("totp secret of %s: %w", u.Name, err)
	}
	step, ok := totpVerify(secret, code, now.UnixMilli())
	switch {
	case !ok:
		return "bad_totp", nil
	case u.Disabled:
		return "disabled", nil
	}
	consumed, err := s.st.ConsumeTOTPStep(ctx, u.Name, step)
	if err != nil {
		return "", fmt.Errorf("totp step: %w", err)
	}
	if !consumed {
		return "totp_replay", nil
	}
	return "", nil
}

// appendLoginFailure records a failed login. It is best effort: the 401 is sent either way.
func (s *Server) appendLoginFailure(ctx context.Context, ip netip.Addr, name string, nameOK bool, reason string) {
	target := ""
	if nameOK {
		target = userTarget(name)
	}
	if err := s.appendAudit(ctx, "anonymous", "session.login_failed", target,
		map[string]any{"source_ip": ip.String(), "reason": reason}); err != nil {
		slog.Warn("admin api: cannot audit failed login", "error", err)
	}
}

// logout ends the session of the caller. Token callers get 400.
func (s *Server) logout(c *call) error {
	p := c.p
	if p.kind != "session" {
		return errBadRequest("not a session")
	}
	if err := c.audit("session.logout", userTarget(p.name), nil); err != nil {
		return err
	}
	if _, err := s.st.DeleteSession(c.r.Context(), p.sessionHash); err != nil {
		return fmt.Errorf("delete session: %w", err)
	}
	http.SetCookie(c.w, &http.Cookie{
		Name: sessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

func userTarget(name string) string { return "user:" + name }

func userAgent(r *http.Request) string {
	ua := r.UserAgent()
	out := make([]byte, 0, 200)
	for i := 0; i < len(ua) && len(out) < 200; i++ {
		if ua[i] >= 0x20 && ua[i] < 0x7f {
			out = append(out, ua[i])
		}
	}
	return string(out)
}

func b64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

func lower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 32
		}
	}
	return string(b)
}
