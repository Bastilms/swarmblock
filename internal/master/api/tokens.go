package api

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const maxAPITokenTTL = 365 * 24 * time.Hour

var tokenNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// apiTokenView is a token without its secret.
type apiTokenView struct {
	TokenID      string `json:"token_id"`
	Name         string `json:"name"`
	Role         string `json:"role"`
	Scope        string `json:"scope"`
	ExpiresAtMs  int64  `json:"expires_at_ms"`
	CreatedAtMs  int64  `json:"created_at_ms"`
	LastUsedAtMs *int64 `json:"last_used_at_ms"`
	RevokedAtMs  *int64 `json:"revoked_at_ms"`
}

func tokenView(t store.APIToken) apiTokenView {
	v := apiTokenView{TokenID: t.ID, Name: t.Name, Role: string(t.Role), Scope: t.Scope,
		ExpiresAtMs: t.ExpiresMs, CreatedAtMs: t.CreatedMs}
	if t.LastUsedMs != 0 {
		x := t.LastUsedMs
		v.LastUsedAtMs = &x
	}
	if t.RevokedMs != 0 {
		x := t.RevokedMs
		v.RevokedAtMs = &x
	}
	return v
}

func (s *Server) listTokens(c *call) error {
	tokens, err := s.st.APITokens(c.r.Context())
	if err != nil {
		return fmt.Errorf("api tokens: %w", err)
	}
	out := make([]apiTokenView, 0, len(tokens))
	for _, t := range tokens {
		out = append(out, tokenView(t))
	}
	return c.json(http.StatusOK, out)
}

type createTokenRequest struct {
	Name    string `json:"name"`
	Role    string `json:"role"`
	Scope   string `json:"scope"`
	TTLSecs uint64 `json:"ttl_secs"`
}

type createdToken struct {
	Token string       `json:"token"`
	Info  apiTokenView `json:"info"`
}

// createToken issues "swbt1.<id>.<secret>". The secret is returned once; only its SHA-256 is stored.
func (s *Server) createToken(c *call) error {
	var req createTokenRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	if !tokenNameRE.MatchString(req.Name) {
		return errBadRequest("token name must match [a-z0-9][a-z0-9._-]{0,63}")
	}
	role, err := parseRole(req.Role)
	if err != nil {
		return errBadRequest(err.Error())
	}
	sc, err := parseScope(req.Scope)
	if err != nil {
		return errBadRequest(err.Error())
	}
	ttl := time.Duration(req.TTLSecs) * time.Second
	if req.TTLSecs == 0 || req.TTLSecs > uint64(maxAPITokenTTL/time.Second) {
		return errBadRequest("ttl must be between 1s and 365d")
	}
	ctx := c.r.Context()
	if !sc.master {
		if _, err := s.st.Zone(ctx, sc.zone); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				return errBadRequest("unknown zone '" + sc.zone + "'")
			}
			return fmt.Errorf("zone: %w", err)
		}
	}
	now := s.now()
	idRaw, err := randomBytes(12)
	if err != nil {
		return err
	}
	secret, err := randomBytes(32)
	if err != nil {
		return err
	}
	if err := c.audit("api_token.create", "api_token:"+req.Name, map[string]any{
		"role": string(role), "scope": sc.text(), "ttl_secs": req.TTLSecs, "result": "intended",
	}); err != nil {
		return err
	}
	t := store.APIToken{
		ID: fmt.Sprintf("%x", idRaw), Name: req.Name, Scope: sc.text(), Role: role,
		Hash: sha256.Sum256(secret), ExpiresMs: now.Add(ttl).UnixMilli(), CreatedMs: now.UnixMilli(),
	}
	if err := s.st.CreateAPIToken(ctx, t); err != nil {
		if errors.Is(err, store.ErrExists) {
			return errConflict("an active token with this name already exists")
		}
		return fmt.Errorf("create token: %w", err)
	}
	text := fmt.Sprintf("%s.%s.%s", tokenPrefix, t.ID, b64(secret))
	return c.json(http.StatusCreated, createdToken{Token: text, Info: tokenView(t)})
}

// revokeToken ends a token at once; it cannot be used again.
func (s *Server) revokeToken(c *call) error {
	id := c.r.PathValue("id")
	ctx := c.r.Context()
	if !validIDChars(id) || len(id) < 8 || len(id) > 64 {
		return errNotFound()
	}
	t, err := s.st.APIToken(ctx, id)
	if err != nil {
		return fromStore(err)
	}
	if err := c.audit("api_token.revoke", "api_token:"+t.Name, map[string]any{"result": "intended"}); err != nil {
		return err
	}
	revoked, err := s.st.RevokeAPIToken(ctx, id, s.now().UnixMilli())
	if err != nil {
		return fmt.Errorf("revoke token: %w", err)
	}
	if !revoked {
		return errNotFound()
	}
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}
