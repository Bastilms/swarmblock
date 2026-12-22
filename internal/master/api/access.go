package api

import (
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"strconv"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Access accounts are master-wide (ADR-0015): every route is master scope, viewers read and admins change.
// Identities leave only masked; hashes and sealed contact data never leave the master. All times are Unix ms.

const (
	defaultAccessPage = 100
	maxAccessPage     = 500
	maxAccessAfterLen = 64
)

// accountView is an account as the API shows it. login_identity is the masked address or null.
type accountView struct {
	AccountID          string  `json:"account_id"`
	LoginIdentity      *string `json:"login_identity"`
	Trust              float64 `json:"trust"`
	Status             string  `json:"status"`
	CreatedAtMs        int64   `json:"created_at_ms"`
	UpdatedAtMs        int64   `json:"updated_at_ms"`
	IdentityHashLegacy bool    `json:"identity_hash_legacy"`
}

// newAccountView builds the view of an account. An account without identity is legacy: its identity can be set
// once with set-identity (see access.SetIdentity). Removed accounts keep no identity.
func newAccountView(id, masked string, status store.AccessStatus, trust float64, createdMs, updatedMs int64) accountView {
	v := accountView{AccountID: id, Trust: trust, Status: string(status), CreatedAtMs: createdMs, UpdatedAtMs: updatedMs,
		IdentityHashLegacy: masked == "" && status != store.AccessRemoved}
	if masked != "" {
		v.LoginIdentity = &masked
	}
	return v
}

func accountViewOf(a store.AccessAccount) accountView {
	return newAccountView(a.ID, a.Masked, a.Status, a.Trust, a.CreatedAtMs, a.UpdatedAtMs)
}

// keyView is a registered key by its fingerprint; the key itself is never shown.
type keyView struct {
	KeyID          string `json:"key_id"`
	RegisteredAtMs int64  `json:"registered_at_ms"`
	GraceUntilMs   int64  `json:"grace_until_ms"`
	RevokedAtMs    *int64 `json:"revoked_at_ms"`
}

type accessStatsView struct {
	Accepted       int64            `json:"accepted"`
	Decisions      int64            `json:"decisions"`
	LastAcceptedMs int64            `json:"last_accepted_ms"`
	Rejected       map[string]int64 `json:"rejected"`
}

type detailView struct {
	accountView
	Keys  []keyView       `json:"keys"`
	Stats accessStatsView `json:"stats"`
}

type accessTokenView struct {
	Token       string `json:"token"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
}

// accessService returns the access service, or 404 while the access master is off.
func (c *call) accessService() (*access.Service, error) {
	acc := c.s.m.Access()
	if acc == nil {
		return nil, errNotFound()
	}
	return acc.Service, nil
}

// accessActor is the caller as the access master audits it: the same fields as the master actor (ADR-0015).
func (c *call) accessActor() access.Actor {
	a := c.actor()
	return access.Actor{Name: a.Name, Kind: "admin", Role: a.Role, Auth: a.Auth, Scope: a.Scope, Source: a.Source}
}

// accessError maps the errors of the access master to API errors.
func accessError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return errNotFound()
	case errors.Is(err, access.ErrDenied):
		return errForbidden()
	case errors.Is(err, access.ErrState):
		return errConflict("invalid state for this change")
	case errors.Is(err, store.ErrBanned):
		return errConflict("identity is banned; approve_banned is needed")
	case errors.Is(err, store.ErrExists):
		return errConflict("identity or subject belongs to a live account")
	case errors.Is(err, store.ErrConflict):
		return errConflict("conflicting update, try again")
	case errors.Is(err, access.ErrInput), errors.Is(err, store.ErrInvalid):
		return errUnprocessable("invalid input")
	case errors.Is(err, store.ErrLimit), errors.Is(err, access.ErrRateLimited):
		return errRateLimited()
	}
	return fmt.Errorf("access: %w", err)
}

// listAccessAccounts serves one page of accounts in ID order: ?after=<account ID>&limit=<1..500>.
func (s *Server) listAccessAccounts(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	q := c.r.URL.Query()
	limit := defaultAccessPage
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxAccessPage {
			return errUnprocessable("limit must be between 1 and 500")
		}
		limit = n
	}
	after := q.Get("after")
	if len(after) > maxAccessAfterLen {
		return errUnprocessable("after is too long")
	}
	page, err := svc.AccountPage(c.r.Context(), after, limit)
	if err != nil {
		return accessError(err)
	}
	out := make([]accountView, 0, len(page))
	for _, a := range page {
		out = append(out, newAccountView(a.ID, a.Masked, a.Status, a.Trust, a.CreatedAtMs, a.UpdatedAtMs))
	}
	return c.json(http.StatusOK, out)
}

// createAccessAccount creates an account; login_identity may be null for an account without identity.
func (s *Server) createAccessAccount(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	var req struct {
		LoginIdentity *string `json:"login_identity"`
		ApproveBanned bool    `json:"approve_banned"`
	}
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	login := ""
	if req.LoginIdentity != nil {
		login = *req.LoginIdentity
	}
	a, err := svc.CreateAccount(c.r.Context(), c.accessActor(), login, req.ApproveBanned)
	if err != nil {
		return accessError(err)
	}
	return c.json(http.StatusCreated, accountViewOf(a))
}

func (s *Server) accessAccount(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	d, err := svc.Detail(c.r.Context(), c.r.PathValue("id"))
	if err != nil {
		return accessError(err)
	}
	st, err := svc.AccountStats(c.r.Context(), d.Account.ID)
	if err != nil {
		return accessError(err)
	}
	keys := make([]keyView, 0, len(d.Keys))
	for _, k := range d.Keys {
		kv := keyView{KeyID: hex.EncodeToString(k.KeyID), RegisteredAtMs: k.RegisteredMs, GraceUntilMs: k.GraceUntilMs}
		if k.RevokedMs != 0 {
			r := k.RevokedMs
			kv.RevokedAtMs = &r
		}
		keys = append(keys, kv)
	}
	return c.json(http.StatusOK, detailView{accountView: accountViewOf(d.Account), Keys: keys, Stats: accessStatsOf(st)})
}

func (s *Server) accessAccountStats(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	st, err := svc.AccountStats(c.r.Context(), c.r.PathValue("id"))
	if err != nil {
		return accessError(err)
	}
	return c.json(http.StatusOK, accessStatsOf(st))
}

func accessStatsOf(st access.Stats) accessStatsView {
	rej := st.Rejected
	if rej == nil {
		rej = map[string]int64{}
	}
	return accessStatsView{Accepted: st.Accepted, Decisions: st.Decisions, LastAcceptedMs: st.LastAcceptedMs, Rejected: rej}
}

func (s *Server) suspendAccess(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	if err := svc.Suspend(c.r.Context(), c.accessActor(), c.r.PathValue("id")); err != nil {
		return accessError(err)
	}
	return c.noContent()
}

func (s *Server) resumeAccess(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	if err := svc.Resume(c.r.Context(), c.accessActor(), c.r.PathValue("id")); err != nil {
		return accessError(err)
	}
	return c.noContent()
}

// removeAccess removes an account. ban=true also blocks its identity; an optional body with login_identity gives
// the address of an account whose identity is not stored, and needs ban=true.
func (s *Server) removeAccess(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	ban := false
	if v := c.r.URL.Query().Get("ban"); v != "" {
		if ban, err = strconv.ParseBool(v); err != nil {
			return errBadRequest("ban must be true or false")
		}
	}
	var body struct {
		LoginIdentity string `json:"login_identity"`
	}
	if err := decodeOptionalJSON(c.r, &body); err != nil {
		return err
	}
	if body.LoginIdentity != "" && !ban {
		return errUnprocessable("login_identity is only used with ban=true")
	}
	if err := svc.RemoveWithIdentity(c.r.Context(), c.accessActor(), c.r.PathValue("id"), body.LoginIdentity, ban); err != nil {
		return accessError(err)
	}
	return c.noContent()
}

// setAccessIdentity gives an account without identity its address (once).
func (s *Server) setAccessIdentity(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	var req struct {
		LoginIdentity string `json:"login_identity"`
	}
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	a, err := svc.SetIdentity(c.r.Context(), c.accessActor(), c.r.PathValue("id"), req.LoginIdentity)
	if err != nil {
		return accessError(err)
	}
	return c.json(http.StatusOK, accountViewOf(a))
}

// unbanAccess lifts the block entry of an address, given in the body (never stored).
func (s *Server) unbanAccess(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	var req struct {
		LoginIdentity string `json:"login_identity"`
	}
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	if err := svc.Unban(c.r.Context(), c.accessActor(), req.LoginIdentity); err != nil {
		return accessError(err)
	}
	return c.noContent()
}

func (s *Server) revokeAccessKey(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	keyID, err := hex.DecodeString(c.r.PathValue("key"))
	if err != nil || len(keyID) != 32 {
		return errUnprocessable("key id must be 64 hex characters")
	}
	if err := svc.RevokeKey(c.r.Context(), c.accessActor(), c.r.PathValue("id"), keyID); err != nil {
		return accessError(err)
	}
	return c.noContent()
}

// issueAccessToken returns the enrollment token once. The response is never cached.
func (s *Server) issueAccessToken(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	tok, exp, err := svc.IssueToken(c.r.Context(), c.accessActor(), c.r.PathValue("id"))
	if err != nil {
		return accessError(err)
	}
	c.w.Header().Set("Cache-Control", "no-store")
	return c.json(http.StatusCreated, accessTokenView{Token: tok, ExpiresAtMs: exp.UnixMilli()})
}

func (s *Server) invalidateAccessTokens(c *call) error {
	svc, err := c.accessService()
	if err != nil {
		return err
	}
	n, err := svc.InvalidateTokens(c.r.Context(), c.accessActor(), c.r.PathValue("id"))
	if err != nil {
		return accessError(err)
	}
	return c.json(http.StatusOK, map[string]int64{"invalidated": n})
}
