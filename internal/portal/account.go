package portal

import (
	"encoding/hex"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// ownerActor names the owner in the audit log; the owner's events show the kind "owner".
func ownerActor(accountID string) access.Actor {
	return access.Actor{Name: "owner:" + accountID, Kind: "owner"}
}

// accountGet shows the account of the session: status, keys, events and the forms.
func (p *Portal) accountGet(w http.ResponseWriter, r *http.Request) {
	a, v, ok := p.accountOf(r)
	if !ok {
		redirect(w, r, "/")
		return
	}
	p.renderAccount(w, r, a, v, "")
}

func (p *Portal) renderAccount(w http.ResponseWriter, r *http.Request, a store.AccessAccount, v *session, notice string) {
	d, err := p.svc.Detail(r.Context(), a.ID)
	if err != nil {
		slog.Error("account view failed", "err", err)
		p.writeHTML(w, http.StatusInternalServerError, p.render(lang(r), "unavailable", nil))
		return
	}
	keys := make([]map[string]any, 0, len(d.Keys))
	for _, k := range d.Keys {
		keys = append(keys, map[string]any{
			"ID":         hex.EncodeToString(k.KeyID),
			"Short":      hex.EncodeToString(k.KeyID[:6]),
			"Registered": formatTime(k.RegisteredMs),
			"Grace":      formatTime(k.GraceUntilMs),
			"Revoked":    k.RevokedMs != 0,
		})
	}
	events := make([]map[string]any, 0, len(d.Events))
	for _, e := range d.Events {
		events = append(events, map[string]any{"Kind": e.Kind, "At": formatTime(e.AtMs), "Actor": e.ActorKind})
	}
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "account", map[string]any{
		"CSRF": v.csrf, "Masked": d.Account.Masked, "Status": string(d.Account.Status),
		"Keys": keys, "Events": events, "Notice": notice,
	}))
}

// tokenPost issues an enrollment token and shows it once.
func (p *Portal) tokenPost(w http.ResponseWriter, r *http.Request) {
	a, v, ok := p.accountOf(r)
	if !ok || !csrfOK(v, formValue(r, "csrf")) {
		p.denied(w, r)
		return
	}
	if !p.lim.token.Allow(a.ID, p.now()) {
		p.renderAccount(w, r, a, v, "limit")
		return
	}
	tok, expires, err := p.svc.IssueToken(r.Context(), ownerActor(a.ID), a.ID)
	switch {
	case errors.Is(err, access.ErrState):
		p.renderAccount(w, r, a, v, "inactive")
		return
	case errors.Is(err, store.ErrLimit):
		p.renderAccount(w, r, a, v, "open_tokens")
		return
	case err != nil:
		slog.Error("token not issued", "err", err)
		p.writeHTML(w, http.StatusInternalServerError, p.render(lang(r), "unavailable", nil))
		return
	}
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "token", map[string]any{
		"Token": tok, "Expires": formatTime(expires.UnixMilli()),
	}))
}

func (p *Portal) invalidatePost(w http.ResponseWriter, r *http.Request) {
	a, v, ok := p.accountOf(r)
	if !ok || !csrfOK(v, formValue(r, "csrf")) {
		p.denied(w, r)
		return
	}
	if _, err := p.svc.InvalidateTokens(r.Context(), ownerActor(a.ID), a.ID); err != nil {
		slog.Error("tokens not invalidated", "err", err)
	}
	redirect(w, r, "/account")
}

func (p *Portal) revokePost(w http.ResponseWriter, r *http.Request) {
	a, v, ok := p.accountOf(r)
	if !ok || !csrfOK(v, formValue(r, "csrf")) {
		p.denied(w, r)
		return
	}
	keyID, err := hex.DecodeString(formValue(r, "key"))
	if err != nil || len(keyID) != 32 {
		p.renderAccount(w, r, a, v, "invalid_key")
		return
	}
	if err := p.svc.RevokeKey(r.Context(), ownerActor(a.ID), a.ID, keyID); err != nil {
		p.renderAccount(w, r, a, v, "invalid_key")
		return
	}
	redirect(w, r, "/account")
}

func (p *Portal) deleteGet(w http.ResponseWriter, r *http.Request) {
	_, v, ok := p.accountOf(r)
	if !ok {
		redirect(w, r, "/")
		return
	}
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "delete", map[string]any{"CSRF": v.csrf}))
}

// deletePost removes the account of the owner. The removal is not undone by a new sign-in; the
// cooldown of the identity applies.
func (p *Portal) deletePost(w http.ResponseWriter, r *http.Request) {
	a, v, ok := p.accountOf(r)
	if !ok || !csrfOK(v, formValue(r, "csrf")) {
		p.denied(w, r)
		return
	}
	if err := p.svc.SelfDelete(r.Context(), a.ID); err != nil {
		slog.Warn("self-deletion refused", "err", err)
		p.renderAccount(w, r, a, v, "inactive")
		return
	}
	p.sess.endAccount(a.ID)
	p.setCookie(w, "", -1)
	p.writeHTML(w, http.StatusOK, p.render(lang(r), "deleted", nil))
}

func (p *Portal) logoutPost(w http.ResponseWriter, r *http.Request) {
	_, v, ok := p.accountOf(r)
	if !ok || !csrfOK(v, formValue(r, "csrf")) {
		p.denied(w, r)
		return
	}
	if c, err := r.Cookie(SessionCookie); err == nil {
		p.sess.delete(c.Value)
	}
	p.setCookie(w, "", -1)
	redirect(w, r, "/")
}

func (p *Portal) denied(w http.ResponseWriter, r *http.Request) {
	p.writeHTML(w, http.StatusForbidden, p.render(lang(r), "denied", nil))
}

// formatTime shows a Unix millisecond time in UTC, minutes precision.
func formatTime(ms int64) string {
	if ms == 0 {
		return "-"
	}
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04 UTC")
}
