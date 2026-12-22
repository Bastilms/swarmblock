package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// appendAudit writes an audit entry. Changes call it before they happen and stop if it fails (ADR-0015).
func (s *Server) appendAudit(ctx context.Context, actor, action, target string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	raw, err := json.Marshal(details)
	if err != nil {
		return fmt.Errorf("audit details: %w", err)
	}
	if _, err := s.st.AppendAudit(ctx, store.AuditEvent{
		AtMs: s.now().UnixMilli(), Actor: actor, Action: action, Target: target, Details: raw,
	}); err != nil {
		return fmt.Errorf("audit %s: %w", action, err)
	}
	return nil
}

// audit appends an entry for the caller, with its kind, role, scope and source address.
func (c *call) audit(action, target string, details map[string]any) error {
	if details == nil {
		details = map[string]any{}
	}
	p := c.p
	details["auth"] = p.kind
	details["role"] = string(p.role)
	details["scope"] = p.scope.text()
	details["source_ip"] = p.ip.String()
	return c.s.appendAudit(c.r.Context(), p.name, action, target, details)
}

type auditView struct {
	ID      int64           `json:"id"`
	AtMs    int64           `json:"at_ms"`
	Actor   string          `json:"actor"`
	Action  string          `json:"action"`
	Target  *string         `json:"target"`
	Details json.RawMessage `json:"details"`
}

type auditPage struct {
	Events       []auditView `json:"events"`
	NextBeforeID *int64      `json:"next_before_id"`
}

// listAudit pages through the audit log, newest first. A zone-scoped caller sees only its zone.
func (s *Server) listAudit(c *call) error {
	q := c.r.URL.Query()
	limit := int64(100)
	if v := q.Get("limit"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return errBadRequest("limit must be a number")
		}
		limit = min(max(n, 1), 500)
	}
	beforeID, err := optInt(q.Get("before_id"))
	if err != nil {
		return errBadRequest("before_id must be a number")
	}
	since, err := optInt(q.Get("since"))
	if err != nil {
		return errBadRequest("since must be a number")
	}
	until, err := optInt(q.Get("until"))
	if err != nil {
		return errBadRequest("until must be a number")
	}
	action, actor := q.Get("action"), q.Get("actor")
	if len(action) > 256 || len(actor) > 256 {
		return errBadRequest("invalid audit filter")
	}
	zone := q.Get("zone")
	if zone != "" && (!validID(zone) || !c.p.scope.covers(zone)) {
		return errNotFound()
	}
	if zone == "" && !c.p.scope.master {
		zone = c.p.scope.zone
	}
	events, err := s.st.AuditEvents(c.r.Context(), store.AuditFilter{
		Action: action, Actor: actor, Zone: zone, SinceMs: since, UntilMs: until,
	}, int(limit), beforeID)
	if err != nil {
		return fmt.Errorf("audit query: %w", err)
	}
	page := auditPage{Events: make([]auditView, 0, len(events))}
	for _, e := range events {
		v := auditView{ID: e.ID, AtMs: e.AtMs, Actor: e.Actor, Action: e.Action, Details: e.Details}
		if e.Target != "" {
			t := e.Target
			v.Target = &t
		}
		page.Events = append(page.Events, v)
	}
	if int64(len(events)) == limit && len(events) > 0 {
		last := events[len(events)-1].ID
		page.NextBeforeID = &last
	}
	return c.json(http.StatusOK, page)
}

// optInt parses an optional non-negative integer; "" is 0.
func optInt(text string) (int64, error) {
	if text == "" {
		return 0, nil
	}
	n, err := strconv.ParseInt(strings.TrimSpace(text), 10, 64)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("not a non-negative integer: %w", store.ErrInvalid)
	}
	return n, nil
}
