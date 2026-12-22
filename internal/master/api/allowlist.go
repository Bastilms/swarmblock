package api

import (
	"net/http"
)

// allowlistBody is the complete list of entries of a scope; the change replaces the whole list.
type allowlistBody struct {
	Entries *[]string `json:"entries"`
	// Reason is required for entries wider than the operator may allow; it goes into the audit event.
	Reason string `json:"reason,omitempty"`
}

// allowlistView is the state of a scope after a read or change. A change also counts the adjusted blocks.
type allowlistView struct {
	Entries []string    `json:"entries"`
	Adjust  *adjustView `json:"adjust,omitempty"`
}

// maxAllowlistBody fits the largest allowed list (wire.MaxAllowlist entries of up to 50 bytes).
const maxAllowlistBody = 256 << 10

// getAllowlist reads the entries of "global" or of a zone.
func (s *Server) getAllowlist(c *call, scope string) error {
	if scope != "global" {
		if _, err := s.m.Zone(c.r.Context(), scope); err != nil {
			return fromMaster(err)
		}
	}
	return c.json(http.StatusOK, allowlistView{Entries: prefixStrings(s.m.Allowlist(scope))})
}

// putAllowlist replaces the entries of "global" or of a zone. The body must carry "entries".
func (s *Server) putAllowlist(c *call, scope string) error {
	var body allowlistBody
	if err := decodeJSON(c.r, &body); err != nil {
		return err
	}
	if body.Entries == nil {
		return errBadRequest("entries is required")
	}
	res, err := s.m.SetAllowlist(c.r.Context(), c.actor(), scope, *body.Entries, body.Reason)
	if err := adjustOK(err); err != nil {
		return fromMaster(err)
	}
	adj := viewAdjust(res)
	return c.json(http.StatusOK, allowlistView{Entries: prefixStrings(s.m.Allowlist(scope)), Adjust: &adj})
}

func (s *Server) getGlobalAllowlist(c *call) error { return s.getAllowlist(c, "global") }
func (s *Server) putGlobalAllowlist(c *call) error { return s.putAllowlist(c, "global") }
func (s *Server) getZoneAllowlist(c *call) error   { return s.getAllowlist(c, c.r.PathValue("zone")) }
func (s *Server) putZoneAllowlist(c *call) error   { return s.putAllowlist(c, c.r.PathValue("zone")) }
