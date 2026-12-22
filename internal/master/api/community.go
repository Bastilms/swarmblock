package api

import (
	"encoding/hex"
	"net/http"
	"unicode/utf8"
)

// maxCommunityReason is the longest reason of an administrator's withdrawal, in characters.
const maxCommunityReason = 256

// communityStatus serves GET /api/v1/community: the candidates and the active decisions of the community master.
func (s *Server) communityStatus(c *call) error {
	v, err := c.s.m.CommunityStatus(c.r.Context(), c.actor())
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, v)
}

// withdrawCommunity serves POST /api/v1/community/decisions/{id}/withdraw. The ID is the wire ID of the canary or the
// block version, as shown by GET /api/v1/community.
func (s *Server) withdrawCommunity(c *call) error {
	var req struct {
		Reason string `json:"reason"`
	}
	if err := decodeOptionalJSON(c.r, &req); err != nil {
		return err
	}
	if utf8.RuneCountInString(req.Reason) > maxCommunityReason {
		return errBadRequest("reason must be at most 256 characters")
	}
	id, err := hex.DecodeString(c.r.PathValue("id"))
	if err != nil || len(id) != 16 {
		return errBadRequest("decision id must be 32 hex characters")
	}
	if err := c.s.m.WithdrawCommunity(c.r.Context(), c.actor(), id, req.Reason); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}
