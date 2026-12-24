package api

import (
	"encoding/hex"
	"encoding/json"
	"net/http"
	"unicode/utf8"

	"git.ar21.de/sebleh/swarmblock/internal/master"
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

// joinCommunityRequest is the body of POST /api/v1/community/join. Missing receive_mode is "none", missing
// send_enabled is false.
type joinCommunityRequest struct {
	Token        string          `json:"token"`
	SendEnabled  bool            `json:"send_enabled"`
	ReceiveMode  string          `json:"receive_mode"`
	AcceptPolicy json.RawMessage `json:"accept_policy"`
}

// joinCommunity serves POST /api/v1/community/join: this master joins an access master with a token.
func (s *Server) joinCommunity(c *call) error {
	var req joinCommunityRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	if req.ReceiveMode == "" {
		req.ReceiveMode = "none"
	}
	acc, err := policyText(req.AcceptPolicy)
	if err != nil {
		return err
	}
	if req.Token == "" {
		return errBadRequest("token is required")
	}
	v, err := c.s.m.JoinCommunity(c.r.Context(), c.actor(), master.CommunityJoin{Token: req.Token,
		SendEnabled: req.SendEnabled, Receive: req.ReceiveMode, AcceptPolicy: orEmpty(acc)})
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, map[string]any{"account_id": v.AccountID, "access_master_id": v.AccessMasterID,
		"community_master_id": v.CommunityMaster, "grace_until_ms": v.GraceUntilMs, "data_endpoint": v.DataEndpoint})
}

// leaveCommunity serves DELETE /api/v1/community/join: this master leaves its access master.
func (s *Server) leaveCommunity(c *call) error {
	if err := decodeOptionalJSON(c.r, &struct{}{}); err != nil {
		return err
	}
	if err := c.s.m.LeaveCommunity(c.r.Context(), c.actor()); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}
