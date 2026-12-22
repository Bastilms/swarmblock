package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strconv"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
)

// Peers are the federation partners of this master (ADR-0013, ADR-0015). Every route is master-wide: viewers read,
// administrators change. Offers are signed by the peer and must match the fingerprints the operator confirmed out
// of band; keys and certificates leave only as fingerprints, except in this master's own offer.

// maxPeerBody bounds a request that carries an offer: the offer itself (peer.MaxOfferBytes) plus the settings.
const maxPeerBody = peer.MaxOfferBytes + 16<<10

// peerPreviewView is what the operator compares out of band before importing an offer.
type peerPreviewView struct {
	MasterID      string `json:"master_id"`
	OperatorID    string `json:"operator_id"`
	Endpoint      string `json:"endpoint"`
	TLSServerName string `json:"tls_server_name"`
	CAFingerprint string `json:"ca_fingerprint"`
	KeyID         string `json:"key_id"`
}

type offerRequest struct {
	Offer json.RawMessage `json:"offer"` // the signed offer as the peer exported it
}

// peerConfirm holds the fingerprints the operator checked against the preview.
type peerConfirm struct {
	CAFingerprint string `json:"ca_fingerprint"`
	KeyID         string `json:"key_id"`
}

type importPeerRequest struct {
	Offer         json.RawMessage `json:"offer"`
	Confirm       peerConfirm     `json:"confirm"`
	Role          string          `json:"role"`
	Canary        bool            `json:"canary"`
	Enabled       *bool           `json:"enabled"` // default true
	ReceiveMode   string          `json:"receive_mode"`
	SendEnabled   bool            `json:"send_enabled"`
	TrustLevel    string          `json:"trust_level"`
	TrustScore    float64         `json:"trust_score"`
	OperatorID    string          `json:"operator_id"`
	Endpoint      string          `json:"endpoint"`
	TLSServerName string          `json:"tls_server_name"`
	AcceptPolicy  json.RawMessage `json:"accept_policy"`
	ForwardPolicy json.RawMessage `json:"forward_policy"`
	RateLimits    json.RawMessage `json:"rate_limits"`
}

// updatePeerRequest changes only the fields that are present; an empty operator_id deletes the operator.
type updatePeerRequest struct {
	Endpoint      *string         `json:"endpoint"`
	TLSServerName *string         `json:"tls_server_name"`
	OperatorID    *string         `json:"operator_id"`
	Role          *string         `json:"role"`
	Canary        *bool           `json:"canary"`
	TrustLevel    *string         `json:"trust_level"`
	TrustScore    *float64        `json:"trust_score"`
	SendEnabled   *bool           `json:"send_enabled"`
	ReceiveMode   *string         `json:"receive_mode"`
	AcceptPolicy  json.RawMessage `json:"accept_policy"`
	ForwardPolicy json.RawMessage `json:"forward_policy"`
	RateLimits    json.RawMessage `json:"rate_limits"`
}

// policyText returns a policy or rate-limit object as the text the master parses. Absent or null is nil (the
// default); anything that is not an object is refused, so that policies never arrive as strings inside strings.
func policyText(raw json.RawMessage) (*string, error) {
	t := bytes.TrimSpace(raw)
	if len(t) == 0 || string(t) == "null" {
		return nil, nil
	}
	if t[0] != '{' {
		return nil, errUnprocessable("policies and rate_limits must be JSON objects")
	}
	s := string(t)
	return &s, nil
}

// orEmpty turns an optional policy text into the master's form, where empty means the default.
func orEmpty(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func (s *Server) listPeers(c *call) error {
	views, err := c.s.m.Peers(c.r.Context(), c.actor())
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, views)
}

func (s *Server) getPeer(c *call) error {
	v, err := c.s.m.PeerInfo(c.r.Context(), c.actor(), c.r.PathValue("id"))
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, v)
}

// previewPeer verifies an offer and returns what the operator must compare. Nothing is stored.
func (s *Server) previewPeer(c *call) error {
	var req offerRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	o, prints, err := master.PreviewPeerOffer(req.Offer)
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, peerPreviewView{MasterID: o.Master, OperatorID: o.Operator, Endpoint: o.Endpoint,
		TLSServerName: o.ServerName, CAFingerprint: prints.CA, KeyID: prints.KeyID})
}

func (s *Server) importPeer(c *call) error {
	var req importPeerRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	acc, err := policyText(req.AcceptPolicy)
	if err != nil {
		return err
	}
	fwd, err := policyText(req.ForwardPolicy)
	if err != nil {
		return err
	}
	rl, err := policyText(req.RateLimits)
	if err != nil {
		return err
	}
	spec := master.PeerSpec{
		Role: req.Role, Canary: req.Canary, Disabled: req.Enabled != nil && !*req.Enabled,
		Receive: req.ReceiveMode, SendEnabled: req.SendEnabled, TrustLevel: req.TrustLevel, Trust: req.TrustScore,
		OperatorID: req.OperatorID, Endpoint: req.Endpoint, ServerName: req.TLSServerName,
		AcceptPolicy: orEmpty(acc), ForwardPolicy: orEmpty(fwd), RateLimits: orEmpty(rl),
	}
	confirm := peer.Fingerprints{CA: req.Confirm.CAFingerprint, KeyID: req.Confirm.KeyID}
	p, err := c.s.m.AddPeer(c.r.Context(), c.actor(), req.Offer, confirm, spec)
	if err != nil {
		return fromMaster(err)
	}
	v, err := c.s.m.PeerInfo(c.r.Context(), c.actor(), p.MasterID)
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusCreated, v)
}

func (s *Server) updatePeer(c *call) error {
	var req updatePeerRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	acc, err := policyText(req.AcceptPolicy)
	if err != nil {
		return err
	}
	fwd, err := policyText(req.ForwardPolicy)
	if err != nil {
		return err
	}
	rl, err := policyText(req.RateLimits)
	if err != nil {
		return err
	}
	ch := master.PeerChange{
		Endpoint: req.Endpoint, OperatorID: req.OperatorID, Role: req.Role, Canary: req.Canary,
		ServerName: req.TLSServerName, TrustLevel: req.TrustLevel, Trust: req.TrustScore,
		SendEnabled: req.SendEnabled, Receive: req.ReceiveMode,
		AcceptPolicy: acc, ForwardPolicy: fwd, RateLimits: rl,
	}
	if _, err := c.s.m.UpdatePeer(c.r.Context(), c.actor(), c.r.PathValue("id"), ch); err != nil {
		return fromMaster(err)
	}
	v, err := c.s.m.PeerInfo(c.r.Context(), c.actor(), c.r.PathValue("id"))
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, v)
}

// setPeerEnabled enables or disables a peer; disabling ends its streams and withdraws what it adopted.
func (s *Server) setPeerEnabled(c *call) error {
	var req struct {
		Enabled *bool `json:"enabled"`
	}
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	if req.Enabled == nil {
		return errUnprocessable("enabled is required")
	}
	if _, err := c.s.m.UpdatePeer(c.r.Context(), c.actor(), c.r.PathValue("id"), master.PeerChange{Enabled: req.Enabled}); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

func (s *Server) withdrawPeer(c *call) error {
	if err := decodeOptionalJSON(c.r, &struct{}{}); err != nil {
		return err
	}
	n, err := c.s.m.WithdrawPeer(c.r.Context(), c.actor(), c.r.PathValue("id"))
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, map[string]int{"withdrawn": n})
}

// removePeer withdraws the decisions of a peer, revokes its key and removes it. keep_key=true leaves the key
// unrevoked, so the same peer can be imported again.
func (s *Server) removePeer(c *call) error {
	keep := false
	if v := c.r.URL.Query().Get("keep_key"); v != "" {
		b, err := strconv.ParseBool(v)
		if err != nil {
			return errBadRequest("keep_key must be true or false")
		}
		keep = b
	}
	if err := c.s.m.RemovePeer(c.r.Context(), c.actor(), c.r.PathValue("id"), keep); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// ownPeerOffer returns this master's signed offer for its peers. It carries the key material by design.
func (s *Server) ownPeerOffer(c *call) error {
	o, err := c.s.m.OwnPeerOffer()
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, o)
}
