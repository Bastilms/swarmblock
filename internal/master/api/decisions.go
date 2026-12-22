package api

import (
	"encoding/hex"
	"math"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	defaultDecisionPage = 100
	// maxDecisionPage leaves room for one extra row that tells whether another page follows.
	maxDecisionPage = 500
	// maxTTLSecs keeps time.Duration(ttl) * time.Second from overflowing; the master applies the real cap.
	maxTTLSecs = math.MaxInt64 / int64(time.Second)
)

type decisionView struct {
	DecisionID  string   `json:"decision_id"`
	Version     uint64   `json:"version"`
	Target      string   `json:"target"`
	Action      string   `json:"action"`
	Source      string   `json:"source"`
	AdminWide   bool     `json:"admin_wide"`
	Score       float64  `json:"score"`
	Confidence  float64  `json:"confidence"`
	Scenarios   []string `json:"scenarios"`
	CreatedAtMs int64    `json:"created_at_ms"`
	ExpiresAtMs int64    `json:"expires_at_ms"`
	Strike      int      `json:"strike"`
	AuditID     int64    `json:"audit_id"`
	Origin      string   `json:"origin"`
}

func viewDecision(d wire.Decision) decisionView {
	return decisionView{
		DecisionID: d.ID, Version: d.Version, Target: d.Target.String(), Action: string(d.Action),
		Source: string(d.Source), AdminWide: d.AdminWide, Score: d.Score, Confidence: d.Confidence,
		Scenarios: nonNil(d.Scenarios), CreatedAtMs: d.CreatedAtMs, ExpiresAtMs: d.ExpiresAtMs,
		Strike: d.Strike, AuditID: d.AuditID, Origin: d.Origin,
	}
}

type decisionPage struct {
	Decisions        []decisionView `json:"decisions"`
	NextAfterVersion *uint64        `json:"next_after_version"`
}

// listDecisions pages through the active decisions of a zone in version order.
func (s *Server) listDecisions(c *call) error {
	ctx := c.r.Context()
	zone := c.r.PathValue("zone")
	if _, err := s.m.Zone(ctx, zone); err != nil {
		return fromMaster(err)
	}
	q := c.r.URL.Query()
	var f store.DecisionFilter
	switch q.Get("action") {
	case "":
	case "block":
		f.Action = wire.Block
	case "allow":
		f.Action = wire.Allow
	case "observe":
		f.Action = wire.Observe
	default:
		return errBadRequest("unknown action filter")
	}
	switch q.Get("source") {
	case "":
	case "local":
		f.Source = wire.Local
	case "peer":
		f.Source = wire.Peer
	case "community":
		f.Source = wire.Community
	case "manual":
		f.Source = wire.Manual
	default:
		return errBadRequest("unknown source filter")
	}
	if t := q.Get("target"); t != "" {
		p, err := parseTarget(t)
		if err != nil {
			return errBadRequest("target must be an address or a CIDR network")
		}
		f.Target = p
	}
	limit := defaultDecisionPage
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > maxDecisionPage {
			return errBadRequest("limit must be between 1 and 500")
		}
		limit = n
	}
	var after uint64
	if v := q.Get("after_version"); v != "" {
		n, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return errBadRequest("after_version must be a number")
		}
		after = n
	}
	ds, err := s.m.ListDecisions(ctx, c.actor(), zone, f, after, limit+1)
	if err != nil {
		return fromMaster(err)
	}
	page := decisionPage{Decisions: make([]decisionView, 0, min(len(ds), limit))}
	if len(ds) > limit {
		ds = ds[:limit]
		next := ds[limit-1].Version
		page.NextAfterVersion = &next
	}
	for _, d := range ds {
		page.Decisions = append(page.Decisions, viewDecision(d))
	}
	return c.json(http.StatusOK, page)
}

type manualDecisionRequest struct {
	Target  string `json:"target"`
	TTLSecs int64  `json:"ttl_secs"`
	Reason  string `json:"reason"`
}

// manualTTL checks the TTL of a manual decision at the API boundary; the master applies its cap.
func manualTTL(secs int64) (time.Duration, error) {
	if secs <= 0 || secs > maxTTLSecs {
		return 0, errBadRequest("ttl_secs must be positive")
	}
	return time.Duration(secs) * time.Second, nil
}

type blockView struct {
	Blocked []string `json:"blocked"`
}

// blockDecision blocks a prefix. Wide prefixes are admin-wide; the master refuses them for operators.
func (s *Server) blockDecision(c *call) error {
	var req manualDecisionRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	target, err := parseTarget(req.Target)
	if err != nil {
		return errBadRequest("target must be an address or a CIDR network")
	}
	class, err := netset.Check(target, true)
	if err != nil {
		return errUnprocessable(err.Error())
	}
	ttl, err := manualTTL(req.TTLSecs)
	if err != nil {
		return err
	}
	parts, err := s.m.ManualBlock(c.r.Context(), c.actor(), c.r.PathValue("zone"), target, req.Reason, ttl,
		class == netset.Wide)
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusCreated, blockView{Blocked: prefixStrings(parts)})
}

// allowDecision puts a prefix on the zone allowlist. Blocks overlapping it are cut around it.
func (s *Server) allowDecision(c *call) error {
	var req manualDecisionRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	target, err := parseTarget(req.Target)
	if err != nil {
		return errBadRequest("target must be an address or a CIDR network")
	}
	ttl, err := manualTTL(req.TTLSecs)
	if err != nil {
		return err
	}
	if err := s.m.ManualAllow(c.r.Context(), c.actor(), c.r.PathValue("zone"), target, req.Reason, ttl); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// removeDecision removes an active block or allow decision. Malformed IDs are simply not found.
func (s *Server) removeDecision(c *call) error {
	id := c.r.PathValue("decision")
	if len(id) != 32 {
		return errNotFound()
	}
	if _, err := hex.DecodeString(id); err != nil {
		return errNotFound()
	}
	if err := s.m.RemoveDecision(c.r.Context(), c.actor(), c.r.PathValue("zone"), id); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// parseTarget reads an address or a CIDR network; an address is a prefix of its full length.
func parseTarget(text string) (netip.Prefix, error) {
	text = strings.TrimSpace(text)
	if strings.Contains(text, "/") {
		p, err := netip.ParsePrefix(text)
		if err != nil {
			return netip.Prefix{}, err
		}
		return netset.Normalize(p), nil
	}
	a, err := netip.ParseAddr(text)
	if err != nil {
		return netip.Prefix{}, err
	}
	return netset.Normalize(netip.PrefixFrom(a, a.BitLen())), nil
}

func prefixStrings(ps []netip.Prefix) []string {
	out := make([]string, 0, len(ps))
	for _, p := range ps {
		out = append(out, p.String())
	}
	return out
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}
