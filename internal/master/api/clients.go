package api

import (
	"net/http"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// clientView is a client or bouncer. Addresses, the enforcer's report and the scenario version are set for
// operator and above only; viewers get null.
type clientView struct {
	ClientID      string  `json:"client_id"`
	Kind          string  `json:"kind"`
	Status        string  `json:"status"`
	Trust         float64 `json:"trust"`
	DryRun        bool    `json:"dry_run"`
	DryRunUntilMs *int64  `json:"dry_run_until_ms"`
	EnrolledAtMs  int64   `json:"enrolled_at_ms"`
	LastSeenMs    *int64  `json:"last_seen_ms"`
	LastAddr      *string `json:"last_addr"`
	// AddressAlarmOpen is true while the address last seen differs from the confirmed one (operator and above).
	AddressAlarmOpen bool    `json:"address_alarm_open"`
	ConfirmedAddr    *string `json:"confirmed_address"`
	// CoveringBlocks counts the active blocks that cover the address of an open alarm (operator and above).
	CoveringBlocks  *int    `json:"covering_blocks"`
	ScenarioVersion *uint64 `json:"scenario_version"`
	// Version is the program version the client reported; null if none (operator and above).
	Version             *string       `json:"version"`
	EnforcerReport      *enforcerView `json:"enforcer_report"`
	EnforcerUnreachable *bool         `json:"enforcer_unreachable"`
}

// enforcerView is the latest report of a client's enforcer and when the master received it.
type enforcerView struct {
	*wire.EnforcerReport
	ReceivedAtMs int64 `json:"received_at_ms"`
}

func viewClient(cl store.Client, withAddr bool) clientView {
	v := clientView{
		ClientID: cl.ID, Kind: string(cl.Kind), Status: string(cl.Status), Trust: cl.Trust,
		DryRun: cl.DryRun.Enabled, DryRunUntilMs: untilOf(cl.DryRun), EnrolledAtMs: cl.EnrolledAtMs,
	}
	if cl.LastSeenMs != 0 {
		v.LastSeenMs = &cl.LastSeenMs
	}
	if withAddr {
		v.LastAddr = optString(cl.LastAddr)
	}
	return v
}

func optString(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// listClients returns the clients and bouncers of a zone.
func (s *Server) listClients(c *call) error {
	ctx := c.r.Context()
	zone := c.r.PathValue("zone")
	if _, err := s.m.Zone(ctx, zone); err != nil {
		return fromMaster(err)
	}
	cs, err := s.m.Clients(ctx, zone)
	if err != nil {
		return fromMaster(err)
	}
	withAddr := rank(c.p.role) >= rank(store.RoleOperator)
	var addrs map[string]master.ClientAddress
	if withAddr {
		list, err := s.m.ClientAddresses(ctx, c.actor(), zone)
		if err != nil {
			return fromMaster(err)
		}
		addrs = make(map[string]master.ClientAddress, len(list))
		for _, a := range list {
			addrs[a.ID] = a
		}
	}
	out := make([]clientView, 0, len(cs))
	for _, cl := range cs {
		v := viewClient(cl, withAddr)
		if withAddr {
			a := addrs[cl.ID]
			v.AddressAlarmOpen = a.Pending
			v.ConfirmedAddr = optString(a.ConfirmedAddr)
			if a.Pending {
				n := a.CoveringBlocks
				v.CoveringBlocks = &n
			}
			rep, receivedMs, unreachable := s.m.EnforcerReport(zone, cl.ID)
			if rep != nil {
				v.EnforcerReport = &enforcerView{EnforcerReport: rep, ReceivedAtMs: receivedMs}
			}
			v.EnforcerUnreachable = &unreachable
			sv := s.m.ScenarioVersion(zone, cl.ID)
			v.ScenarioVersion = &sv
			v.Version = optString(cl.Version)
		}
		out = append(out, v)
	}
	return c.json(http.StatusOK, out)
}

type approveRequest struct {
	Trust           *float64 `json:"trust"`
	ExpectedAddress *string  `json:"expected_address"`
}

// adjustView counts what a change did to the existing blocks of its zone: cut around it, lifted, kept as
// admin-wide blocks that cannot be cut, and failed (retried later).
type adjustView struct {
	Cut    int `json:"cut"`
	Lifted int `json:"lifted"`
	Kept   int `json:"kept"`
	Failed int `json:"failed"`
}

func viewAdjust(r master.AdjustResult) adjustView {
	return adjustView{Cut: r.Cut, Lifted: r.Lifted, Kept: r.Kept, Failed: r.Failed}
}

// approveClient activates a pending client. An explicit trust needs admin. The answer counts the blocks the
// approval adjusted.
func (s *Server) approveClient(c *call) error {
	var req approveRequest
	if err := decodeOptionalJSON(c.r, &req); err != nil {
		return err
	}
	if req.Trust != nil && rank(c.p.role) < rank(store.RoleAdmin) {
		return errForbidden()
	}
	var expected *netip.Addr
	if req.ExpectedAddress != nil {
		a, err := netip.ParseAddr(*req.ExpectedAddress)
		if err != nil {
			return errBadRequest("expected_address is not an IP address")
		}
		expected = &a
	}
	res, err := s.m.ApproveClient(c.r.Context(), c.actor(), c.r.PathValue("zone"), c.r.PathValue("client"),
		expected, req.Trust)
	if err := adjustOK(err); err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, viewAdjust(res))
}

type addressRequest struct {
	Address string `json:"address"`
}

// confirmClientAddress confirms the address the master holds for an active client.
func (s *Server) confirmClientAddress(c *call) error {
	var req addressRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	addr, err := netip.ParseAddr(req.Address)
	if err != nil {
		return errBadRequest("address is not an IP address")
	}
	res, err := s.m.ConfirmClientAddress(c.r.Context(), c.actor(), c.r.PathValue("zone"), c.r.PathValue("client"),
		addr)
	if err := adjustOK(err); err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusOK, viewAdjust(res))
}

// suspendClient stops a client until it is unsuspended.
func (s *Server) suspendClient(c *call) error {
	if err := s.m.SuspendClient(c.r.Context(), c.actor(), c.r.PathValue("zone"), c.r.PathValue("client")); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// unsuspendClient lifts the suspension of a client.
func (s *Server) unsuspendClient(c *call) error {
	if err := s.m.UnsuspendClient(c.r.Context(), c.actor(), c.r.PathValue("zone"), c.r.PathValue("client")); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// removeClient deletes a client and revokes its key and certificate.
func (s *Server) removeClient(c *call) error {
	if err := s.m.RemoveClient(c.r.Context(), c.actor(), c.r.PathValue("zone"), c.r.PathValue("client")); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

// setClientDryRun switches the dry run of one client or bouncer.
func (s *Server) setClientDryRun(c *call) error {
	var dry wire.DryRun
	if err := decodeJSON(c.r, &dry); err != nil {
		return err
	}
	if err := s.m.SetClientDryRun(c.r.Context(), c.actor(), c.r.PathValue("zone"), c.r.PathValue("client"),
		dry); err != nil {
		return fromMaster(err)
	}
	return c.noContent()
}

type enrollmentRequest struct {
	Kind    string `json:"kind"`
	TTLSecs int64  `json:"ttl_secs"`
}

type enrollmentView struct {
	Token       string `json:"token"`
	ExpiresAtMs int64  `json:"expires_at_ms"`
}

// maxEnrollmentTTLSecs is the longest validity of an enrollment token (7 days).
const maxEnrollmentTTLSecs = 7 * 24 * 3600

// createEnrollmentToken returns a one-time token; the plaintext is only in this response.
func (s *Server) createEnrollmentToken(c *call) error {
	var req enrollmentRequest
	if err := decodeJSON(c.r, &req); err != nil {
		return err
	}
	var kind store.ClientKind
	switch req.Kind {
	case "client":
		kind = store.KindClient
	case "bouncer":
		kind = store.KindBouncer
	default:
		return errBadRequest("kind must be client or bouncer")
	}
	if req.TTLSecs < 1 || req.TTLSecs > maxEnrollmentTTLSecs {
		return errBadRequest("ttl_secs must be between 1 and 604800")
	}
	ctx := c.r.Context()
	zone := c.r.PathValue("zone")
	if _, err := s.m.Zone(ctx, zone); err != nil {
		return fromMaster(err)
	}
	ttl := time.Duration(req.TTLSecs) * time.Second
	token, err := s.m.CreateEnrollmentToken(ctx, c.actor(), zone, kind, ttl)
	if err != nil {
		return fromMaster(err)
	}
	return c.json(http.StatusCreated, enrollmentView{Token: token, ExpiresAtMs: s.m.Now() + ttl.Milliseconds()})
}
