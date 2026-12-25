package api

import (
	"fmt"
	"net/http"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// route is one row of the route table. It is the only place where a route, its role and its body limit
// are declared; the mux is registered from it.
type route struct {
	method, path string
	role         store.Role // minimum role; "" means no authentication (login)
	master       bool       // also requires master scope
	maxBody      int64      // bytes; 0 for routes without a body
	handle       func(*call) error
}

// handler context of one request.
type call struct {
	s  *Server
	w  http.ResponseWriter
	r  *http.Request
	ip netip.Addr
	p  *principal // set by authorize for authenticated routes
}

func (c *call) json(status int, v any) error {
	writeJSON(c.w, status, v)
	return nil
}

func (c *call) noContent() error {
	c.w.WriteHeader(http.StatusNoContent)
	return nil
}

// actor is the caller as the administration functions of the master see it. Scope is empty for a
// master-wide credential.
func (c *call) actor() master.Actor {
	a := master.Actor{Name: c.p.name, Role: c.p.role, Auth: "session", Scope: c.p.scope.zone, Source: c.ip.String()}
	if c.p.kind == "token" {
		a.Auth = "api_token"
	}
	return a
}

// routes is the route table of the admin API. Zone routes (path parameter zone) are added with the zone
// handlers; they are checked against the scope of the caller by authorize.
func routes(s *Server) []route {
	const (
		viewer   = store.RoleViewer
		operator = store.RoleOperator
		admin    = store.RoleAdmin
	)
	return []route{
		{http.MethodGet, "/api/v1/health", viewer, false, 0, s.health},
		{http.MethodGet, "/api/v1/me", viewer, false, 0, s.me},
		{http.MethodPost, "/api/v1/session/login", "", false, 4 << 10, s.login},
		{http.MethodPost, "/api/v1/session/logout", viewer, false, 1 << 10, s.logout},
		{http.MethodGet, "/api/v1/users", admin, true, 0, s.listUsers},
		{http.MethodPost, "/api/v1/users", admin, true, 4 << 10, s.createUser},
		{http.MethodDelete, "/api/v1/users/{name}", admin, true, 1 << 10, s.deleteUser},
		{http.MethodPut, "/api/v1/users/{name}/disabled", admin, true, 1 << 10, s.setUserDisabled},
		{http.MethodPost, "/api/v1/users/{name}/totp-reset", admin, true, 1 << 10, s.resetTOTP},
		{http.MethodGet, "/api/v1/api-tokens", admin, true, 0, s.listTokens},
		{http.MethodPost, "/api/v1/api-tokens", admin, true, 4 << 10, s.createToken},
		{http.MethodDelete, "/api/v1/api-tokens/{id}", admin, true, 1 << 10, s.revokeToken},
		{http.MethodGet, "/api/v1/audit", admin, false, 0, s.listAudit},

		{http.MethodGet, "/api/v1/zones", viewer, false, 0, s.listZones},
		{http.MethodPost, "/api/v1/zones", admin, true, 4 << 10, s.createZone},
		{http.MethodGet, "/api/v1/zones/{zone}/policy", operator, false, 0, s.getPolicy},
		{http.MethodPut, "/api/v1/zones/{zone}/policy", admin, false, 256 << 10, s.putPolicy},
		{http.MethodPut, "/api/v1/zones/{zone}/dry-run", admin, false, 1 << 10, s.setZoneDryRun},
		{http.MethodGet, "/api/v1/master/dry-run", viewer, true, 0, s.getMasterDryRun},
		{http.MethodPut, "/api/v1/master/dry-run", admin, true, 1 << 10, s.setMasterDryRun},
		{http.MethodGet, "/api/v1/zones/{zone}/stats", viewer, false, 0, s.zoneStats},
		{http.MethodGet, "/api/v1/zones/{zone}/series", viewer, false, 0, s.zoneSeries},

		{http.MethodGet, "/api/v1/zones/{zone}/clients", viewer, false, 0, s.listClients},
		{http.MethodPost, "/api/v1/zones/{zone}/clients/{client}/approve", operator, false, 1 << 10, s.approveClient},
		{http.MethodPost, "/api/v1/zones/{zone}/clients/{client}/protect-address", operator, false, 1 << 10, s.confirmClientAddress},
		{http.MethodPost, "/api/v1/zones/{zone}/clients/{client}/suspend", operator, false, 1 << 10, s.suspendClient},
		{http.MethodPost, "/api/v1/zones/{zone}/clients/{client}/unsuspend", operator, false, 1 << 10, s.unsuspendClient},
		{http.MethodDelete, "/api/v1/zones/{zone}/clients/{client}", operator, false, 1 << 10, s.removeClient},
		{http.MethodPut, "/api/v1/zones/{zone}/clients/{client}/dry-run", admin, false, 1 << 10, s.setClientDryRun},
		{http.MethodPost, "/api/v1/zones/{zone}/enrollment-tokens", operator, false, 1 << 10, s.createEnrollmentToken},

		{http.MethodGet, "/api/v1/zones/{zone}/decisions", viewer, false, 0, s.listDecisions},
		{http.MethodPost, "/api/v1/zones/{zone}/decisions/block", operator, false, 4 << 10, s.blockDecision},
		{http.MethodPost, "/api/v1/zones/{zone}/decisions/allow", operator, false, 4 << 10, s.allowDecision},
		{http.MethodDelete, "/api/v1/zones/{zone}/decisions/{decision}", operator, false, 1 << 10, s.removeDecision},

		{http.MethodGet, "/api/v1/zones/{zone}/allowlist", operator, false, 0, s.getZoneAllowlist},
		{http.MethodPut, "/api/v1/zones/{zone}/allowlist", operator, false, maxAllowlistBody, s.putZoneAllowlist},
		{http.MethodGet, "/api/v1/allowlist/global", admin, true, 0, s.getGlobalAllowlist},
		{http.MethodPut, "/api/v1/allowlist/global", admin, true, maxAllowlistBody, s.putGlobalAllowlist},

		{http.MethodGet, "/api/v1/known-services", viewer, true, 0, s.listKnownServices},
		{http.MethodPost, "/api/v1/known-services/{name}/confirm", admin, true, 1 << 10, s.confirmKnownService},

		{http.MethodGet, "/api/v1/access/accounts", viewer, true, 0, s.listAccessAccounts},
		{http.MethodPost, "/api/v1/access/accounts", admin, true, 4 << 10, s.createAccessAccount},
		{http.MethodGet, "/api/v1/access/accounts/{id}", viewer, true, 0, s.accessAccount},
		{http.MethodGet, "/api/v1/access/accounts/{id}/stats", viewer, true, 0, s.accessAccountStats},
		{http.MethodPost, "/api/v1/access/accounts/{id}/suspend", admin, true, 1 << 10, s.suspendAccess},
		{http.MethodPost, "/api/v1/access/accounts/{id}/resume", admin, true, 1 << 10, s.resumeAccess},
		{http.MethodDelete, "/api/v1/access/accounts/{id}", admin, true, 1 << 10, s.removeAccess},
		{http.MethodPost, "/api/v1/access/accounts/{id}/identity", admin, true, 4 << 10, s.setAccessIdentity},
		{http.MethodPost, "/api/v1/access/accounts/{id}/tokens", admin, true, 1 << 10, s.issueAccessToken},
		{http.MethodDelete, "/api/v1/access/accounts/{id}/tokens", admin, true, 1 << 10, s.invalidateAccessTokens},
		{http.MethodDelete, "/api/v1/access/accounts/{id}/keys/{key}", admin, true, 1 << 10, s.revokeAccessKey},
		{http.MethodPost, "/api/v1/access/bans/unban", admin, true, 4 << 10, s.unbanAccess},

		{http.MethodGet, "/api/v1/community", viewer, true, 0, s.communityStatus},
		{http.MethodPost, "/api/v1/community/decisions/{id}/withdraw", admin, true, 2 << 10, s.withdrawCommunity},
		{http.MethodPost, "/api/v1/community/join", admin, true, 8 << 10, s.joinCommunity},
		{http.MethodDelete, "/api/v1/community/join", admin, true, 1 << 10, s.leaveCommunity},
		{http.MethodGet, "/api/v1/peers", viewer, true, 0, s.listPeers},
		{http.MethodGet, "/api/v1/peer-series", viewer, true, 0, s.peerSeries},
		{http.MethodPost, "/api/v1/peers/preview", viewer, true, maxPeerBody, s.previewPeer},
		{http.MethodPost, "/api/v1/peers", admin, true, maxPeerBody, s.importPeer},
		{http.MethodGet, "/api/v1/peers/{id}", viewer, true, 0, s.getPeer},
		{http.MethodPut, "/api/v1/peers/{id}", admin, true, maxPeerBody, s.updatePeer},
		{http.MethodPut, "/api/v1/peers/{id}/enabled", admin, true, 1 << 10, s.setPeerEnabled},
		{http.MethodPost, "/api/v1/peers/{id}/withdraw", admin, true, 1 << 10, s.withdrawPeer},
		{http.MethodDelete, "/api/v1/peers/{id}", admin, true, 1 << 10, s.removePeer},
		{http.MethodGet, "/api/v1/master/peer-offer", viewer, true, 0, s.ownPeerOffer},

		{http.MethodGet, "/api/v1/scenarios", viewer, true, 0, s.getScenarios},
		{http.MethodPut, "/api/v1/scenarios", admin, true, wire.MaxPackageBytes, s.setScenarios},
	}
}

// checkRoutes validates the table: every row has a handler and a known role, writes have a body limit
// and GET has none (bodies are refused before decoding), and no row is registered twice.
func checkRoutes(rts []route) error {
	seen := map[string]bool{}
	for _, rt := range rts {
		key := rt.method + " " + rt.path
		switch {
		case seen[key]:
			return fmt.Errorf("route %s listed twice", key)
		case rt.handle == nil:
			return fmt.Errorf("route %s has no handler", key)
		case rt.role != "" && rt.role != store.RoleViewer && rt.role != store.RoleOperator && rt.role != store.RoleAdmin:
			return fmt.Errorf("route %s has role %q", key, rt.role)
		case (rt.method == http.MethodGet) != (rt.maxBody == 0):
			return fmt.Errorf("route %s: body limit must be 0 for GET and > 0 for writes", key)
		}
		seen[key] = true
	}
	return nil
}

// wrap turns a route into an http.Handler: body limit, authentication and checks, then the handler.
func (s *Server) wrap(rt route) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		r.Body = http.MaxBytesReader(w, r.Body, rt.maxBody)
		c := &call{s: s, w: w, r: r, ip: ipOf(r)}
		if err := runRoute(c, rt); err != nil {
			writeError(w, err)
		}
	}
}

func runRoute(c *call, rt route) error {
	if rt.role != "" {
		p, err := authorize(c, rt.role, rt.master)
		if err != nil {
			return err
		}
		c.p = p
	}
	return rt.handle(c)
}
