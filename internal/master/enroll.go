package master

import (
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

var errInvalidCSR = errors.New("invalid certificate request")

// handleEnroll redeems an enrollment token with a CSR. The client is created with status pending: it gets no
// data until an operator approves it. The token is spent in the same transaction as the client.
func (m *Master) handleEnroll(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	addr, err := remoteAddr(r)
	if err != nil {
		http.Error(w, "refused", http.StatusForbidden)
		return
	}
	if !m.takeToken("enroll", netset.Key(addr).String()) {
		m.met.enrollments.Inc("rate_limited")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var req wire.EnrollRequest
	if err := decodeLimited(w, r, wire.MaxEnrollBytes, &req); err != nil {
		m.met.enrollments.Inc("invalid")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	now := m.Now()
	var cert []byte
	if _, err := enrolltoken.Parse(req.Token); err != nil {
		m.met.enrollments.Inc("invalid")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	client, err := m.st.EnrollWithToken(ctx, tokenHash(req.Token), now,
		func(rt store.RedeemedToken) (store.NewClient, store.AuditEvent, error) {
			nc, audit, der, err := m.buildEnrollment(rt, req.CSR, now, addr.String())
			cert = der
			return nc, audit, err
		})
	switch {
	case errors.Is(err, store.ErrTokenInvalid):
		m.met.enrollments.Inc("refused")
		http.Error(w, "refused", http.StatusForbidden)
		return
	case errors.Is(err, errInvalidCSR):
		m.met.enrollments.Inc("invalid")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	case err != nil:
		m.log.Error("enrollment", "error", err)
		m.met.enrollments.Inc("internal")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	m.met.enrollments.Inc("ok")
	writeJSON(w, wire.EnrollResponse{
		Cert: cert, CA: m.ca.DER(), MasterKey: m.keys.Public().Bytes(), ID: client.ID, Zone: client.Zone,
	})
}

// buildEnrollment creates the client record for a redeemed token: the ID is derived from the key, the certificate
// is issued for the zone and role of the token, and the source address of the request is stored as last seen. It
// returns the DER certificate for the response.
func (m *Master) buildEnrollment(rt store.RedeemedToken, csr []byte, now int64, srcAddr string) (store.NewClient, store.AuditEvent, []byte, error) {
	pub, err := csrKey(csr)
	if err != nil {
		return store.NewClient{}, store.AuditEvent{}, nil, errInvalidCSR
	}
	digest := keyDigest(pub)
	id := hex.EncodeToString(digest[:16])
	role := pki.RoleClient
	if rt.Kind == store.KindBouncer {
		role = pki.RoleBouncer
	}
	der, err := m.ca.IssueLeaf(csr, pki.Identity{Master: m.cfg.MasterID, Role: role, Zone: rt.Zone, ID: id},
		time.Duration(m.cfg.CertValidity))
	if err != nil {
		return store.NewClient{}, store.AuditEvent{}, nil, errInvalidCSR
	}
	serial, err := certSerial(der)
	if err != nil {
		return store.NewClient{}, store.AuditEvent{}, nil, err
	}
	details, _ := json.Marshal(map[string]any{"kind": rt.Kind, "status": "pending"})
	audit := store.AuditEvent{AtMs: now, Actor: "enrollment", Action: "client.enrolled",
		Target: rt.Zone + "/" + id, Details: details}
	// The source address is the first one seen: a later change alarms and needs an operator's confirmation.
	return store.NewClient{ID: id, PublicKey: pub.Bytes(), CertSerial: serial, LastAddr: srcAddr}, audit, der, nil
}
