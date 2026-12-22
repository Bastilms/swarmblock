package master

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/hex"
	"net/http"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// renewMinInterval is the shortest time between two renewals of one client; the store enforces it.
const renewMinInterval = 10 * time.Minute

// prevCertGrace is how long the certificate a renewal replaced stays valid: 24 hours, as in the reference.
// shortcut: fixed at 24 hours, make it configurable when an operator needs another value.
const prevCertGrace = 24 * time.Hour

// serialAccepted reports whether a client certificate with this serial may authenticate the client: its current
// serial, or the previous one within the grace period after the last renewal, as long as the current serial is not
// revoked (the reference's resolver and renewal rules).
func serialAccepted(ctx context.Context, st store.Store, c store.Client, serial []byte, nowMs int64) (bool, error) {
	if bytes.Equal(serial, c.CertSerial) {
		return true, nil
	}
	if len(serial) == 0 || !bytes.Equal(serial, c.PrevCertSerial) ||
		nowMs >= c.CertRenewedMs+prevCertGrace.Milliseconds() {
		return false, nil
	}
	revoked, err := st.IsRevoked(ctx, store.RevokeCertSerial, c.CertSerial)
	return !revoked, err
}

// handleRenew issues a new client certificate for the key the client already has. The CSR must carry the same
// key (its key ID matches the store). The intent is audited before the store changes the serial.
func (m *Master) handleRenew(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := m.authenticate(ctx, r, store.KindClient, store.KindBouncer)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	kind := string(c.kind)
	if !m.takeToken("renew", zoneKey(c)) {
		m.met.certRenewals.Inc(kind, "rate_limited")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var req wire.RenewRequest
	if err := decodeLimited(w, r, wire.MaxEnrollBytes, &req); err != nil {
		m.met.certRenewals.Inc(kind, "invalid")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	pub, err := csrKey(req.CSR)
	if err != nil {
		m.met.certRenewals.Inc(kind, "invalid")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	digest := keyDigest(pub)
	if hex.EncodeToString(digest[:]) != c.client.KeyID {
		m.met.certRenewals.Inc(kind, "denied")
		http.Error(w, "key mismatch", http.StatusUnauthorized)
		return
	}
	role := pki.RoleClient
	if c.kind == store.KindBouncer {
		role = pki.RoleBouncer
	}
	der, err := m.ca.IssueLeaf(req.CSR, pki.Identity{Master: m.cfg.MasterID, Role: role, Zone: c.zone, ID: c.id},
		time.Duration(m.cfg.CertValidity))
	if err != nil {
		m.met.certRenewals.Inc(kind, "invalid")
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	serial, err := certSerial(der)
	if err != nil {
		m.met.certRenewals.Inc(kind, "internal")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	now := m.Now()
	audit := m.audit("client", "client.cert_renew_intended", zoneKey(c), map[string]any{"kind": kind})
	if _, err := m.st.AppendAudit(ctx, *audit); err != nil {
		m.met.certRenewals.Inc(kind, "internal")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	// A client that authenticated with the previous certificate retries a renewal whose response was lost. Its
	// current certificate was never delivered, so the retry is not rate limited (the reference's rule).
	minInterval := renewMinInterval.Milliseconds()
	if c.viaPrev {
		minInterval = 0
	}
	res, err := m.st.RenewClientCert(ctx, c.zone, c.id, c.client.CertSerial, serial, now, minInterval)
	if err != nil {
		m.log.Error("renew client certificate", "zone", c.zone, "client", c.id, "error", err)
		m.met.certRenewals.Inc(kind, "internal")
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	switch res {
	case store.Renewed:
		m.met.certRenewals.Inc(kind, "success")
		writeJSON(w, wire.CertResponse{Cert: der})
	case store.RateLimited:
		m.met.certRenewals.Inc(kind, "rate_limited")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
	default:
		m.met.certRenewals.Inc(kind, "conflict")
		http.Error(w, "certificate changed", http.StatusConflict)
	}
}

// csrKey checks a DER certificate request and returns its ML-DSA-65 key. The self-signature proves possession.
func csrKey(der []byte) (*mldsa.PublicKey, error) {
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil {
		return nil, err
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, err
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, errInvalidCSR
	}
	return pub, nil
}

// certSerial returns the serial number of a DER certificate as bytes, the form the store keeps.
func certSerial(der []byte) ([]byte, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	return c.SerialNumber.Bytes(), nil
}
