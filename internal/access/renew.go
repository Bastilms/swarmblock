package access

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	// renewMinInterval separates two renewals made with the current certificate.
	renewMinInterval = 10 * time.Minute
	// prevCertGrace is how long the serial before the last renewal may still renew (lost answers).
	prevCertGrace = 24 * time.Hour
	// prevRetryLimit bounds the retries with the previous serial since the last renewal (lost answers).
	prevRetryLimit = 3
)

// ErrBusy means another change of the same key is running; the caller may try again later.
var ErrBusy = errors.New("busy")

// Renew issues a new certificate for the small master that presents serial. The serial must be the current
// one, or the one before the last renewal within prevCertGrace (the answer of a renewal may have been lost).
// The key must belong to an active account and must not be revoked. The identity comes from the serial, never
// from the CSR.
func (s *Service) Renew(ctx context.Context, serial, csr []byte) ([]byte, error) {
	if len(csr) == 0 || len(csr) > maxCSRBytes {
		return nil, ErrInput
	}
	now := s.now()
	k, err := s.st.AccessKeyByCertSerial(ctx, serial)
	current := err == nil
	if !current {
		if !errors.Is(err, store.ErrNotFound) {
			return nil, err
		}
		k, err = s.st.AccessKeyByPrevCertSerial(ctx, serial, now.Add(-prevCertGrace).UnixMilli())
		if errors.Is(err, store.ErrNotFound) {
			return nil, ErrDenied
		}
		if err != nil {
			return nil, err
		}
	}
	if _, err := s.Authorize(ctx, k.AccountID, k.KeyID); err != nil {
		return nil, err
	}
	cert, err := s.id.CA.IssueLeaf(csr, pki.Identity{Master: s.id.MasterID, Role: pki.RoleSmallMaster, Zone: "-", ID: k.AccountID}, s.cfg.CertValidity)
	if err != nil {
		return nil, ErrInput
	}
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		return nil, err
	}
	ev := s.audit(k.AccountID, "access.cert_renewed", k.AccountID, map[string]any{
		"key_id": hashOf(k.KeyID), "cert_serial": hashOf(parsed.SerialNumber.Bytes()),
	})
	if current {
		err = s.st.RenewAccessKeyCert(ctx, k.KeyID, k.CertSerial, parsed.SerialNumber.Bytes(), now.UnixMilli(),
			renewMinInterval.Milliseconds(), ev)
	} else {
		// A retry replaces only the current serial, so the grace of the previous one does not move.
		err = s.st.RetryAccessKeyCert(ctx, k.KeyID, serial, parsed.SerialNumber.Bytes(),
			now.Add(-prevCertGrace).UnixMilli(), prevRetryLimit, ev)
	}
	switch {
	case errors.Is(err, store.ErrConflict):
		return nil, ErrBusy
	case errors.Is(err, store.ErrLimit):
		return nil, ErrRateLimited
	case err != nil:
		return nil, err
	}
	return cert, nil
}

// RenewHandler serves wire.PathRenew. It must be mounted on the mutual TLS listener only: the client
// certificate presented there names the member. The body is limited before it is decoded.
func (s *Service) RenewHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
			http.Error(w, "unauthenticated", http.StatusUnauthorized)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, wire.MaxEnrollBytes)
		var req wire.RenewRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		cert, err := s.Renew(r.Context(), r.TLS.PeerCertificates[0].SerialNumber.Bytes(), req.CSR)
		switch {
		case errors.Is(err, ErrInput):
			http.Error(w, "invalid request", http.StatusBadRequest)
		case errors.Is(err, ErrDenied):
			http.Error(w, "denied", http.StatusForbidden)
		case errors.Is(err, ErrRateLimited):
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		case errors.Is(err, ErrBusy):
			http.Error(w, "busy", http.StatusConflict)
		case err != nil:
			slog.Error("renewal failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(wire.CertResponse{Cert: cert})
		}
	})
}
