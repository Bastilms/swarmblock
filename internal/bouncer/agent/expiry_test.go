package agent

import (
	"context"
	"crypto/x509"
	"errors"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/session"
)

// An agent whose certificate has expired makes no request: the round fails at once with a message that names the
// cause, and the loop backs off as for any failed round.
func TestExpiredAgentCertificateMakesNoRequest(t *testing.T) {
	sent := 0
	f := &fetcher{send: func(context.Context, request) (reply, error) {
		sent++
		return reply{}, nil
	}, id: enrolledIdentity{identity: session.Identity{Cert: &x509.Certificate{NotAfter: time.Now().Add(-time.Minute)}}}}
	err := f.round(context.Background())
	if !errors.Is(err, errCertExpired) {
		t.Fatalf("round error = %v, want the expiry error", err)
	}
	if sent != 0 {
		t.Fatalf("%d requests sent with an expired certificate", sent)
	}
}
