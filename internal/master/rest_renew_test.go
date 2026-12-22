package master

import (
	"crypto/tls"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// The renewal job replaces the server certificate; new connections get the new one without a restart.
func TestServerCertificateRenewalReachesNewConnections(t *testing.T) {
	e := newEnv(t)
	pin := pki.Fingerprint(e.ca.DER())
	serial := func() string {
		t.Helper()
		conn, err := tls.Dial("tcp", "127.0.0.1:"+e.enrollPort, pki.EnrollClientConfig(pin, "localhost"))
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = conn.Close() }()
		return conn.ConnectionState().PeerCertificates[0].SerialNumber.String()
	}
	before := serial()
	// The certificate is close to its end: the job renews it.
	e.m.mu.Lock()
	e.m.serverNotAfter = time.Now().Add(time.Hour)
	e.m.mu.Unlock()
	if err := e.m.serverCertJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	if after := serial(); after == before {
		t.Fatalf("new connection still got the old server certificate (serial %s)", before)
	}
}
