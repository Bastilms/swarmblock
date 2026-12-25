package store

import (
	"crypto/tls"
	"crypto/x509"
	"testing"
)

// Every session asks the server for keepalives, not only the leader lock: a write transaction of a dead client host
// must end with its session, or it holds the write lock until the idle limit (R5).
func TestPostgresSessionsHaveServerKeepalives(t *testing.T) {
	tlsConf := &tls.Config{RootCAs: x509.NewCertPool()}
	cfg, err := parsePostgresConfig("postgres://u:p@db.example.invalid:5432/d", tlsConf)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"tcp_keepalives_idle":     pgKeepaliveIdle,
		"tcp_keepalives_interval": pgKeepaliveIntvl,
		"tcp_keepalives_count":    pgKeepaliveCount,
		// A running statement of a dead host would hold the write lock until statement_timeout without this.
		"client_connection_check_interval": pgClientCheck,
	}
	for k, v := range want {
		if got := cfg.RuntimeParams[k]; got != v {
			t.Errorf("%s = %q, want %q", k, got, v)
		}
	}
}
