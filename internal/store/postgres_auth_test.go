package store

import (
	"crypto/tls"
	"testing"
)

// The three kinds of connection: a Unix socket keeps peer authentication, a loopback connection without TLS asks
// for SCRAM so that a local impostor cannot ask for the password in clear text, and TLS is unchanged.
func TestPostgresAuthByConnectionKind(t *testing.T) {
	for name, tc := range map[string]struct {
		dsn     string
		tlsConf *tls.Config
		want    string
	}{
		"socket":   {"postgres://u:p@/db?host=/var/run/postgresql", nil, ""},
		"loopback": {"postgres://u:p@127.0.0.1:5432/db", nil, "scram-sha-256"},
		"tls":      {"postgres://u:p@db.example.org:5432/db", &tls.Config{}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg, err := parsePostgresConfig(tc.dsn, tc.tlsConf)
			if err != nil {
				t.Fatal(err)
			}
			if cfg.RequireAuth != tc.want {
				t.Fatalf("RequireAuth = %q, want %q", cfg.RequireAuth, tc.want)
			}
		})
	}
}
