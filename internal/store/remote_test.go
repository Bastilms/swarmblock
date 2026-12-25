package store

import (
	"strings"
	"testing"
)

// A remote host without TLS configuration names the setting that fixes it (R6).
func TestPostgresRemoteWithoutTLSNamesCAFile(t *testing.T) {
	_, err := parsePostgresConfig("postgres://u:p@db.example.invalid:5432/d", nil)
	if err == nil {
		t.Fatal("remote host without TLS accepted")
	}
	if !strings.Contains(err.Error(), "ca_file") {
		t.Fatalf("error %q does not name ca_file", err)
	}
}
