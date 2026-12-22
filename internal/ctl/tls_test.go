package ctl

import (
	"crypto/tls"
	"net"
	"strings"
	"testing"
)

func TestOrdinaryCertificateWithCAFileIsAccepted(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	if code, out, errw := f.run(t, "", "zone", "list"); code != 0 {
		t.Fatalf("refused: %d %q %q", code, out, errw)
	}
	f.wantRequest(t, "GET", "/api/v1/zones")
}

func TestCertificateOfUnknownIssuerIsRefused(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	_, _, otherCA := adminPEM(t, []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	other := fixture(t, "other-ca.pem", string(otherCA), 0o600)
	if code, _, errw := cli(t, "", "--url", f.srv.URL, "--ca", other, "zone", "list"); code != ExitError ||
		!strings.Contains(errw, "admin certificate") {
		t.Fatalf("other CA file: %d %q", code, errw)
	}
	// Without --ca the system roots apply, and they do not know the test CA.
	if code, _, errw := cli(t, "", "--url", f.srv.URL, "zone", "list"); code != ExitError ||
		!strings.Contains(errw, "admin certificate") {
		t.Fatalf("system roots: %d %q", code, errw)
	}
	noRequest(t, f)
}

func TestWrongHostNameIsRefused(t *testing.T) {
	isolate(t)
	certPEM, keyPEM, caPEM := adminPEM(t, []string{"other.example"}, nil)
	f := startFakeAPI(t, certPEM, keyPEM, nil)
	ca := fixture(t, "ca.pem", string(caPEM), 0o600)
	if code, _, errw := cli(t, "", "--url", f.srv.URL, "--ca", ca, "zone", "list"); code != ExitError ||
		!strings.Contains(errw, "admin certificate") {
		t.Fatalf("wrong host name: %d %q", code, errw)
	}
	noRequest(t, f)
}

func TestServerWithoutPostQuantumKeyExchangeIsRefused(t *testing.T) {
	isolate(t)
	certPEM, keyPEM, caPEM := adminPEM(t, []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	ca := fixture(t, "ca.pem", string(caPEM), 0o600)
	for name, curves := range map[string][]tls.CurveID{"X25519": {tls.X25519}, "P-256": {tls.CurveP256}} {
		t.Run(name, func(t *testing.T) {
			f := startFakeAPI(t, certPEM, keyPEM, func(c *tls.Config) { c.CurvePreferences = curves })
			code, _, errw := cli(t, "", "--url", f.srv.URL, "--ca", ca, "zone", "list")
			if code != ExitError || !strings.Contains(errw, "X25519MLKEM768") {
				t.Fatalf("classical key exchange: %d %q", code, errw)
			}
			noRequest(t, f)
		})
	}
}

func TestTLS12IsRefused(t *testing.T) {
	isolate(t)
	certPEM, keyPEM, caPEM := adminPEM(t, []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	ca := fixture(t, "ca.pem", string(caPEM), 0o600)
	f := startFakeAPI(t, certPEM, keyPEM, func(c *tls.Config) { c.MaxVersion = tls.VersionTLS12 })
	if code, _, errw := cli(t, "", "--url", f.srv.URL, "--ca", ca, "zone", "list"); code != ExitError ||
		!strings.Contains(errw, "TLS 1.3") {
		t.Fatalf("TLS 1.2: %d %q", code, errw)
	}
	noRequest(t, f)
}
