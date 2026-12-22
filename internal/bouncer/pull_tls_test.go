package bouncer

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// pullTestCert is an ordinary certificate for 127.0.0.1, as the pull endpoint loads from files (pki.PullServerConfig).
func pullTestCert(t *testing.T) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "pull"},
		NotBefore: time.Now().Add(-time.Minute), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, pool
}

// The pull endpoint accepts only post-quantum key exchange in TLS 1.3 (the exception to the own-path rules).
func TestPullEndpointRefusesClassicalPeers(t *testing.T) {
	cert, pool := pullTestCert(t)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	go func() { _ = serveTLS(ctx, addr, pki.PullServerConfig(cert), 10, nil, h) }()
	waitListening(t, addr)

	cases := []struct {
		name   string
		curves []tls.CurveID
		max    uint16
		ok     bool
	}{
		{"post-quantum TLS 1.3", []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS13, true},
		{"classical X25519", []tls.CurveID{tls.X25519}, tls.VersionTLS13, false},
		{"classical P-256", []tls.CurveID{tls.CurveP256}, tls.VersionTLS13, false},
		{"TLS 1.2", []tls.CurveID{tls.X25519MLKEM768}, tls.VersionTLS12, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, CurvePreferences: c.curves,
				MinVersion: tls.VersionTLS12, MaxVersion: c.max}}
			client := &http.Client{Transport: tr, Timeout: 5 * time.Second}
			defer tr.CloseIdleConnections()
			resp, err := client.Get("https://" + addr + "/")
			if c.ok {
				if err != nil {
					t.Fatalf("post-quantum client refused: %v", err)
				}
				_ = resp.Body.Close()
				return
			}
			if err == nil {
				_ = resp.Body.Close()
				t.Fatal("classical client accepted")
			}
		})
	}
}

// waitListening waits until addr accepts connections.
func waitListening(t *testing.T, addr string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if c, err := net.Dial("tcp", addr); err == nil {
			_ = c.Close()
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("nothing listens on %s", addr)
}
