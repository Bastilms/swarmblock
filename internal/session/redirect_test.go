package session

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// TestClientRefusesRedirects: the master client of a session does not follow a redirect, so the request body and
// the certificate stay with the master.
func TestClientRefusesRedirects(t *testing.T) {
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	der, key, err := ca.IssueServer(pki.Identity{Master: "m1", Role: pki.RoleMaster, Zone: "-", ID: "m1"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := &pki.ServerCert{}
	if err := srvCert.Set(der, key, ca.DER()); err != nil {
		t.Fatal(err)
	}
	ckey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(ckey)
	if err != nil {
		t.Fatal(err)
	}
	cder, err := ca.IssueLeaf(csr, pki.Identity{Master: "m1", Role: pki.RoleClient, Zone: "z1", ID: "c1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(cder)
	if err != nil {
		t.Fatal(err)
	}
	var hits atomic.Int32
	plain := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { hits.Add(1) }))
	defer plain.Close()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: http.RedirectHandler(plain.URL, http.StatusTemporaryRedirect),
		TLSConfig: pki.EnrollServerConfig(srvCert), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	cl, err := NewClient(Identity{Key: ckey, CertDER: cder, Cert: cert, CADER: ca.DER()}, ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	url := "https://localhost:" + strconv.Itoa(ln.Addr().(*net.TCPAddr).Port) + "/v1/x"
	status, err := PostJSON(context.Background(), cl, url, struct{}{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusTemporaryRedirect {
		t.Fatalf("status %d, want the redirect as it is", status)
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect target received %d requests", n)
	}
}
