package peer

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestClientRefusesRedirects: a redirect of the peer is an answer, not a new request. Poll and Post fail, and the
// plain HTTP server the redirect names receives nothing.
func TestClientRefusesRedirects(t *testing.T) {
	ca := mustCA(t, "m1")
	der, key, err := ca.IssueServer(pki.Identity{Master: "m1", Role: pki.RoleMaster, Zone: "-", ID: "m1"},
		[]string{"localhost"}, nil, time.Hour)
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
	cder, err := ca.IssueLeaf(csr, pki.Identity{Master: "m2", Role: pki.RoleMaster, Zone: "-", ID: "m2"}, time.Hour)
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
	cl, err := Client(ca.DER(), &tls.Certificate{Certificate: [][]byte{cder}, PrivateKey: ckey}, "localhost")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := ln.Addr().String()
	if _, err := Poll(context.Background(), cl, endpoint, 0, ""); err == nil {
		t.Error("poll accepted a redirect")
	}
	if err := Post(context.Background(), cl, endpoint, wire.PeerBatch{Next: 1}); err == nil {
		t.Error("post accepted a redirect")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect target received %d requests", n)
	}
}
