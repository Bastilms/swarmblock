package access

import (
	"crypto/mldsa"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// TestJoinRefusesRedirects: the enrollment answer of the access master is not followed. A redirect to a plain HTTP
// server ends the join with an error, and the server it names receives the token and the CSR of nobody.
func TestJoinRefusesRedirects(t *testing.T) {
	f := newFixture(t, nil)
	acc, _ := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	tok, _, _ := f.svc.IssueToken(f.ctx, admin, acc.ID)
	sc := &pki.ServerCert{}
	der, key, err := f.ca.IssueServer(pki.Identity{Master: "access-test", Role: pki.RoleMaster, Zone: "-", ID: "access-test"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key, f.ca.DER()); err != nil {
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
		TLSConfig: pki.EnrollServerConfig(sc), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	defer srv.Close()
	kp, _ := sign.GenerateKeyPair()
	csrKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if _, err := Join(f.ctx, rebindEndpoint(t, tok, ln.Addr().String()), kp, csrKey); err == nil {
		t.Fatal("join followed a redirect")
	}
	if n := hits.Load(); n != 0 {
		t.Fatalf("the redirect target received %d requests", n)
	}
}
