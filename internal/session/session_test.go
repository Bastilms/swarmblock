package session

import (
	"context"
	"crypto/mldsa"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// TestRenewalFailuresAreErrors: a refused renewal, and an answer that is not a certificate of this identity, leave
// the installed certificate alone and return an error, so that the loop retries.
func TestRenewalFailuresAreErrors(t *testing.T) {
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	cases := map[string]func(w http.ResponseWriter){
		"refused": func(w http.ResponseWriter) { w.WriteHeader(http.StatusInternalServerError) },
		"not a certificate": func(w http.ResponseWriter) {
			_, _ = w.Write([]byte(`{"cert":"AAAA"}`))
		},
	}
	for name, answer := range cases {
		t.Run(name, func(t *testing.T) {
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Content-Type", "application/json")
				answer(w)
			}))
			defer srv.Close()
			id := Identity{Dir: t.TempDir(), Key: key, Zone: "z1", ID: "c1", CADER: []byte("unused")}
			l := Link{URL: srv.URL, RenewFraction: 1.0 / 3.0}
			cl := &http.Client{Timeout: 5 * time.Second}
			if err := l.renewOnce(context.Background(), cl, id); err == nil {
				t.Fatal("renewal accepted")
			}
		})
	}
}

// TestCheckCertRole: a certificate is accepted only for the role the caller expects.
func TestCheckCertRole(t *testing.T) {
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueLeaf(csr, pki.Identity{Master: "m1", Role: pki.RoleClient, Zone: "z1", ID: "c1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[pki.Role]bool{pki.RoleClient: true, pki.RoleBouncer: false}
	for role, ok := range cases {
		_, err := checkCert(der, key.PublicKey(), ca.DER(), role, "z1", "c1")
		if (err == nil) != ok {
			t.Errorf("role %s: accepted=%v, want %v (err %v)", role, err == nil, ok, err)
		}
	}
}

// A certificate the master issues for a bouncer token (master/enroll.go) is accepted by EnrollAs(RoleBouncer) and
// by no other role.
func TestMasterIssuedBouncerCertIsAcceptedAsBouncer(t *testing.T) {
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueLeaf(csr, pki.Identity{Master: "m1", Role: pki.RoleBouncer, Zone: "z1", ID: "b1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cases := map[pki.Role]bool{pki.RoleBouncer: true, pki.RoleClient: false, pki.RoleAgent: false}
	for role, ok := range cases {
		_, err := checkCert(der, key.PublicKey(), ca.DER(), role, "z1", "b1")
		if (err == nil) != ok {
			t.Errorf("role %s: accepted=%v, want %v (err %v)", role, err == nil, ok, err)
		}
	}
}
