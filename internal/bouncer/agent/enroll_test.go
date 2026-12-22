package agent

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
)

// Enroll sends the secret of its token, base64url, to the enrollment listener of the bouncer, and stores the
// certificate the listener issues. The listener here is a stand-in that checks the secret and the CSR.
func TestEnrollSendsTheTokenSecretAndStoresTheCertificate(t *testing.T) {
	const zone, bouncer = "z1", "b1"
	ca, err := pki.NewCA(bouncer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, key, err := ca.IssueServer(pki.Identity{Master: bouncer, Role: pki.RoleBouncer, Zone: "-", ID: bouncer},
		nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert := &pki.ServerCert{}
	if err := cert.Set(leaf, key, ca.DER()); err != nil {
		t.Fatal(err)
	}
	secret := [32]byte{7, 7, 7}
	want := base64.RawURLEncoding.EncodeToString(secret[:])
	var got agentproto.EnrollRequest
	mux := http.NewServeMux()
	mux.HandleFunc(agentproto.PathEnroll, func(w http.ResponseWriter, r *http.Request) {
		if err := json.NewDecoder(r.Body).Decode(&got); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		issued, err := ca.IssueLeaf(got.CSR, pki.Identity{Master: bouncer, Role: pki.RoleAgent, Zone: zone, ID: "web-1"}, time.Hour)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(agentproto.CertResponse{Cert: issued, CA: ca.DER()})
	})
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: mux, TLSConfig: pki.EnrollServerConfig(cert)}
	go func() { _ = srv.ServeTLS(l, "", "") }()
	defer srv.Close()

	tokenText, err := enrolltoken.Token{Secret: secret, CAFingerprint: pki.Fingerprint(ca.DER()), Zone: zone,
		Endpoint: l.Addr().String()}.Encode()
	if err != nil {
		t.Fatal(err)
	}
	cfg := Config{Zone: zone, StateDir: privateDir(t), ApplyStateDir: privateDir(t)}
	id, err := Enroll(context.Background(), cfg, tokenText)
	if err != nil {
		t.Fatal(err)
	}
	if got.Token != want {
		t.Fatalf("token sent = %q, want the base64url secret %q", got.Token, want)
	}
	if id != "web-1" {
		t.Fatalf("agent id = %q", id)
	}
}

// privateDir returns an empty directory with mode 0700, as the state directories must be.
func privateDir(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "state")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}
