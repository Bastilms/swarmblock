package agent

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// renewEnv is an enrolled agent and a bouncer endpoint with mutual TLS. The agent's certificates live one minute:
// with the 5-minute clock skew of the CA, that is less than a third of the lifetime, so renewal is due at once.
type renewEnv struct {
	cfg     Config
	dir     string
	ca      *pki.CA
	agentID pki.Identity
	fail    atomic.Bool  // renewals are refused while set
	renewed atomic.Int32 // certificates issued by renewal
	mu      sync.Mutex
	seen    []string // serial of the client certificate of each snapshot request
}

func newRenewEnv(t *testing.T) *renewEnv {
	t.Helper()
	ca, err := pki.NewCA("b1")
	if err != nil {
		t.Fatal(err)
	}
	e := &renewEnv{ca: ca, dir: t.TempDir(), agentID: pki.Identity{Master: "b1", Role: pki.RoleAgent, Zone: "z1", ID: "a1"}}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := ca.IssueLeaf(csr, e.agentID, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if err := writeIdentity(e.dir, key.Bytes(), leaf, ca.DER(), agentIdentity{ID: "a1", Zone: "z1", Bouncer: "b1"}); err != nil {
		t.Fatal(err)
	}

	srvDER, srvKey, err := ca.IssueServer(pki.Identity{Master: "b1", Role: pki.RoleBouncer, Zone: "z1", ID: "b1"},
		nil, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	srvCert := &pki.ServerCert{}
	if err := srvCert.Set(srvDER, srvKey); err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(ca.DER())
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(caCert)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("POST "+agentproto.PathRenew, e.renew)
	mux.HandleFunc("GET "+agentproto.PathSnapshot, e.snapshot)
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(tls.NewListener(ln, pki.StrictServerConfig(srvCert, pool))) }()
	t.Cleanup(func() { _ = srv.Close() })
	e.cfg = Config{StateDir: e.dir, Zone: "z1", BouncerURL: "https://" + ln.Addr().String(), IntervalSecs: 1}
	return e
}

func (e *renewEnv) renew(w http.ResponseWriter, r *http.Request) {
	if e.fail.Load() {
		http.Error(w, "refused", http.StatusInternalServerError)
		return
	}
	var req agentproto.RenewRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cert, err := e.ca.IssueLeaf(req.CSR, e.agentID, time.Minute)
	if err != nil {
		http.Error(w, "not issued", http.StatusBadRequest)
		return
	}
	e.renewed.Add(1)
	_ = json.NewEncoder(w).Encode(agentproto.CertResponse{Cert: cert, CA: e.ca.DER()})
}

// snapshot answers with an empty message and records which certificate the agent presented.
func (e *renewEnv) snapshot(w http.ResponseWriter, r *http.Request) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "no client certificate", http.StatusUnauthorized)
		return
	}
	e.mu.Lock()
	e.seen = append(e.seen, r.TLS.PeerCertificates[0].SerialNumber.String())
	e.mu.Unlock()
	_, _ = w.Write([]byte("{}"))
}

// presented is the serial of the certificate the agent used for its last request.
func (e *renewEnv) presented(t *testing.T, f *fetcher) string {
	t.Helper()
	var out map[string]any
	if err := f.get(context.Background(), agentproto.PathSnapshot, &out, wire.MaxListBytes); err != nil {
		t.Fatalf("request with the agent's certificate: %v", err)
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.seen[len(e.seen)-1]
}

func (e *renewEnv) fetcher(t *testing.T) *fetcher {
	t.Helper()
	f, err := newFetcher(e.cfg, nil)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func certFile(t *testing.T, dir string) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, certFileName))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// Renewal is due before expiry; the agent then uses the new certificate, and the file holds it.
func TestRenewalSwitchesToTheNewCertificate(t *testing.T) {
	e := newRenewEnv(t)
	f := e.fetcher(t)
	old := f.id.identity.Cert.SerialNumber.String()
	if !time.Now().Before(f.id.identity.Cert.NotAfter) {
		t.Fatal("the test certificate is already expired")
	}
	if err := f.renewIfDue(context.Background()); err != nil {
		t.Fatalf("renewal: %v", err)
	}
	if e.renewed.Load() != 1 {
		t.Fatalf("%d renewals issued, want 1", e.renewed.Load())
	}
	newSerial := f.id.identity.Cert.SerialNumber.String()
	if newSerial == old {
		t.Fatal("the agent still holds the old certificate")
	}
	if got := e.presented(t, f); got != newSerial {
		t.Fatalf("request presented certificate %s, want the renewed %s", got, newSerial)
	}
	reloaded, err := loadIdentity(e.dir)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.identity.Cert.SerialNumber.String() != newSerial {
		t.Fatal("the renewed certificate is not in the state directory")
	}
}

// A refused renewal keeps the certificate in use and in the file; a later renewal still works.
func TestFailedRenewalKeepsTheOldCertificate(t *testing.T) {
	e := newRenewEnv(t)
	f := e.fetcher(t)
	old := f.id.identity.Cert.SerialNumber.String()
	before := certFile(t, e.dir)

	e.fail.Store(true)
	if err := f.renewIfDue(context.Background()); err == nil {
		t.Fatal("refused renewal reported as success")
	}
	if got := f.id.identity.Cert.SerialNumber.String(); got != old {
		t.Fatalf("agent holds %s after a failed renewal, want %s", got, old)
	}
	if string(certFile(t, e.dir)) != string(before) {
		t.Fatal("certificate file changed by a failed renewal")
	}
	if got := e.presented(t, f); got != old {
		t.Fatalf("request after a failed renewal presented %s, want %s", got, old)
	}

	e.fail.Store(false)
	if err := f.renewIfDue(context.Background()); err != nil {
		t.Fatalf("renewal after the outage: %v", err)
	}
	if f.id.identity.Cert.SerialNumber.String() == old {
		t.Fatal("no new certificate after the outage")
	}
}

// After a restart the agent loads the renewed certificate and uses it.
func TestRenewedCertificateSurvivesARestart(t *testing.T) {
	e := newRenewEnv(t)
	f := e.fetcher(t)
	if err := f.renewIfDue(context.Background()); err != nil {
		t.Fatal(err)
	}
	newSerial := f.id.identity.Cert.SerialNumber.String()

	restarted := e.fetcher(t)
	if got := restarted.id.identity.Cert.SerialNumber.String(); got != newSerial {
		t.Fatalf("restarted agent loaded %s, want the renewed %s", got, newSerial)
	}
	if got := e.presented(t, restarted); got != newSerial {
		t.Fatalf("restarted agent presented %s, want %s", got, newSerial)
	}
}
