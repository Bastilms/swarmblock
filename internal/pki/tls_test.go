package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"
)

const masterID = "m1"

var localhost = netip.MustParseAddr("127.0.0.1")

// listen starts a TLS server with cfg on a random local port and returns its base URL.
func listen(t *testing.T, cfg *tls.Config, handler http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: handler, TLSConfig: cfg, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = srv.ServeTLS(ln, "", "") }()
	t.Cleanup(func() { _ = srv.Close() })
	return "https://" + ln.Addr().String() + "/"
}

// whoami answers with the client identity, or 403 when the certificate is missing or has another role.
var whoami = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
	id, err := PeerIdentity(r, RoleClient)
	if err != nil {
		http.Error(w, err.Error(), http.StatusForbidden)
		return
	}
	uri, _ := id.URI()
	_, _ = io.WriteString(w, uri)
})

func serverCert(t *testing.T, ca *CA) *ServerCert {
	t.Helper()
	der, key, err := ca.IssueServer(Identity{Master: masterID, Role: RoleMaster, Zone: "-", ID: masterID},
		[]string{"localhost"}, []netip.Addr{localhost}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sc := &ServerCert{}
	if err := sc.Set(der, key); err != nil {
		t.Fatal(err)
	}
	return sc
}

// clientTLS issues an ML-DSA-65 client certificate for id from ca, valid from nb to na.
func clientTLS(t *testing.T, ca *CA, id Identity, nb, na time.Time) *tls.Certificate {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.issue(csr, id, nb, na)
	if err != nil {
		t.Fatal(err)
	}
	return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func get(t *testing.T, base string, cfg *tls.Config) (*http.Response, string, error) {
	t.Helper()
	tr := &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true, DisableKeepAlives: true}
	defer tr.CloseIdleConnections()
	c := &http.Client{Transport: tr, Timeout: 10 * time.Second}
	resp, err := c.Get(base)
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return resp, string(body), nil
}

func TestMutualTLSAcceptsPostQuantumClient(t *testing.T) {
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	base := listen(t, StrictServerConfig(serverCert(t, ca), poolOf(ca)), whoami)
	id := client("z", "c1")
	cert := clientTLS(t, ca, id, time.Now().Add(-time.Minute), time.Now().Add(time.Hour))

	resp, body, err := get(t, base, ClientConfig(poolOf(ca), cert))
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if resp.StatusCode != http.StatusOK || resp.ProtoMajor != 2 {
		t.Fatalf("status %d proto %d", resp.StatusCode, resp.ProtoMajor)
	}
	if want, _ := id.URI(); body != want {
		t.Fatalf("identity %q, want %q", body, want)
	}
	if !IsPostQuantum(*resp.TLS) {
		t.Fatalf("key exchange %v is not X25519MLKEM768", resp.TLS.CurveID)
	}
}

func TestMutualTLSRefusals(t *testing.T) {
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	other, err := NewCA("m2")
	if err != nil {
		t.Fatal(err)
	}
	base := listen(t, StrictServerConfig(serverCert(t, ca), poolOf(ca)), whoami)
	now := time.Now()
	valid := clientTLS(t, ca, client("z", "c1"), now.Add(-time.Minute), now.Add(time.Hour))
	pool := poolOf(ca)

	classicalKey := func(t *testing.T, pub, priv any) *tls.Certificate {
		t.Helper()
		tmpl := clientLeafForTest(t, client("z", "c1"))
		der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
		if err != nil {
			t.Fatal(err)
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)

	tests := []struct {
		name string
		cfg  func() *tls.Config
	}{
		{"missing client certificate", func() *tls.Config { return ClientConfig(pool, nil) }},
		{"certificate of a foreign CA", func() *tls.Config {
			c := clientTLS(t, other, client("z", "c1"), now.Add(-time.Minute), now.Add(time.Hour))
			return ClientConfig(pool, c)
		}},
		{"expired certificate", func() *tls.Config {
			c := clientTLS(t, ca, client("z", "c1"), now.Add(-2*time.Hour), now.Add(-time.Hour))
			return ClientConfig(pool, c)
		}},
		{"classical key exchange only", func() *tls.Config {
			c := ClientConfig(pool, valid)
			c.CurvePreferences = []tls.CurveID{tls.X25519}
			return c
		}},
		{"tls 1.2 client", func() *tls.Config {
			c := ClientConfig(pool, valid)
			c.MaxVersion = tls.VersionTLS12
			return c
		}},
		{"ed25519 client certificate from the right CA", func() *tls.Config {
			return ClientConfig(pool, classicalKey(t, edPub, edPriv))
		}},
		{"ecdsa client certificate from the right CA", func() *tls.Config {
			return ClientConfig(pool, classicalKey(t, &ecKey.PublicKey, ecKey))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, _, err := get(t, base, tt.cfg()); err == nil {
				t.Fatal("connection accepted")
			}
		})
	}
}

func TestWrongRoleIsForbidden(t *testing.T) {
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	base := listen(t, StrictServerConfig(serverCert(t, ca), poolOf(ca)), whoami)
	now := time.Now()
	bouncer := clientTLS(t, ca, Identity{Master: masterID, Role: RoleBouncer, Zone: "z", ID: "b1"},
		now.Add(-time.Minute), now.Add(time.Hour))
	resp, _, err := get(t, base, ClientConfig(poolOf(ca), bouncer))
	if err != nil {
		t.Fatalf("handshake: %v", err)
	}
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("status %d, want 403", resp.StatusCode)
	}
}

func TestClassicalServerCertificateRefused(t *testing.T) {
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	for name, pair := range map[string]struct {
		pub, priv any
	}{"ed25519": {edPub, edPriv}, "ecdsa": {&ecKey.PublicKey, ecKey}} {
		t.Run(name, func(t *testing.T) {
			der, err := x509.CreateCertificate(rand.Reader, serverLeafForTest(t), ca.cert, pair.pub, ca.key)
			if err != nil {
				t.Fatal(err)
			}
			// A server that speaks the strict settings but presents a classical certificate.
			cfg := &tls.Config{
				MinVersion:       tls.VersionTLS13,
				CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
				NextProtos:       []string{"h2"},
				Certificates:     []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: pair.priv}},
			}
			base := listen(t, cfg, whoami)
			cert := clientTLS(t, ca, client("z", "c1"), time.Now().Add(-time.Minute), time.Now().Add(time.Hour))
			if _, _, err := get(t, base, ClientConfig(poolOf(ca), cert)); err == nil {
				t.Fatal("classical server certificate accepted")
			}
		})
	}
}

func TestEnrollment(t *testing.T) {
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	sc := serverCert(t, ca)
	der, key, err := ca.IssueServer(Identity{Master: masterID, Role: RoleMaster, Zone: "-", ID: masterID},
		[]string{"localhost"}, []netip.Addr{localhost}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key, ca.DER()); err != nil {
		t.Fatal(err)
	}
	ok := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	base := listen(t, EnrollServerConfig(sc), ok)
	pin := Fingerprint(ca.DER())

	if resp, _, err := get(t, base, EnrollClientConfig(pin, "localhost")); err != nil || resp.StatusCode != 200 {
		t.Fatalf("pinned enrollment: %v", err)
	} else if !IsPostQuantum(*resp.TLS) {
		t.Fatal("enrollment key exchange is classical")
	}
	wrong := pin
	wrong[0] ^= 1
	if _, _, err := get(t, base, EnrollClientConfig(wrong, "localhost")); err == nil {
		t.Fatal("other fingerprint accepted")
	}
	if _, _, err := get(t, base, EnrollClientConfig(pin, "other.example")); err == nil {
		t.Fatal("wrong server name accepted")
	}

	noChain := &ServerCert{}
	if err := noChain.Set(der, key); err != nil {
		t.Fatal(err)
	}
	base2 := listen(t, EnrollServerConfig(noChain), ok)
	if _, _, err := get(t, base2, EnrollClientConfig(pin, "localhost")); err == nil {
		t.Fatal("server without the pinned ca accepted")
	}
}

func TestServerCertHotSwap(t *testing.T) {
	ca, err := NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	sc := serverCert(t, ca)
	before, _ := sc.GetCertificate(nil)
	der, key, err := ca.IssueServer(Identity{Master: masterID, Role: RoleMaster, Zone: "-", ID: masterID},
		[]string{"localhost"}, []netip.Addr{localhost}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key); err != nil {
		t.Fatal(err)
	}
	after, _ := sc.GetCertificate(nil)
	if after == before || after.Leaf.SerialNumber.Cmp(before.Leaf.SerialNumber) == 0 {
		t.Fatal("certificate not replaced")
	}
	otherKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	if err := sc.Set(der, otherKey); err == nil {
		t.Fatal("mismatched key accepted")
	}
	if got, _ := sc.GetCertificate(nil); got != after {
		t.Fatal("refused certificate replaced the current one")
	}
}

func clientLeafForTest(t *testing.T, id Identity) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl, err := leafTemplate(id, now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth})
	if err != nil {
		t.Fatal(err)
	}
	return tmpl
}

func serverLeafForTest(t *testing.T) *x509.Certificate {
	t.Helper()
	now := time.Now()
	tmpl, err := leafTemplate(Identity{Master: masterID, Role: RoleMaster, Zone: "-", ID: masterID},
		now.Add(-time.Minute), now.Add(time.Hour), []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth})
	if err != nil {
		t.Fatal(err)
	}
	tmpl.DNSNames = []string{"localhost"}
	tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
	return tmpl
}
