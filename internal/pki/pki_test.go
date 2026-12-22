package pki

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"net/netip"
	"testing"
	"time"
)

func client(zone, id string) Identity {
	return Identity{Master: "m1", Role: RoleClient, Zone: zone, ID: id}
}

func TestIdentityURIRoundTrip(t *testing.T) {
	ids := []Identity{
		client("zone-1", "c1"),
		{Master: "m1", Role: RoleBouncer, Zone: "z", ID: "b-2"},
		{Master: "m1", Role: RoleAgent, Zone: "z", ID: "a-3"},
		{Master: "m1", Role: RoleMaster, Zone: "-", ID: "m1"},
		{Master: "m1", Role: RolePeer, Zone: "-", ID: "m2"},
		{Master: "m1", Role: RoleSmallMaster, Zone: "-", ID: "acc9"},
	}
	for _, id := range ids {
		uri, err := id.URI()
		if err != nil {
			t.Fatalf("%+v: %v", id, err)
		}
		back, err := ParseURI(uri)
		if err != nil || back != id {
			t.Fatalf("%s: got %+v, %v", uri, back, err)
		}
	}
	if uri, _ := client("zone-1", "c1").URI(); uri != "swarmblock://m1/client/zone-1/c1" {
		t.Fatalf("uri %q", uri)
	}
}

func TestIdentityRefusals(t *testing.T) {
	badIDs := []Identity{
		{Master: "m1", Role: RoleClient, Zone: "", ID: "c"},
		{Master: "m1", Role: RoleClient, Zone: "Z", ID: "c"},
		{Master: "m1", Role: RoleMaster, Zone: "z", ID: "m1"},
		{Master: "m1", Role: "admin", Zone: "-", ID: "x"},
		{Master: "M1", Role: RoleMaster, Zone: "-", ID: "m1"},
		{Master: "m1", Role: RoleMaster, Zone: "-", ID: "a.b"},
	}
	for _, id := range badIDs {
		if _, err := id.URI(); err == nil {
			t.Errorf("%+v accepted", id)
		}
	}
	badURIs := []string{
		"swarmblock://m1/client/z",
		"swarmblock://m1/client/z/c/x",
		"swarmblock://m1/client//c",
		"swarmblock://user@m1/master/-/m1",
		"swarmblock://m1:443/master/-/m1",
		"swarmblock://m1/master/-/m1?x=1",
		"swarmblock://m1/master/-/m1#x",
		"swarmblock://m1/MASTER/-/m1",
		"http://m1/master/-/m1",
		"urn:swarmblock:master:m1",
		"swarmblock://m1/master/-/m1/",
	}
	for _, s := range badURIs {
		if _, err := ParseURI(s); err == nil {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestNewCAAndParse(t *testing.T) {
	ca, err := NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	if life := ca.cert.NotAfter.Sub(ca.cert.NotBefore); life != CAValidity+clockSkew {
		t.Fatalf("ca lifetime %v", life)
	}
	if _, ok := ca.cert.PublicKey.(*mldsa.PublicKey); !ok || !ca.cert.IsCA {
		t.Fatal("ca is not an ML-DSA-65 CA certificate")
	}
	if _, err := ParseCA(ca.DER(), make([]byte, 32)); err == nil {
		t.Fatal("ca with a foreign key accepted")
	}
	if _, err := NewCA("Bad Name"); err == nil {
		t.Fatal("invalid master id accepted")
	}
}

func TestIssueLeafFromCSR(t *testing.T) {
	ca, err := NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueLeaf(csr, client("z", "c1"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := IdentityOf(cert)
	if err != nil || id != client("z", "c1") {
		t.Fatalf("identity %+v, %v", id, err)
	}
	if len(cert.ExtKeyUsage) != 1 || cert.ExtKeyUsage[0] != x509.ExtKeyUsageClientAuth {
		t.Fatalf("client EKU %v", cert.ExtKeyUsage)
	}
	if !cert.PublicKey.(*mldsa.PublicKey).Equal(key.PublicKey()) {
		t.Fatal("certificate key is not the CSR key")
	}
	if _, err := cert.Verify(x509.VerifyOptions{Roots: poolOf(ca), KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		t.Fatalf("chain: %v", err)
	}
}

func TestIssueLeafRefusals(t *testing.T) {
	ca, err := NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	mlKey, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	good, _ := NewCSR(mlKey)

	edPub, edPriv, _ := ed25519.GenerateKey(rand.Reader)
	_ = edPub
	edCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, edPriv)
	if err != nil {
		t.Fatal(err)
	}
	ecKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	ecCSR, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, ecKey)
	if err != nil {
		t.Fatal(err)
	}
	tampered := append([]byte(nil), good...)
	tampered[len(tampered)-1] ^= 1

	for name, csr := range map[string][]byte{
		"ed25519 key": edCSR,
		"ecdsa key":   ecCSR,
		"tampered":    tampered,
		"garbage":     {1, 2, 3},
	} {
		if _, err := ca.IssueLeaf(csr, client("z", "c1"), time.Hour); !errors.Is(err, ErrCSR) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, _, err := ca.IssueServer(Identity{Master: "m1", Role: RoleAgent, Zone: "z", ID: "a1"}, nil, nil, time.Hour); !errors.Is(err, ErrRoleNotIssue) {
		t.Fatalf("agent server certificate: err = %v, want ErrRoleNotIssue", err)
	}
	if _, _, err := ca.IssueServer(Identity{Master: "m1", Role: RoleBouncer, Zone: "-", ID: "b1"}, nil, nil, time.Hour); err != nil {
		t.Fatalf("bouncer server certificate: %v", err)
	}
	if _, _, err := ca.IssueServer(client("z", "c1"), nil, nil, time.Hour); !errors.Is(err, ErrRoleNotIssue) {
		t.Errorf("server cert for a client identity: %v", err)
	}
}

func TestCSRRequestedNamesAreIgnored(t *testing.T) {
	ca, err := NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkixName("evil"),
		DNSNames: []string{"evil.example"},
	}, key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := ca.IssueLeaf(csr, client("z", "c1"), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if len(cert.DNSNames) != 0 || cert.Subject.CommonName != "" {
		t.Fatalf("requested names copied: %v %q", cert.DNSNames, cert.Subject.CommonName)
	}
}

func TestMasterCertificatesHaveBothUsages(t *testing.T) {
	ca, err := NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	key, _ := mldsa.GenerateKey(mldsa.MLDSA65())
	csr, _ := NewCSR(key)
	der, err := ca.IssueLeaf(csr, Identity{Master: "m1", Role: RoleMaster, Zone: "-", ID: "m1"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	if len(cert.ExtKeyUsage) != 2 {
		t.Fatalf("master EKU %v", cert.ExtKeyUsage)
	}

	srvDER, srvKey, err := ca.IssueServer(Identity{Master: "m1", Role: RoleMaster, Zone: "-", ID: "m1"},
		[]string{"master.example"}, []netip.Addr{netip.MustParseAddr("192.0.2.7")}, ServerCertValidity)
	if err != nil {
		t.Fatal(err)
	}
	srv, _ := x509.ParseCertificate(srvDER)
	if srv.DNSNames[0] != "master.example" || srv.IPAddresses[0].String() != "192.0.2.7" {
		t.Fatalf("names %v %v", srv.DNSNames, srv.IPAddresses)
	}
	if !srv.PublicKey.(*mldsa.PublicKey).Equal(srvKey.PublicKey()) {
		t.Fatal("server key mismatch")
	}
}

func TestRenewalDelay(t *testing.T) {
	nb := time.Unix(0, 0)
	na := nb.Add(90 * time.Hour)
	h := time.Hour
	tests := []struct {
		name   string
		now    time.Time
		jitter float64
		want   time.Duration
	}{
		{"fresh, no jitter", nb, 0, 60 * h},
		{"full jitter brings renewal forward by 20 % of the window", nb, 1, 54 * h},
		{"due", nb.Add(60 * h), 0, 0},
		{"overdue", na.Add(time.Hour), 0, 0},
	}
	for _, tt := range tests {
		if got := RenewalDelay(nb, na, tt.now, DefaultRenewFraction, tt.jitter); got != tt.want {
			t.Errorf("%s: got %v, want %v", tt.name, got, tt.want)
		}
	}
}

func TestRetryDelay(t *testing.T) {
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute}
	for i, w := range want {
		if got := RetryDelay(i); got != w {
			t.Errorf("attempt %d: %v, want %v", i, got, w)
		}
	}
	if got := RetryDelay(40); got != time.Hour {
		t.Errorf("cap: %v", got)
	}
}

func poolOf(ca *CA) *x509.CertPool {
	p := x509.NewCertPool()
	p.AddCert(ca.cert)
	return p
}

func pkixName(cn string) pkix.Name {
	return pkix.Name{CommonName: cn}
}
