package access

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestSmallMastersJoinRenewCountAndPullOverMutualTLS runs the access master with its three listeners on
// loopback: the enrollment listener (server TLS, pinned CA), the member listener (mutual TLS with ML-DSA-65
// client certificates, identity from the serial of the presented certificate) and the same member listener
// for counts and community messages. Two small masters join with tokens of two accounts, renew, send
// counts that form a decision, and pull a community message.
func TestSmallMastersJoinRenewCountAndPullOverMutualTLS(t *testing.T) {
	f := newFixture(t, nil)
	sc := &pki.ServerCert{}
	der, key, err := f.ca.IssueServer(pki.Identity{Master: "access-test", Role: pki.RoleMaster, Zone: "-", ID: "access-test"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := sc.Set(der, key, f.ca.DER()); err != nil {
		t.Fatal(err)
	}
	enroll, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	enrollSrv := &http.Server{Handler: f.svc.JoinHandler(), TLSConfig: pki.EnrollServerConfig(sc), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = enrollSrv.ServeTLS(enroll, "", "") }()
	defer enrollSrv.Close()

	pool := x509.NewCertPool()
	pool.AddCert(mustCert(t, f.ca.DER()))
	members, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST "+wire.PathRenew, f.svc.RenewHandler())
	mux.HandleFunc("POST "+wire.PathPeer, func(w http.ResponseWriter, r *http.Request) {
		m, ok := memberOf(t, f, w, r)
		if !ok {
			return
		}
		var batch wire.PeerBatch
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&batch); err != nil {
			http.Error(w, "invalid", http.StatusBadRequest)
			return
		}
		out, err := f.svc.Receive(r.Context(), m, netip.MustParseAddrPort(r.RemoteAddr).Addr(), batch)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("GET "+wire.PathPeer, func(w http.ResponseWriter, r *http.Request) {
		m, ok := memberOf(t, f, w, r)
		if !ok {
			return
		}
		b, err := f.svc.Pull(r.Context(), m, 0, 10)
		if err != nil {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		_ = json.NewEncoder(w).Encode(b)
	})
	memberSrv := &http.Server{Handler: mux, TLSConfig: pki.StrictServerConfig(sc, pool), ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = memberSrv.ServeTLS(members, "", "") }()
	defer memberSrv.Close()

	// Two accounts, two small masters. Each joins with its own token over the pinned enrollment listener.
	type member struct {
		kp     *sign.KeyPair
		m      Membership
		client *http.Client
	}
	var ms []member
	for _, login := range []string{"alice@example.com", "bob@example.org"} {
		acc, err := f.svc.CreateAccount(f.ctx, admin, login, false)
		if err != nil {
			t.Fatal(err)
		}
		tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
		if err != nil {
			t.Fatal(err)
		}
		kp, _ := sign.GenerateKeyPair()
		csrKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
		if err != nil {
			t.Fatal(err)
		}
		m, err := Join(f.ctx, rebindEndpoint(t, tok, enroll.Addr().String()), kp, csrKey)
		if err != nil {
			t.Fatalf("join: %v", err)
		}
		cert := &tls.Certificate{Certificate: [][]byte{m.Cert}, PrivateKey: csrKey}
		tr := &http.Transport{TLSClientConfig: withServerName(pki.ClientConfig(pool, cert)), ForceAttemptHTTP2: true}
		ms = append(ms, member{kp: kp, m: m, client: &http.Client{Transport: tr, Timeout: 10 * time.Second}})
	}
	base := "https://" + members.Addr().String()

	// Renewal over the member listener, with the certificate the join gave.
	f.now = f.now.Add(renewMinInterval)
	renewKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(renewKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(wire.RenewRequest{CSR: csr})
	resp := postJSON(t, ms[0].client, base+wire.PathRenew, body)
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("renew status %d", resp.StatusCode)
	}
	var renewed wire.CertResponse
	if err := json.NewDecoder(resp.Body).Decode(&renewed); err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if bytes.Equal(serialOf(t, renewed.Cert), serialOf(t, ms[0].m.Cert)) {
		t.Fatal("renewal returned the old certificate")
	}
	// The member switches to the new certificate; the old one no longer authorizes on this listener.
	ms[0].client = &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{ForceAttemptHTTP2: true,
		TLSClientConfig: withServerName(pki.ClientConfig(pool, &tls.Certificate{Certificate: [][]byte{renewed.Cert}, PrivateKey: renewKey}))}}
	if r := postJSON(t, ms[0].client, base+wire.PathPeer, []byte(`{"messages":[]}`)); r.StatusCode != http.StatusOK {
		t.Fatalf("renewed certificate refused on the member listener: %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}

	// Counts of both small masters name the same target: the access master decides.
	target := "203.0.113.50/32"
	for i, mem := range ms {
		batch, _ := json.Marshal(wire.PeerBatch{Messages: []wire.PeerMessage{report(t, mem.kp, newID32(40+i), target, f.now)}})
		r := postJSON(t, mem.client, base+wire.PathPeer, batch)
		if r.StatusCode != http.StatusOK {
			t.Fatalf("counts status %d", r.StatusCode)
		}
		_ = r.Body.Close()
	}
	if len(f.issuer.issued) == 0 {
		t.Fatal("no decision from two accounts")
	}
	if d := f.issuer.issued[0]; d.Source != wire.Local || d.Target.String() != "203.0.113.50/32" || d.Action != wire.Block {
		t.Fatalf("decision %+v", d)
	}

	// A community message is pulled by a small master after it was forwarded.
	if err := f.svc.Forward(f.ctx, wire.PeerMessage{Revocation: &wire.Signed{KeyID: "e2e"}}); err != nil {
		t.Fatal(err)
	}
	pr, err := ms[1].client.Get(base + wire.PathPeer)
	if err != nil {
		t.Fatal(err)
	}
	var pulled wire.PeerBatch
	if err := json.NewDecoder(pr.Body).Decode(&pulled); err != nil {
		t.Fatal(err)
	}
	_ = pr.Body.Close()
	if len(pulled.Messages) != 1 || pulled.Messages[0].Revocation == nil {
		t.Fatalf("pulled %+v", pulled)
	}

	// Revoking the key ends its access at once, although its certificate still verifies.
	if err := f.svc.RevokeKey(f.ctx, admin, ms[1].m.AccountID, keyIDOf(t, ms[1].kp)); err != nil {
		t.Fatal(err)
	}
	if r := postJSON(t, ms[1].client, base+wire.PathPeer, []byte(`{"messages":[]}`)); r.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked member answered with %d", r.StatusCode)
	} else {
		_ = r.Body.Close()
	}
}

// memberOf authorizes the client certificate of a request on the member listener.
func memberOf(t *testing.T, f *fixture, w http.ResponseWriter, r *http.Request) (Member, bool) {
	t.Helper()
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return Member{}, false
	}
	m, err := f.svc.AuthorizeCert(r.Context(), r.TLS.PeerCertificates[0].SerialNumber.Bytes())
	if err != nil {
		http.Error(w, "denied", http.StatusForbidden)
		return Member{}, false
	}
	return m, true
}

func postJSON(t *testing.T, c *http.Client, url string, body []byte) *http.Response {
	t.Helper()
	resp, err := c.Post(url, "application/json", bytes.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	return resp
}

func mustCert(t *testing.T, der []byte) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// withServerName sets the name the server certificate is checked against (localhost).
func withServerName(c *tls.Config) *tls.Config {
	c.ServerName = "localhost"
	return c
}
