package master

import (
	"bytes"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

var accessAdmin = access.Actor{Name: "test-admin", Kind: "admin", Role: store.RoleAdmin, Auth: "session",
	Source: "127.0.0.1"}

// startAccessEnv turns the master of e into an access master with a real enrollment listener on loopback. The
// members reach the client listener of e over mutual TLS.
func startAccessEnv(t *testing.T, e *env) *Access {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	ks, err := pki.NewFileKeyStore(filepath.Join(t.TempDir(), "keys"), []byte("test passphrase, long enough"))
	if err != nil {
		t.Fatal(err)
	}
	community, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	keyFile := filepath.Join(t.TempDir(), "community.pub")
	if err := os.WriteFile(keyFile, community.Public().Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	// The token names the endpoint; the server certificate names localhost.
	acc, err := e.m.StartAccess(e.ctx, ks, AccessConfig{Enabled: true, Endpoint: fmt.Sprintf("localhost:%d", port),
		ClientEndpoint: "localhost:" + e.clientPort, CommunityID: "c1", CommunityKeyFile: keyFile})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = e.m.ServeEnroll(e.ctx, ln) }()
	return acc
}

// TestAccessMembersJoinRenewSendAndRevokeOverMutualTLS runs a small master through the whole life cycle on the
// client listener: join with a token, renewal, counts and pull, and refusal after the key is revoked.
func TestAccessMembersJoinRenewSendAndRevokeOverMutualTLS(t *testing.T) {
	e := newEnv(t)
	acc := startAccessEnv(t, e)
	if e.m.Access() != acc {
		t.Fatal("Access() does not return the running access master")
	}
	ctx := e.ctx
	acct, err := acc.Service.CreateAccount(ctx, accessAdmin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := acc.Service.IssueToken(ctx, accessAdmin, acct.ID)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	csrKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mem, err := access.Join(ctx, tok, kp, csrKey)
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	pool, err := e.m.caPool()
	if err != nil {
		t.Fatal(err)
	}
	joined := e.httpClient(pki.ClientConfig(pool, &tls.Certificate{Certificate: [][]byte{mem.Cert}, PrivateKey: csrKey}),
		e.clientPort, "")

	// Renewal with the certificate of the join; the store waits ten minutes between renewals, so the clock moves on.
	base := time.Now()
	acc.Service.SetClock(func() time.Time { return base.Add(11 * time.Minute) })
	renewKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(renewKey)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(wire.RenewRequest{CSR: csr})
	r := e.post(joined, e.clientPort, wire.PathRenew, body)
	if r.StatusCode != http.StatusOK {
		t.Fatalf("renewal: %d", r.StatusCode)
	}
	var renewed wire.CertResponse
	if err := json.NewDecoder(r.Body).Decode(&renewed); err != nil || len(renewed.Cert) == 0 {
		t.Fatalf("renewal answer: %v", err)
	}
	member := e.httpClient(pki.ClientConfig(pool, &tls.Certificate{Certificate: [][]byte{renewed.Cert}, PrivateKey: renewKey}),
		e.clientPort, "")

	// Counts of the member are accepted, and its community cursor can be pulled.
	empty := []byte(`{"messages":[]}`)
	if r := e.post(member, e.clientPort, wire.PathPeer, empty); r.StatusCode != http.StatusOK {
		t.Fatalf("counts: %d", r.StatusCode)
	}
	pull, err := member.Get("https://localhost:" + e.clientPort + wire.PathPeer + "?after=0")
	if err != nil {
		t.Fatal(err)
	}
	_ = pull.Body.Close()
	if pull.StatusCode != http.StatusOK {
		t.Fatalf("pull: %d", pull.StatusCode)
	}

	// A small master certificate is not a client: client paths refuse it.
	if r := e.post(member, e.clientPort, wire.PathHeartbeat, empty); r.StatusCode == http.StatusOK {
		t.Fatal("small master certificate accepted on a client path")
	}

	// Revoking the key ends its access at once, although the certificate still verifies.
	keyID, err := hex.DecodeString(kp.Public().KeyID())
	if err != nil {
		t.Fatal(err)
	}
	if err := acc.Service.RevokeKey(ctx, accessAdmin, acct.ID, keyID); err != nil {
		t.Fatal(err)
	}
	if r := e.post(member, e.clientPort, wire.PathPeer, empty); r.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked member counts: %d, want 403", r.StatusCode)
	}
	if r := e.post(member, e.clientPort, wire.PathRenew, body); r.StatusCode != http.StatusForbidden {
		t.Fatalf("revoked member renewal: %d, want 403", r.StatusCode)
	}
}

// TestClientRenewalStillWorksWithAccessMaster checks that the renewal of ordinary clients keeps its own handler
// while the access master is on.
func TestClientRenewalStillWorksWithAccessMaster(t *testing.T) {
	e := newEnv(t)
	startAccessEnv(t, e)
	c := e.enroll("z1", store.KindClient)
	csr, err := pki.NewCSR(c.key)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := json.Marshal(wire.RenewRequest{CSR: csr})
	if r := e.post(e.tlsClient(c, e.clientPort), e.clientPort, wire.PathRenew, body); r.StatusCode != http.StatusOK {
		t.Fatalf("client renewal with access master on: %d", r.StatusCode)
	}
}

// TestAccessClassicalMetricIsExposed checks that the classical connection counts of the access master reach
// the metrics, one label per path.
func TestAccessClassicalMetricIsExposed(t *testing.T) {
	e := newEnv(t)
	startAccessEnv(t, e)
	e.m.refreshAccessMetrics()
	var buf bytes.Buffer
	if _, err := e.m.met.WriteTo(&buf); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), `swarmblock_access_classical_connections{path="portal"} 0`) {
		t.Fatalf("no access classical metric in:\n%s", buf.String())
	}
}

// TestAccessIsOffWithoutConfiguration checks that a disabled access master leaves no access state behind.
func TestAccessIsOffWithoutConfiguration(t *testing.T) {
	e := newEnv(t)
	acc, err := e.m.StartAccess(e.ctx, nil, AccessConfig{})
	if err != nil || acc != nil {
		t.Fatalf("disabled access master: %v, %v", acc, err)
	}
	if e.m.Access() != nil {
		t.Fatal("Access() set while the access master is off")
	}
	e.m.refreshAccessMetrics()
}
