package bouncer

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
)

// agentFx is a bouncer's agent endpoints on real listeners: enrollment (TLS without client certificate) and the
// mutual TLS listener, both with the bouncer's own agent CA.
type agentFx struct {
	ca         *pki.CA
	pool       *x509.CertPool
	store      *agentStore
	eng        *Engine
	m          testMaster
	enrollAddr string
	mtlsAddr   string
}

// newAgentFx starts both listeners. A limit of 0 disables the request limits.
func newAgentFx(t *testing.T, validity time.Duration, perMin int) *agentFx {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	ca, err := pki.NewCA("b1")
	if err != nil {
		t.Fatal(err)
	}
	m := newTestMaster(t)
	fx := &agentFx{ca: ca, m: m, store: &agentStore{path: filepath.Join(t.TempDir(), "agents.json")},
		eng: newTestEngine(t, m.kp, filepath.Join(t.TempDir(), "state.json")), enrollAddr: freeAddr(t), mtlsAddr: freeAddr(t)}
	srv := &agentServer{zone: testZone, bouncerID: "b1", ca: ca, validity: validity, store: fx.store, eng: fx.eng,
		byName: newRateLimiter(perMin), bySource: newRateLimiter(perMin), enrollBySource: newRateLimiter(perMin),
		now: time.Now}
	cert, err := srv.serverCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	if fx.pool, err = srv.clientPool(); err != nil {
		t.Fatal(err)
	}
	go func() { _ = serveTLS(ctx, fx.enrollAddr, pki.EnrollServerConfig(cert), 100, nil, srv.enrollMux()) }()
	go func() {
		_ = serveTLS(ctx, fx.mtlsAddr, pki.StrictServerConfig(cert, fx.pool), 100, nil, srv.agentMux())
	}()
	waitListening(t, fx.enrollAddr)
	waitListening(t, fx.mtlsAddr)
	return fx
}

// pin is the fingerprint of the agent CA, as an enrollment token carries it.
func (fx *agentFx) pin() [32]byte { return pki.Fingerprint(fx.ca.DER()) }

// token creates a single-use enrollment token for name, valid for ttl from now.
func (fx *agentFx) token(t *testing.T, name string, ttl time.Duration, now time.Time) string {
	t.Helper()
	secret, err := fx.store.CreateAgentToken(name, testZone, ttl, now)
	if err != nil {
		t.Fatal(err)
	}
	return secret
}

// postEnroll posts an enrollment as agent.Enroll does: the token's secret in base64url, and a CSR, to the
// enrollment endpoint, pinned to the CA fingerprint of the token.
func postEnroll(t *testing.T, endpoint, token string, pin [32]byte, csr []byte) (int, agentproto.CertResponse, error) {
	t.Helper()
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: pki.EnrollClientConfig(pin, "127.0.0.1"),
		ForceAttemptHTTP2: true, TLSHandshakeTimeout: 5 * time.Second}, Timeout: 5 * time.Second}
	defer cl.CloseIdleConnections()
	var out agentproto.CertResponse
	status, err := session.PostJSON(context.Background(), cl, "https://"+endpoint+agentproto.PathEnroll,
		agentproto.EnrollRequest{Token: token, CSR: csr}, &out)
	return status, out, err
}

// enroll registers an agent name and returns its certificate and key.
func (fx *agentFx) enroll(t *testing.T, name string) ([]byte, *mldsa.PrivateKey) {
	t.Helper()
	key, csr := newAgentKey(t)
	status, resp, err := postEnroll(t, fx.enrollAddr, fx.token(t, name, time.Hour, time.Now()), fx.pin(), csr)
	if err != nil || status != http.StatusOK {
		t.Fatalf("enrollment of %s: HTTP %d, %v", name, status, err)
	}
	return resp.Cert, key
}

// mtlsClient presents the agent certificate and key on the mutual TLS listener.
func (fx *agentFx) mtlsClient(cert []byte, key *mldsa.PrivateKey) *http.Client {
	tc := pki.ClientConfig(fx.pool, &tls.Certificate{Certificate: [][]byte{cert}, PrivateKey: key})
	return &http.Client{Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true,
		TLSHandshakeTimeout: 5 * time.Second}, Timeout: 5 * time.Second}
}

// get returns the status of a GET on the mutual TLS listener; a refused handshake is an error.
func (fx *agentFx) get(cl *http.Client, path string) (int, error) {
	resp, err := cl.Get("https://" + fx.mtlsAddr + path)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	return resp.StatusCode, nil
}

// renew asks for a new certificate over the mutual TLS listener.
func (fx *agentFx) renew(cl *http.Client, csr []byte) (int, agentproto.CertResponse, error) {
	var out agentproto.CertResponse
	status, err := session.PostJSON(context.Background(), cl, "https://"+fx.mtlsAddr+agentproto.PathRenew,
		agentproto.RenewRequest{CSR: csr}, &out)
	return status, out, err
}

// newAgentKey returns an ML-DSA-65 key and its CSR (proof of possession).
func newAgentKey(t *testing.T) (*mldsa.PrivateKey, []byte) {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	return key, csr
}

// leafOf parses an issued certificate and checks that it is an agent certificate of name.
func leafOf(t *testing.T, der []byte, name string) *x509.Certificate {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id, err := pki.IdentityOf(c)
	if err != nil {
		t.Fatal(err)
	}
	if id.Role != pki.RoleAgent || id.Zone != testZone || id.ID != name {
		t.Fatalf("certificate identity %+v, want agent %s in %s", id, name, testZone)
	}
	return c
}

// A token enrolls one agent once: a used, wrong, expired, revoked or unknown token is refused, and an active
// name cannot be claimed again.
func TestAgentTokenIsSingleUseAndRefusedWhenWrong(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	now := time.Now()
	tok := fx.token(t, "web-1", time.Hour, now)
	_, csr := newAgentKey(t)
	if status, _, err := postEnroll(t, fx.enrollAddr, tok, fx.pin(), csr); err != nil || status != 200 {
		t.Fatalf("first enrollment: HTTP %d, %v", status, err)
	}
	if status, _, _ := postEnroll(t, fx.enrollAddr, tok, fx.pin(), csr); status != http.StatusForbidden {
		t.Fatalf("used token: HTTP %d, want 403", status)
	}
	if status, _, _ := postEnroll(t, fx.enrollAddr, "not-a-token", fx.pin(), csr); status != http.StatusForbidden {
		t.Fatalf("unknown token: HTTP %d, want 403", status)
	}
	expired := fx.token(t, "old", time.Minute, now.Add(-time.Hour))
	if status, _, _ := postEnroll(t, fx.enrollAddr, expired, fx.pin(), csr); status != http.StatusForbidden {
		t.Fatalf("expired token: HTTP %d, want 403", status)
	}
	revoked := fx.token(t, "gone", time.Hour, now)
	if _, err := fx.store.RevokeAgent("gone"); err != nil {
		t.Fatal(err)
	}
	if status, _, _ := postEnroll(t, fx.enrollAddr, revoked, fx.pin(), csr); status != http.StatusForbidden {
		t.Fatalf("revoked token: HTTP %d, want 403", status)
	}
	if _, err := fx.store.CreateAgentToken("web-1", testZone, time.Hour, now); err == nil {
		t.Fatal("an active agent name was claimed again")
	}
	// The CA pin is checked by the client: a token that pins another CA never reaches the server.
	if _, _, err := postEnroll(t, fx.enrollAddr, fx.token(t, "pinned", time.Hour, now), [32]byte{9}, csr); err == nil {
		t.Fatal("enrollment with a wrong CA pin succeeded")
	}
}

// An enrolled agent gets its certificate once and then pulls over mutual TLS; before a list is accepted the
// answer is 503, which shows the request passed authentication.
func TestAgentPullsOverMutualTLSAfterEnrollment(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	cert, key := fx.enroll(t, "web-1")
	leafOf(t, cert, "web-1")
	cl := fx.mtlsClient(cert, key)
	if status, err := fx.get(cl, agentproto.PathSnapshot); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("snapshot before a list: HTTP %d, %v; want 503", status, err)
	}
	now := time.Now()
	dec := fx.m.decision(t, 1, "1.1.1.1/32", now)
	if _, err := fx.eng.Handle(fx.m.snapshot(t, 1, now, dec), now, now); err != nil {
		t.Fatal(err)
	}
	if status, err := fx.get(cl, agentproto.PathSnapshot); err != nil || status != http.StatusOK {
		t.Fatalf("snapshot: HTTP %d, %v; want 200", status, err)
	}
}

// A revoked agent is refused at its next request on a connection that is still open, and at renewal. The
// certificate itself stays valid until its expiry; only the registry decides.
func TestRevokedAgentIsRefusedOnTheOpenConnectionAndAtRenewal(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	cert, key := fx.enroll(t, "web-1")
	cl := fx.mtlsClient(cert, key)
	if status, err := fx.get(cl, agentproto.PathSnapshot); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("before revocation: HTTP %d, %v", status, err)
	}
	if n, err := fx.store.RevokeAgent("web-1"); err != nil || n != 1 {
		t.Fatalf("revoke: %d, %v", n, err)
	}
	if status, _ := fx.get(cl, agentproto.PathSnapshot); status != http.StatusForbidden {
		t.Fatalf("open connection after revocation: HTTP %d, want 403", status)
	}
	_, csr := newAgentKey(t)
	if status, _, _ := fx.renew(cl, csr); status != http.StatusForbidden {
		t.Fatalf("renewal after revocation: HTTP %d, want 403", status)
	}
}

// Renewal issues a new certificate for the same agent name and needs a CSR with a valid proof of possession.
func TestRenewalIssuesANewCertificateForTheSameAgent(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	cert, key := fx.enroll(t, "web-1")
	cl := fx.mtlsClient(cert, key)
	newKey, csr := newAgentKey(t)
	status, out, err := fx.renew(cl, csr)
	if err != nil || status != http.StatusOK {
		t.Fatalf("renewal: HTTP %d, %v", status, err)
	}
	leafOf(t, out.Cert, "web-1")
	if bytes.Equal(out.Cert, cert) {
		t.Fatal("renewal returned the old certificate")
	}
	if status, err := fx.get(fx.mtlsClient(out.Cert, newKey), agentproto.PathSnapshot); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("renewed certificate: HTTP %d, %v", status, err)
	}
	// Flipping the last byte breaks the signature of the CSR, the proof of possession. The renewal above moved the
	// agent to newKey, so the request comes from that key.
	bad := append([]byte(nil), csr...)
	bad[len(bad)-1] ^= 0xff
	if status, _, _ := fx.renew(fx.mtlsClient(out.Cert, newKey), bad); status != http.StatusBadRequest {
		t.Fatalf("CSR without proof of possession: HTTP %d, want 400", status)
	}
}

// An expired certificate is refused: a new handshake fails with a message that names the cause, and a
// connection that was opened before the expiry is refused at its next request.
func TestExpiredAgentCertificateIsRefused(t *testing.T) {
	// Certificate times have whole seconds, so a lifetime of one second may already be over at the first request.
	fx := newAgentFx(t, 4*time.Second, 0)
	cert, key := fx.enroll(t, "web-1")
	c := leafOf(t, cert, "web-1")
	open := fx.mtlsClient(cert, key)
	if status, err := fx.get(open, agentproto.PathSnapshot); err != nil || status != http.StatusServiceUnavailable {
		t.Fatalf("valid certificate: HTTP %d, %v", status, err)
	}
	time.Sleep(time.Until(c.NotAfter) + 200*time.Millisecond)
	if status, _ := fx.get(open, agentproto.PathSnapshot); status != http.StatusForbidden {
		t.Fatalf("open connection after expiry: HTTP %d, want 403", status)
	}
	// A plain TLS connection: the HTTP/2 client does not always pass on the alert that names the cause. With
	// TLS 1.3 the server refuses the client certificate after the client's handshake, so the alert comes with Read.
	conn, err := tls.Dial("tcp", fx.mtlsAddr,
		fx.mtlsClient(cert, key).Transport.(*http.Transport).TLSClientConfig)
	if err == nil {
		defer conn.Close()
		_ = conn.SetReadDeadline(time.Now().Add(5 * time.Second))
		_, err = conn.Read(make([]byte, 1))
	}
	if err == nil || !strings.Contains(err.Error(), "expired") {
		t.Fatalf("new handshake with expired certificate: %v, want an error that says expired", err)
	}
}

// Requests of one agent are limited per minute: the burst is refused with 429 without touching the registry.
func TestAgentRequestsAreRateLimited(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 2)
	cert, key := fx.enroll(t, "web-1")
	cl := fx.mtlsClient(cert, key)
	for i, want := range []int{http.StatusServiceUnavailable, http.StatusServiceUnavailable, http.StatusTooManyRequests} {
		if status, err := fx.get(cl, agentproto.PathSnapshot); err != nil || status != want {
			t.Fatalf("request %d: HTTP %d, %v; want %d", i+1, status, err, want)
		}
	}
}

// Only a client certificate of the agent CA with the agent role and this zone gets through the mutual TLS
// listener. The enrollment listener serves no agent path, and the pull endpoint takes no client certificate.
func TestOtherCertificatesAreRefusedByTheAgentListeners(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	cert, key := fx.enroll(t, "web-1")

	// The enrollment listener does not serve the agent paths, even to a holder of an agent certificate.
	enrollCl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{
		MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		RootCAs: fx.pool, ServerName: "127.0.0.1", Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}},
		ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	resp, err := enrollCl.Get("https://" + fx.enrollAddr + agentproto.PathSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("agent path on the enrollment listener: HTTP %d, want 404", resp.StatusCode)
	}

	// A certificate of another CA (a master's, for instance) is refused in the handshake.
	other, err := pki.NewCA("m2")
	if err != nil {
		t.Fatal(err)
	}
	okey, ocsr := newAgentKey(t)
	ocert, err := other.IssueLeaf(ocsr, pki.Identity{Master: "m2", Role: pki.RoleMaster, Zone: "-", ID: "m2"}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fx.get(fx.mtlsClient(ocert, okey), agentproto.PathSnapshot); err == nil {
		t.Fatal("certificate of another CA accepted")
	}

	// Certificates of this CA with another role or another zone are refused by the handler.
	for _, id := range []pki.Identity{
		{Master: "b1", Role: pki.RoleMaster, Zone: "-", ID: "b1"},
		{Master: "b1", Role: pki.RoleBouncer, Zone: testZone, ID: "web-2"},
		{Master: "b1", Role: pki.RoleAgent, Zone: "other-zone", ID: "web-3"},
	} {
		k, c := newAgentKey(t)
		crt, err := fx.ca.IssueLeaf(c, id, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if status, err := fx.get(fx.mtlsClient(crt, k), agentproto.PathSnapshot); err != nil || status != http.StatusForbidden {
			t.Fatalf("%s %s: HTTP %d, %v; want 403", id.Role, id.Zone, status, err)
		}
	}

	// The pull endpoint takes no client certificate: an agent certificate is no login there.
	pullCert, pullPool := pullTestCert(t)
	pullAddr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = serveTLS(ctx, pullAddr, pki.PullServerConfig(pullCert), 10, nil,
			NewPull(testZone, filepath.Join(t.TempDir(), "pull.json"), nil, 0, fx.eng, &textList{}))
	}()
	waitListening(t, pullAddr)
	pl := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768}, RootCAs: pullPool, ServerName: "127.0.0.1",
		Certificates: []tls.Certificate{{Certificate: [][]byte{cert}, PrivateKey: key}}}}, Timeout: 5 * time.Second}
	presp, err := pl.Get("https://" + pullAddr + agentproto.PathSnapshot)
	if err != nil {
		t.Fatal(err)
	}
	_ = presp.Body.Close()
	if presp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("agent certificate on the pull endpoint: HTTP %d, want 401", presp.StatusCode)
	}
}

// Enrollment is post-quantum only, like the mutual TLS listener (no fallback).
func TestEnrollmentListenerRefusesClassicalKeyExchange(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	conn, err := tls.Dial("tcp", fx.enrollAddr, &tls.Config{MinVersion: tls.VersionTLS13, MaxVersion: tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519}, RootCAs: fx.pool, ServerName: "127.0.0.1"})
	if err == nil {
		_ = conn.Close()
		t.Fatal("classical key exchange accepted on the enrollment listener")
	}
}

// The enrollment body is limited before it is decoded, and only POST is answered.
func TestEnrollmentBodyIsLimitedAndOnlyPostIsAnswered(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	big := strings.Repeat("a", agentproto.MaxBodyBytes+1)
	cl := &http.Client{Transport: &http.Transport{TLSClientConfig: pki.EnrollClientConfig(fx.pin(), "127.0.0.1"),
		ForceAttemptHTTP2: true}, Timeout: 5 * time.Second}
	defer cl.CloseIdleConnections()
	resp, err := cl.Post("https://"+fx.enrollAddr+agentproto.PathEnroll, "application/json",
		bytes.NewReader([]byte(`{"token":"`+big+`"}`)))
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("oversized enrollment: HTTP %d, want 400", resp.StatusCode)
	}
	get, err := cl.Get("https://" + fx.enrollAddr + agentproto.PathEnroll)
	if err != nil {
		t.Fatal(err)
	}
	_ = get.Body.Close()
	if get.StatusCode != http.StatusMethodNotAllowed {
		t.Fatalf("GET enrollment: HTTP %d, want 405", get.StatusCode)
	}
}

// A revoked agent stays revoked when its name is enrolled again: its certificate is refused on every path.
func TestRevokedAgentStaysRevokedWhenTheNameIsEnrolledAgain(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	oldCert, oldKey := fx.enroll(t, "web-1")
	oldCl := fx.mtlsClient(oldCert, oldKey)
	if n, err := fx.store.RevokeAgent("web-1"); err != nil || n != 1 {
		t.Fatalf("revoke: %d, %v", n, err)
	}
	newCert, newKey := fx.enroll(t, "web-1")
	newCl := fx.mtlsClient(newCert, newKey)
	for _, path := range []string{agentproto.PathControl, agentproto.PathSnapshot, agentproto.PathDeltas + "?from=0"} {
		if status, _ := fx.get(oldCl, path); status != http.StatusForbidden {
			t.Fatalf("old certificate on %s: HTTP %d, want 403", path, status)
		}
	}
	_, csr := newAgentKey(t)
	if status, _, _ := fx.renew(oldCl, csr); status != http.StatusForbidden {
		t.Fatalf("old certificate renewing: HTTP %d, want 403", status)
	}
	if status, _ := fx.get(newCl, agentproto.PathSnapshot); status != http.StatusServiceUnavailable {
		t.Fatalf("new enrollment: HTTP %d, want 503 (no list yet)", status)
	}
}

// A renewal with a new key moves the agent to that key: the old key is refused afterwards.
func TestRenewalWithANewKeyMovesTheAgent(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	cert, key := fx.enroll(t, "web-1")
	cl := fx.mtlsClient(cert, key)
	newKey, csr := newAgentKey(t)
	status, resp, err := fx.renew(cl, csr)
	if err != nil || status != http.StatusOK {
		t.Fatalf("renewal: HTTP %d, %v", status, err)
	}
	if st, _ := fx.get(cl, agentproto.PathSnapshot); st != http.StatusForbidden {
		t.Fatalf("old key after renewal: HTTP %d, want 403", st)
	}
	if st, _ := fx.get(fx.mtlsClient(resp.Cert, newKey), agentproto.PathSnapshot); st != http.StatusServiceUnavailable {
		t.Fatalf("new key after renewal: HTTP %d, want 503", st)
	}
}

// The control route answers 503 until the bouncer holds a valid control frame, and then the frame unchanged.
func TestControlFrameIsServedToAgentsUnchanged(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 0)
	cert, key := fx.enroll(t, "web-1")
	cl := fx.mtlsClient(cert, key)
	if status, _ := fx.get(cl, agentproto.PathControl); status != http.StatusServiceUnavailable {
		t.Fatalf("before any frame: HTTP %d, want 503", status)
	}
	fx.eng.Handle(fx.m.control(t, 1, time.Now(), false), time.Now(), time.Now())
	if status, _ := fx.get(cl, agentproto.PathControl); status != http.StatusOK {
		t.Fatalf("after a frame: HTTP %d, want 200", status)
	}
}

// Enrollment is rate limited per source; the refused requests never reach the token.
func TestEnrollmentIsRateLimitedPerSource(t *testing.T) {
	fx := newAgentFx(t, time.Hour, 2)
	_, csr := newAgentKey(t)
	var statuses []int
	for i := 0; i < 3; i++ {
		status, _, _ := postEnroll(t, fx.enrollAddr, "bogus", fx.pin(), csr)
		statuses = append(statuses, status)
	}
	if statuses[0] != http.StatusForbidden || statuses[1] != http.StatusForbidden || statuses[2] != http.StatusTooManyRequests {
		t.Fatalf("statuses = %v, want 403, 403, 429", statuses)
	}
}
