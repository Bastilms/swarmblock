package master

import (
	"bufio"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// fakeClock is the injected master clock.
type fakeClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.t
}

func (c *fakeClock) Add(d time.Duration) {
	c.mu.Lock()
	c.t = c.t.Add(d)
	c.mu.Unlock()
}

// env is a running master with real TLS listeners on loopback and a real SQLite file.
type env struct {
	t          *testing.T
	ctx        context.Context
	m          *Master
	clock      *fakeClock
	ca         *pki.CA
	keys       *sign.KeyPair
	clientPort string
	enrollPort string
	cfg        Config
}

func newEnv(t *testing.T) *env { return newEnvID(t, "m1") }

// newEnvID is newEnv with the master ID id.
func newEnvID(t *testing.T, id string) *env { return newEnvTweak(t, id, nil) }

// newEnvTweak is newEnvID with the configuration changed by tweak before the listeners start.
func newEnvTweak(t *testing.T, id string, tweak func(*Config)) *env {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	dir := filepath.Join(t.TempDir(), "data")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(ctx, filepath.Join(dir, "master.db"))
	if err != nil {
		t.Fatal(err)
	}
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	keys, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	cfg := DefaultConfig()
	cfg.MasterID = id
	cfg.DataDir = dir
	cfg.ServerNames = []string{"localhost"}
	if tweak != nil {
		tweak(&cfg)
	}
	clock := &fakeClock{t: time.Date(2026, 12, 22, 12, 0, 0, 0, time.UTC)}
	m, err := New(Options{Config: cfg, Store: st, Keys: keys, CA: ca, Clock: clock.Now})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	if err := m.IssueServerCert(); err != nil {
		t.Fatal(err)
	}
	e := &env{t: t, ctx: ctx, m: m, clock: clock, ca: ca, keys: keys, cfg: cfg}
	e.clientPort = e.listen(func(ctx context.Context, ln net.Listener) error { return m.ServeClients(ctx, ln) })
	e.enrollPort = e.listen(func(ctx context.Context, ln net.Listener) error { return m.ServeEnroll(ctx, ln) })
	if err := m.CreateZone(ctx, admin(), "z1", testPolicy(t)); err != nil {
		t.Fatal(err)
	}
	if err := m.CreateZone(ctx, admin(), "z2", testPolicy(t)); err != nil {
		t.Fatal(err)
	}
	return e
}

func (e *env) listen(serve func(context.Context, net.Listener) error) string {
	e.t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		e.t.Fatal(err)
	}
	go func() { _ = serve(e.ctx, ln) }()
	return fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
}

func testPolicy(t *testing.T) scoring.Policy {
	t.Helper()
	p := scoring.DefaultPolicy()
	p.Scenarios = map[string]scoring.Scenario{"ssh": {Weight: 1, HalfLifeSecs: 600}}
	b, err := json.Marshal(p)
	if err != nil {
		t.Fatal(err)
	}
	return mustParse(t, b)
}

func mustParse(t *testing.T, b []byte) scoring.Policy {
	t.Helper()
	p, err := scoring.ParsePolicy(b)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func admin() Actor    { return Actor{Name: "test-admin", Role: store.RoleAdmin} }
func operator() Actor { return Actor{Name: "test-op", Role: store.RoleOperator} }

// cred is an enrolled client: its ID, its ML-DSA key and its certificate.
type cred struct {
	id   string
	key  *mldsa.PrivateKey
	cert []byte
}

// tlsClient returns an HTTP/2 client with the client certificate of c, dialing the client listener.
func (e *env) tlsClient(c *cred, port string) *http.Client {
	e.t.Helper()
	pool := x509.NewCertPool()
	ca, err := x509.ParseCertificate(e.ca.DER())
	if err != nil {
		e.t.Fatal(err)
	}
	pool.AddCert(ca)
	var certs *tls.Certificate
	if c != nil {
		certs = &tls.Certificate{Certificate: [][]byte{c.cert}, PrivateKey: c.key}
	}
	return e.httpClient(pki.ClientConfig(pool, certs), port, "")
}

func (e *env) httpClient(cfg *tls.Config, port, localIP string) *http.Client {
	cfg.ServerName = "localhost"
	d := &net.Dialer{}
	if localIP != "" {
		d.LocalAddr = &net.TCPAddr{IP: net.ParseIP(localIP)}
	}
	tr := &http.Transport{
		TLSClientConfig:   cfg,
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return d.DialContext(ctx, "tcp", "127.0.0.1:"+port)
		},
	}
	e.t.Cleanup(tr.CloseIdleConnections)
	return &http.Client{Transport: tr, Timeout: 20 * time.Second}
}

// enrollPending redeems a new token and returns the client, which is pending until approved.
func (e *env) enrollPending(zone string, kind store.ClientKind) *cred {
	e.t.Helper()
	token, err := e.m.CreateEnrollmentToken(e.ctx, operator(), zone, kind, time.Hour)
	if err != nil {
		e.t.Fatal(err)
	}
	return e.enrollWithToken(token)
}

// enrollWithToken redeems token with a new key; it fails the test unless the master enrolls the client.
func (e *env) enrollWithToken(token string) *cred {
	e.t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		e.t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		e.t.Fatal(err)
	}
	body, _ := json.Marshal(wire.EnrollRequest{Token: token, CSR: csr})
	pin := pki.Fingerprint(e.ca.DER())
	resp := e.post(e.httpClient(pki.EnrollClientConfig(pin, "localhost"), e.enrollPort, ""),
		e.enrollPort, wire.PathEnroll, body)
	if resp.StatusCode != http.StatusOK {
		e.t.Fatalf("enroll: status %d", resp.StatusCode)
	}
	var er wire.EnrollResponse
	if err := json.NewDecoder(resp.Body).Decode(&er); err != nil {
		e.t.Fatal(err)
	}
	return &cred{id: er.ID, key: key, cert: er.Cert}
}

// enroll enrolls a client and approves it.
func (e *env) enroll(zone string, kind store.ClientKind) *cred {
	e.t.Helper()
	c := e.enrollPending(zone, kind)
	if _, err := e.m.ApproveClient(e.ctx, operator(), zone, c.id, nil, nil); err != nil {
		e.t.Fatal(err)
	}
	return c
}

func (e *env) post(c *http.Client, port, path string, body []byte) *http.Response {
	e.t.Helper()
	resp, err := c.Post("https://localhost:"+port+path, "application/json", strings.NewReader(string(body)))
	if err != nil {
		e.t.Fatalf("POST %s: %v", path, err)
	}
	e.t.Cleanup(func() { _ = resp.Body.Close() })
	return resp
}

// verifyList decodes and verifies a signed list line of the stream.
func (e *env) verifyList(s wire.Signed) wire.List {
	e.t.Helper()
	ks := sign.KeySet{e.keys.Public().KeyID(): e.keys.Public()}
	var l wire.List
	if err := ks.Verify(sign.ContextList, s, wire.MaxListBytes, &l); err != nil {
		e.t.Fatalf("verify list: %v", err)
	}
	return l
}

// streamLines opens a stream and returns a channel with its lines and a function that ends it.
func (e *env) stream(c *cred, from string) (<-chan wire.SyncMessage, func(), error) {
	e.t.Helper()
	ctx, cancel := context.WithCancel(e.ctx)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet,
		"https://localhost:"+e.clientPort+wire.PathStream+"?from="+from, nil)
	resp, err := e.tlsClient(c, e.clientPort).Do(req)
	if err != nil {
		cancel()
		return nil, nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		cancel()
		return nil, nil, fmt.Errorf("stream status %d", resp.StatusCode)
	}
	out := make(chan wire.SyncMessage, 16)
	go func() {
		defer close(out)
		sc := bufio.NewScanner(resp.Body)
		sc.Buffer(make([]byte, 0, 64<<10), wire.MaxListBytes) // grows to a line on demand
		for sc.Scan() {
			var msg wire.SyncMessage
			if json.Unmarshal(sc.Bytes(), &msg) == nil {
				out <- msg
			}
		}
	}()
	return out, func() { cancel(); _ = resp.Body.Close() }, nil
}

// nextMsg waits for the next stream message of a kind.
func nextMsg(t *testing.T, ch <-chan wire.SyncMessage) wire.SyncMessage {
	t.Helper()
	select {
	case m, ok := <-ch:
		if !ok {
			t.Fatal("stream ended")
		}
		return m
	case <-time.After(10 * time.Second):
		t.Fatal("timeout waiting for stream message")
	}
	return wire.SyncMessage{}
}

// batchJSON encodes a signal batch with the given batch ID.
func batchJSON(t *testing.T, nowMs int64, id string, signals []wire.Signal) []byte {
	t.Helper()
	b, err := json.Marshal(wire.SignalBatch{ID: id, SentAtMs: nowMs, Signals: signals})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// auditCount counts audit events with an action.
func (e *env) auditCount(t *testing.T, action string) int {
	t.Helper()
	evs, err := e.m.st.AuditEvents(e.ctx, store.AuditFilter{Action: action}, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(evs)
}

// readRepoFile reads a file relative to the package directory.
func readRepoFile(t *testing.T, path string) []byte {
	t.Helper()
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// newEnvKeys returns a fresh master signing key.
func newEnvKeys() (*sign.KeyPair, error) { return sign.GenerateKeyPair() }
