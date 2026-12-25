package client

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce"
	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const testSecret = "0123456789abcdef0123456789abcdef"

// fakeBackend keeps the enforcer's entries in memory.
type fakeBackend struct {
	mu      sync.Mutex
	entries map[netip.Prefix]bool
}

func (f *fakeBackend) Name() string { return "fake" }

func (f *fakeBackend) Sync(_ context.Context, want []enforce.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = map[netip.Prefix]bool{}
	for _, e := range want {
		f.entries[e.Net] = true
	}
	return nil
}

func (f *fakeBackend) AddTemporary(_ context.Context, p netip.Prefix, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[p] = true
	return nil
}

func (f *fakeBackend) Remove(_ context.Context, p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, p)
	return nil
}

func (f *fakeBackend) List(context.Context) ([]enforce.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []enforce.Entry
	for p := range f.entries {
		out = append(out, enforce.Entry{Net: p})
	}
	return out, nil
}

func (f *fakeBackend) has(p netip.Prefix) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.entries[p]
}

// masterSim plays the master: a CA, an enrollment listener and the mutual TLS data listener.
type masterSim struct {
	ca      *pki.CA
	kp      *sign.KeyPair
	pkg     wire.Signed
	ctl     wire.Signed
	snap    wire.Signed
	mu      sync.Mutex
	signals int
	renews  int
	streams []uint64 // from values of the stream requests
	sentPkg bool
}

// serverCert issues a master server certificate (ML-DSA-65) for localhost and 127.0.0.1.
func (m *masterSim) serverCert(t *testing.T) *pki.ServerCert {
	t.Helper()
	der, key, err := m.ca.IssueServer(pki.Identity{Master: "m1", Role: pki.RoleMaster, Zone: "-", ID: "m1"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	sc := &pki.ServerCert{}
	if err := sc.Set(der, key, m.ca.DER()); err != nil {
		t.Fatal(err)
	}
	return sc
}

// serve starts an HTTP/2 over TLS server on an httptest listener and returns its address.
func serve(t *testing.T, h http.Handler, cfg *tls.Config) string {
	t.Helper()
	ts := httptest.NewUnstartedServer(h)
	srv := &http.Server{Handler: h, TLSConfig: cfg}
	go func() { _ = srv.ServeTLS(ts.Listener, "", "") }()
	t.Cleanup(func() { _ = srv.Close(); ts.Close() })
	return ts.Listener.Addr().String()
}

func (m *masterSim) enrollHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathEnroll, func(w http.ResponseWriter, r *http.Request) {
		var req wire.EnrollRequest
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, wire.MaxEnrollBytes)).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		tok, err := enrolltoken.Parse(req.Token)
		if err != nil || !bytes.Equal(tok.Secret[:], []byte(testSecret)) {
			http.Error(w, "invalid token", http.StatusForbidden)
			return
		}
		// Short lifetime: the daemon must renew during the test.
		cert, err := m.ca.IssueLeaf(req.CSR, clientID(), 6*time.Second)
		if err != nil {
			http.Error(w, "csr", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(wire.EnrollResponse{Cert: cert, CA: m.ca.DER(),
			MasterKey: m.kp.Public().Bytes(), ID: "c1", Zone: "z1"})
	})
	return mux
}

func clientID() pki.Identity {
	return pki.Identity{Master: "m1", Role: pki.RoleClient, Zone: "z1", ID: "c1"}
}

// dataHandler serves heartbeat, signals, renewal and the stream. The first stream ends after its messages.
func (m *masterSim) dataHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(wire.PathHeartbeat, func(w http.ResponseWriter, r *http.Request) {
		var hb wire.Heartbeat
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, wire.MaxHeartbeatBytes)).Decode(&hb) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		_ = json.NewEncoder(w).Encode(wire.HeartbeatAck{ServerTimeMs: time.Now().UnixMilli()})
	})
	mux.HandleFunc(wire.PathSignals, func(w http.ResponseWriter, r *http.Request) {
		var b wire.SignalBatch
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, wire.MaxSignalsBytes)).Decode(&b) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.signals += len(b.Signals)
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(wire.PushAck{Accepted: len(b.Signals)})
	})
	mux.HandleFunc(wire.PathRenew, func(w http.ResponseWriter, r *http.Request) {
		var req wire.RenewRequest
		if json.NewDecoder(http.MaxBytesReader(w, r.Body, wire.MaxEnrollBytes)).Decode(&req) != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		cert, err := m.ca.IssueLeaf(req.CSR, clientID(), time.Hour)
		if err != nil {
			http.Error(w, "csr", http.StatusBadRequest)
			return
		}
		m.mu.Lock()
		m.renews++
		m.mu.Unlock()
		_ = json.NewEncoder(w).Encode(wire.CertResponse{Cert: cert})
	})
	mux.HandleFunc(wire.PathStream, func(w http.ResponseWriter, r *http.Request) {
		var from uint64
		_, _ = fmt.Sscan(r.URL.Query().Get("from"), &from)
		m.mu.Lock()
		m.streams = append(m.streams, from)
		first := len(m.streams) == 1
		sendPkg := !m.sentPkg
		m.sentPkg = true
		m.mu.Unlock()
		lines := []wire.SyncMessage{{Control: &m.ctl}}
		if from == 0 {
			lines = append(lines, wire.SyncMessage{Snapshot: &m.snap})
		}
		if sendPkg {
			lines = append(lines, wire.SyncMessage{Scenarios: &m.pkg})
		}
		for _, l := range lines {
			b, _ := json.Marshal(l)
			_, _ = w.Write(append(b, '\n'))
		}
		w.(http.Flusher).Flush()
		if first {
			return // the daemon must reconnect and resume from its cursor
		}
		<-r.Context().Done()
	})
	return mux
}

// newMaster builds the simulated master, its keys and the signed messages for the log file at logPath.
func newMaster(t *testing.T, logPath string) *masterSim {
	t.Helper()
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	m := &masterSim{ca: ca, kp: kp}
	now := time.Now()
	list := wire.List{Zone: "z1", Version: 1, ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli(),
		Upserts: []wire.Decision{{ID: hex.EncodeToString(bytes.Repeat([]byte{7}, 16)), Zone: "z1",
			Target: netip.MustParsePrefix("8.8.8.0/24"), Action: wire.Block, Source: wire.Peer, Score: 1, Confidence: 1,
			CreatedAtMs: now.UnixMilli(), ExpiresAtMs: now.Add(time.Hour).UnixMilli(), Origin: "m1"}}}
	m.snap = m.sign(t, sign.ContextList, list)
	m.ctl = m.sign(t, sign.ContextControl, wire.Control{Zone: "z1", Target: "c1", Version: 1,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli()})
	sets, err := scenario.ParseSource([]byte(fmt.Sprintf(`
[[scenario]]
name = "ssh"
description = "test"
sources = ["file:%s"]
patterns = ['^Failed password for (?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = false
protocol = "ssh"
threshold = 2
window_secs = 600
severity = 5
`, logPath)))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := scenario.Encode(scenario.Set{Version: 1, IssuedAtMs: now.UnixMilli(), Scenarios: sets})
	if err != nil {
		t.Fatal(err)
	}
	m.pkg = m.sign(t, sign.ContextScenarios, json.RawMessage(payload))
	return m
}

func (m *masterSim) sign(t *testing.T, ctx sign.Context, v any) wire.Signed {
	t.Helper()
	s, err := m.kp.Sign(ctx, v)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// token returns an enrollment token for the endpoint with the pins of this master.
func (m *masterSim) token(t *testing.T, endpoint string, caFP [32]byte) string {
	t.Helper()
	tok := enrolltoken.Token{Zone: "z1", Endpoint: endpoint, CAFingerprint: caFP}
	copy(tok.Secret[:], testSecret)
	kid, err := hex.DecodeString(m.kp.Public().KeyID())
	if err != nil {
		t.Fatal(err)
	}
	copy(tok.MasterKeyID[:], kid)
	text, err := tok.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return text
}

// TestEnrollThenRunEndToEnd enrolls against the simulated master, then runs the daemon with real mutual TLS. The
// scenario package and the list arrive, detections reach the master, the stream resumes from the cursor after a
// reconnect, the certificate is renewed, and the listed block reaches the enforcer's backend.
func TestEnrollThenRunEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("end to end run takes several seconds")
	}
	dir := t.TempDir()
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	m := newMaster(t, logPath)
	enrollAddr := serve(t, m.enrollHandler(), pki.EnrollServerConfig(m.serverCert(t)))
	dataAddr := serve(t, m.dataHandler(), pki.StrictServerConfig(m.serverCert(t), poolOf(t, m.ca)))

	cfg := defaultConfig()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.MasterKeyFile = filepath.Join(dir, "master.pub")
	cfg.EnforcerSocket = filepath.Join(dir, "run", "enforcer.sock")
	cfg.Master.URL = "https://localhost:7443"
	// Dialled by name: the only IP the enforcer may protect is the address of the authenticated session.
	cfg.Master.Addr = "localhost:" + dataAddr[strings.LastIndex(dataAddr, ":")+1:]
	cfg.Master.ReconnectMinSecs, cfg.Master.ReconnectMaxSecs = 1, 1
	cfg.Master.HeartbeatSecs = 1
	// Certificates are back-dated by the clock skew, so the window is small here: the renewal falls about two
	// seconds after the start of a 6 second certificate.
	cfg.Master.RenewFraction = 0.01
	cfg.BatchSecs = 1
	cfg.Sources.Files = []string{logPath}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	zone, id, _, err := EnrollDirect(ctx, cfg, m.token(t, enrollAddr, pki.Fingerprint(m.ca.DER())))
	if err != nil || zone != "z1" || id != "c1" {
		t.Fatalf("enroll: %s %s %v", zone, id, err)
	}

	be := &fakeBackend{entries: map[netip.Prefix]bool{}}
	serveEnforcer(t, ctx, m.kp.Public(), be, cfg.EnforcerSocket)
	done := make(chan error, 1)
	go func() { done <- Run(ctx, cfg, "") }()

	// The tailer starts at the end of the file and needs the scenario package, and both can be late on a busy
	// machine: the lines are written again every second until a signal arrives.
	waitFor(t, 30*time.Second, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		return m.sentPkg
	})
	line := "Failed password for root from 8.8.8.9 port 22 ssh2\n"
	var written time.Time

	blocked := netip.MustParsePrefix("8.8.8.0/24")
	waitFor(t, 40*time.Second, func() bool {
		m.mu.Lock()
		defer m.mu.Unlock()
		if m.signals == 0 && time.Since(written) > time.Second {
			written = time.Now()
			if err := appendFile(logPath, line+line+line); err != nil {
				t.Error(err)
			}
		}
		return m.signals > 0 && m.renews > 0 && resumed(m.streams) && be.has(blocked)
	})
	m.mu.Lock()
	signals, renews, streams := m.signals, m.renews, append([]uint64(nil), m.streams...)
	m.mu.Unlock()
	if signals == 0 || renews == 0 || !resumed(streams) || !be.has(blocked) {
		t.Fatalf("signals=%d renews=%d streams=%v block=%v", signals, renews, streams, be.has(blocked))
	}
	// The session's address is protected in the enforcer (a loopback address: the master listens there).
	waitFor(t, 10*time.Second, func() bool {
		resp, err := ipc.Call(ctx, cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindStatus}, maxFrame)
		if err != nil || resp.Status == nil {
			return false
		}
		for _, a := range resp.Status.Extra {
			if ap, err := netip.ParseAddr(a); err == nil && ap.IsLoopback() {
				return true
			}
		}
		return false
	})
	cancel()
	if err := <-done; err != nil {
		t.Fatalf("run: %v", err)
	}
}

// resumed reports whether a stream was opened from the cursor (version 1) after the first one.
func resumed(streams []uint64) bool {
	for _, f := range streams {
		if f == 1 {
			return true
		}
	}
	return false
}

func waitFor(t *testing.T, d time.Duration, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !cond() && time.Now().Before(end); {
		time.Sleep(100 * time.Millisecond)
	}
}

// serveEnforcer runs the real enforcer core behind its local socket.
func serveEnforcer(t *testing.T, ctx context.Context, key *sign.PublicKey, be *fakeBackend, socket string) {
	t.Helper()
	core := enforce.NewCore(enforce.Config{
		Zone: "z1", ClientID: "c1", DryRunAlarmEvery: time.Hour, MasterSilence: time.Hour,
		MaxSetEntries: 1000, MaxParts: 1000, MaxWideBlocks: 16,
		ImmediateMaxTTL: time.Hour, ImmediateRate: 3, ImmediatePeriod: time.Minute, ImmediateMaxActive: 100,
	}, be, key, nil)
	srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	var mu sync.Mutex
	go func() {
		_ = srv.Serve(ctx, func(ctx context.Context, req ipc.Request) ipc.Response {
			mu.Lock()
			defer mu.Unlock()
			return core.Handle(ctx, req)
		})
	}()
}

// TestEnrollRejectsWrongCAFingerprint: a token that pins another CA is refused at the TLS level, and nothing is
// stored.
func TestEnrollRejectsWrongCAFingerprint(t *testing.T) {
	dir := t.TempDir()
	m := newMaster(t, filepath.Join(dir, "log"))
	addr := serve(t, m.enrollHandler(), pki.EnrollServerConfig(m.serverCert(t)))
	cfg := defaultConfig()
	cfg.StateDir = filepath.Join(dir, "state")
	cfg.MasterKeyFile = filepath.Join(dir, "master.pub")
	var wrong [32]byte
	wrong[0] = 1
	if _, _, _, err := EnrollDirect(context.Background(), cfg, m.token(t, addr, wrong)); err == nil {
		t.Fatal("enrollment with a foreign CA fingerprint succeeded")
	}
	if _, err := os.Stat(cfg.MasterKeyFile); err == nil {
		t.Fatal("master key written after a failed enrollment")
	}
}

// TestClientRefusesClassicalKeyExchange: a server that offers only X25519 is not accepted on an own path.
func TestClientRefusesClassicalKeyExchange(t *testing.T) {
	m := newMaster(t, filepath.Join(t.TempDir(), "log"))
	classical := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.X25519},
		GetCertificate:   m.serverCert(t).GetCertificate,
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        poolOf(t, m.ca),
	}
	addr := serve(t, m.dataHandler(), classical)
	key := mustKey(t)
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	der, err := m.ca.IssueLeaf(csr, clientID(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	id := session.Identity{Key: key, CertDER: der, Cert: cert, CADER: m.ca.DER(), Zone: "z1", ID: "c1"}
	cl, err := session.NewClient(id, addr)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := cl.Get("https://localhost" + wire.PathHeartbeat); err == nil {
		t.Fatal("classical key exchange accepted")
	}
}

func poolOf(t *testing.T, ca *pki.CA) *x509.CertPool {
	t.Helper()
	c, err := x509.ParseCertificate(ca.DER())
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(c)
	return p
}

func appendFile(path, text string) error {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(text)
	return err
}

func mustKey(t *testing.T) *mldsa.PrivateKey {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	return k
}
