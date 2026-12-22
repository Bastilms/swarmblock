package bouncer

import (
	"context"
	"crypto/mldsa"
	"encoding/base64"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// enrolledBouncer writes the state of a bouncer enrolled with a master (pins and identity files, as enrollment
// leaves them) and returns its configuration with an agent endpoint at enrollAddr.
func enrolledBouncer(t *testing.T, enrollAddr string) Config {
	t.Helper()
	const masterID, zone, bouncerID = "master1", testZone, "b1"
	ctx := context.Background()
	ca, err := pki.NewCA(masterID)
	if err != nil {
		t.Fatal(err)
	}
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	bKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(bKey)
	if err != nil {
		t.Fatal(err)
	}
	bCert, err := ca.IssueLeaf(csr, pki.Identity{Master: masterID, Role: pki.RoleBouncer, Zone: zone, ID: bouncerID}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	state := t.TempDir()
	pins := FilePins{Dir: filepath.Join(state, pinsSubdir)}
	for name, v := range map[string][]byte{"master_key": kp.Public().Bytes(), "ca": ca.DER(), "zone": []byte(zone), "client_id": []byte(bouncerID)} {
		if err := pins.SetPinned(ctx, name, v); err != nil {
			t.Fatal(err)
		}
	}
	if err := writeTestIdentity(filepath.Join(state, keysSubdir), bKey, bCert); err != nil {
		t.Fatal(err)
	}
	pass := filepath.Join(t.TempDir(), "ca-pass")
	if err := os.WriteFile(pass, []byte(testPassphrase), 0o600); err != nil {
		t.Fatal(err)
	}
	return Config{StateDir: state, AgentPull: &AgentConfig{Listen: freeAddr(t), EnrollListen: enrollAddr,
		CAPassphrase: pass, ServerNames: []string{"127.0.0.1"}, Endpoint: enrollAddr, CertValidity: 3600, RatePerMin: 60}}
}

const testPassphrase = "test passphrase, long enough"

// The token that the agent-token command prints is the one the agent enrolls with: it names the zone, the
// enrollment endpoint and pins the agent CA, and the enrollment listener accepts its secret once.
func TestCLIAgentTokenEnrollsAtTheEnrollmentListener(t *testing.T) {
	enroll := freeAddr(t)
	cfg := enrolledBouncer(t, enroll)
	text, err := CreateAgentToken(cfg, "web-1", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	tok, err := enrolltoken.Parse(text)
	if err != nil {
		t.Fatalf("agent token is not an enrollment token: %v", err)
	}
	if tok.Zone != testZone || tok.Endpoint != enroll {
		t.Fatalf("token zone %q endpoint %q, want %q and %q", tok.Zone, tok.Endpoint, testZone, enroll)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	ca, err := loadOrCreateCA(ctx, filepath.Join(cfg.StateDir, agentCASub), []byte(testPassphrase), "b1")
	if err != nil {
		t.Fatal(err)
	}
	if tok.CAFingerprint != pki.Fingerprint(ca.DER()) {
		t.Fatal("token does not pin the agent CA")
	}

	srv := &agentServer{zone: testZone, bouncerID: "b1", ca: ca, validity: time.Hour,
		store: &agentStore{path: filepath.Join(cfg.StateDir, agentTokens)}, enrollBySource: newRateLimiter(0),
		now: time.Now}
	cert, err := srv.serverCert([]string{"127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = serveTLS(ctx, enroll, pki.EnrollServerConfig(cert), 4, nil, srv.enrollMux()) }()
	waitListening(t, enroll)

	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	// agent.Enroll sends the secret of the token in base64url.
	status, resp, err := postEnroll(t, tok.Endpoint, base64.RawURLEncoding.EncodeToString(tok.Secret[:]), tok.CAFingerprint, csr)
	if err != nil {
		t.Fatal(err)
	}
	if status != http.StatusOK {
		t.Fatalf("enrollment with the printed token refused: HTTP %d", status)
	}
	leafOf(t, resp.Cert, "web-1")
}
