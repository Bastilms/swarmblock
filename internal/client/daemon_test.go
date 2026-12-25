package client

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// pushDaemon returns a daemon whose master answers the signal batches with the given statuses, in order (the
// last status repeats). The batch IDs of the requests are returned as a slice.
func pushDaemon(t *testing.T, statuses ...int) (*daemon, *[]string) {
	t.Helper()
	var mu sync.Mutex
	var ids []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var b wire.SignalBatch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		mu.Lock()
		ids = append(ids, b.ID)
		status := statuses[min(len(ids), len(statuses))-1]
		mu.Unlock()
		w.WriteHeader(status)
		if status == http.StatusOK {
			_ = json.NewEncoder(w).Encode(wire.PushAck{Accepted: len(b.Signals)})
		}
	}))
	t.Cleanup(srv.Close)
	cfg := defaultConfig()
	cfg.StateDir = t.TempDir()
	cfg.Master.URL = srv.URL
	cfg.BatchMax = 100
	d := &daemon{cfg: cfg, st: openTest(t), root: context.Background()}
	return d, &ids
}

// TestReplayedBatchIsAcknowledgedOnce: a batch the master already has (409) is acknowledged, not sent again.
func TestReplayedBatchIsAcknowledgedOnce(t *testing.T) {
	d, ids := pushDaemon(t, http.StatusConflict)
	ctx := context.Background()
	for i := byte(1); i <= 2; i++ {
		if _, err := d.st.Enqueue(ctx, sig(i), 1, 100); err != nil {
			t.Fatal(err)
		}
	}
	n, err := d.pushOnce(ctx, http.DefaultClient)
	if err != nil || n != 2 {
		t.Fatalf("push: %d %v", n, err)
	}
	if n, _ := d.st.OutboxLen(ctx); n != 0 {
		t.Fatalf("outbox after a replayed batch: %d", n)
	}
	if len(*ids) != 1 {
		t.Fatalf("requests: %d", len(*ids))
	}
}

// TestInvalidBatchDoesNotBlockQueue: a batch the master refuses as invalid (400) is dropped; the next batch goes out.
func TestInvalidBatchDoesNotBlockQueue(t *testing.T) {
	d, ids := pushDaemon(t, http.StatusBadRequest, http.StatusOK)
	ctx := context.Background()
	for i := byte(1); i <= 3; i++ {
		if _, err := d.st.Enqueue(ctx, sig(i), 1, 100); err != nil {
			t.Fatal(err)
		}
	}
	d.cfg.BatchMax = 2
	if _, err := d.pushOnce(ctx, http.DefaultClient); err != nil {
		t.Fatalf("invalid batch: %v", err)
	}
	if n, _ := d.st.OutboxLen(ctx); n != 1 {
		t.Fatalf("outbox after the invalid batch: %d, want the one not sent yet", n)
	}
	if _, err := d.pushOnce(ctx, http.DefaultClient); err != nil {
		t.Fatalf("next batch: %v", err)
	}
	if n, _ := d.st.OutboxLen(ctx); n != 0 || len(*ids) != 2 || (*ids)[0] == (*ids)[1] {
		t.Fatalf("outbox %d, requests %v", n, *ids)
	}
}

// TestFailedBatchIsRetriedUnderTheSameID: a master error keeps the rows, and the retry uses the same batch ID.
func TestFailedBatchIsRetriedUnderTheSameID(t *testing.T) {
	d, ids := pushDaemon(t, http.StatusInternalServerError, http.StatusOK)
	ctx := context.Background()
	if _, err := d.st.Enqueue(ctx, sig(1), 1, 100); err != nil {
		t.Fatal(err)
	}
	if _, err := d.pushOnce(ctx, http.DefaultClient); err == nil {
		t.Fatal("HTTP 500 accepted")
	}
	if n, _ := d.st.OutboxLen(ctx); n != 1 {
		t.Fatalf("outbox after the failure: %d, want the signal kept", n)
	}
	if _, err := d.pushOnce(ctx, http.DefaultClient); err != nil {
		t.Fatalf("retry: %v", err)
	}
	if len(*ids) != 2 || (*ids)[0] != (*ids)[1] {
		t.Fatalf("batch IDs %v, want the same one twice", *ids)
	}
}

// signedPackage returns a scenario package of the given version, signed by kp.
func signedPackage(t *testing.T, kp *sign.KeyPair, version uint64) wire.Signed {
	t.Helper()
	sets, err := scenario.ParseSource([]byte(`
[[scenario]]
name = "ssh"
description = "test"
sources = ["file:/var/log/auth.log"]
patterns = ['^Failed password for (?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = false
protocol = "ssh"
threshold = 2
window_secs = 600
severity = 5
`))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := scenario.Encode(scenario.Set{Version: version, IssuedAtMs: time.Now().UnixMilli(), Scenarios: sets})
	if err != nil {
		t.Fatal(err)
	}
	s, err := kp.Sign(sign.ContextScenarios, json.RawMessage(payload))
	if err != nil {
		t.Fatal(err)
	}
	return s
}

// TestScenarioPackageVerification: a package is accepted only with the pinned master's signature, unchanged, and
// not older than the stored version.
func TestScenarioPackageVerification(t *testing.T) {
	master, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	other, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	tampered := signedPackage(t, master, 3)
	tampered.Payload = append([]byte(nil), tampered.Payload...)
	tampered.Payload[len(tampered.Payload)-2] ^= 1
	cases := map[string]struct {
		pkg     wire.Signed
		floor   uint64
		wantErr bool
	}{
		"valid":         {signedPackage(t, master, 3), 0, false},
		"wrong key":     {signedPackage(t, other, 3), 0, true},
		"tampered":      {tampered, 0, true},
		"older version": {signedPackage(t, master, 3), 5, true},
		"same version":  {signedPackage(t, master, 5), 5, false},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			d := &daemon{cfg: defaultConfig(), st: openTest(t), masterPub: master.Public()}
			if tc.floor > 0 {
				if err := d.st.setPinnedU64(ctx, pinScenarioVersion, tc.floor); err != nil {
					t.Fatal(err)
				}
			}
			_, err := d.verifyPackage(ctx, tc.pkg)
			if (err != nil) != tc.wantErr {
				t.Fatalf("err = %v, want error %v", err, tc.wantErr)
			}
		})
	}
}

// TestLocalScenarioPackageWinsOverStream: with a configured package, the master's package is not stored.
func TestLocalScenarioPackageWinsOverStream(t *testing.T) {
	master, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{cfg: defaultConfig(), st: openTest(t), masterPub: master.Public(), root: context.Background()}
	d.cfg.StateDir = t.TempDir()
	d.cfg.ScenarioPackage = filepath.Join(d.cfg.StateDir, "local.pkg")
	pkg := signedPackage(t, master, 2)
	if _, err := d.handleSync(context.Background(), wire.SyncMessage{Scenarios: &pkg}, new(atomic.Bool)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(d.cfg.StateDir, scenarioFile)); err == nil {
		t.Fatal("the master's package was stored although a local one is configured")
	}
}

// TestStartWithoutPackage: with no local package and nothing stored, the daemon starts without scenarios and waits
// for the master; a local file that is not there is an error.
func TestStartWithoutPackage(t *testing.T) {
	master, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	d := &daemon{cfg: defaultConfig(), st: openTest(t), masterPub: master.Public()}
	d.cfg.StateDir = t.TempDir()
	scs, err := d.initialScenarios(context.Background())
	if err != nil || scs != nil {
		t.Fatalf("no package: %v %v", scs, err)
	}
	d.cfg.ScenarioPackage = filepath.Join(d.cfg.StateDir, "missing.pkg")
	if _, err := d.initialScenarios(context.Background()); err == nil {
		t.Fatal("missing local package accepted")
	}
	// A local package is verified like any other.
	pkg := signedPackage(t, master, 1)
	data, err := json.Marshal(pkg)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(d.cfg.ScenarioPackage, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if scs, err := d.initialScenarios(context.Background()); err != nil || len(scs) != 1 {
		t.Fatalf("local package: %d scenarios, %v", len(scs), err)
	}
}
