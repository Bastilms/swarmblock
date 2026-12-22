package session

import (
	"context"
	"crypto/mldsa"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// memPins keeps the pinned values in memory.
type memPins map[string][]byte

func (m memPins) Pinned(_ context.Context, name string) ([]byte, bool, error) {
	v, ok := m[name]
	return v, ok, nil
}

func (m memPins) SetPinned(_ context.Context, name string, v []byte) error {
	m[name] = v
	return nil
}

// An expired certificate still loads, so the caller can report it, and Keep does not contact the master with it:
// no heartbeat is sent, and Keep returns when its context ends.
func TestExpiredCertificateLoadsButIsNotUsed(t *testing.T) {
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := ca.IssueLeaf(csr, pki.Identity{Master: "m1", Role: pki.RoleClient, Zone: "z1", ID: "c1"}, 500*time.Millisecond)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := installCert(dir, cert); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, keyFile), key.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	masterKey, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	pins := memPins{pinMasterKey: masterKey.Public().Bytes(), pinCA: ca.DER(), pinZone: []byte("z1"), pinClientID: []byte("c1")}
	time.Sleep(time.Second) // past NotAfter

	id, err := Load(context.Background(), dir, pins)
	if err != nil {
		t.Fatalf("expired certificate does not load: %v", err)
	}
	if time.Now().Before(id.Cert.NotAfter) {
		t.Fatal("test certificate has not expired")
	}

	var beats atomic.Int32
	l := Link{Dir: dir, Pins: pins, URL: "https://m1:7443", Addr: "127.0.0.1:1",
		ReconnectMin: time.Millisecond, ReconnectMax: 5 * time.Millisecond,
		Beat: func(context.Context) wire.Heartbeat { beats.Add(1); return wire.Heartbeat{} }}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	if err := l.Keep(ctx); err != nil {
		t.Fatalf("Keep: %v", err)
	}
	if n := beats.Load(); n != 0 {
		t.Fatalf("%d heartbeats with an expired certificate", n)
	}
}
