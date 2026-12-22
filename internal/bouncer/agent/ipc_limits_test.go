//go:build unix

package agent

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// frameOf is a frame whose header announces n bytes; body follows as given.
func frameOf(n uint32, body []byte) []byte {
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], n)
	return append(hdr[:], body...)
}

// A request above the small limit is refused unless it is a forwarded message, judged by its first bytes.
func TestRequestLimitDependsOnTheOperation(t *testing.T) {
	big := uint32(maxSmallRequest + 1024)
	version := append([]byte(`{"op":"version"}`), bytes.Repeat([]byte(" "), int(big)-len(`{"op":"version"}`))...)
	if _, err := readRequest(bytes.NewReader(frameOf(big, version))); err == nil {
		t.Fatal("large version request accepted")
	}
	// The header alone decides: no body is read, so an oversized frame of another kind costs nothing.
	if _, err := readRequest(bytes.NewReader(frameOf(maxFrame+1, nil))); err == nil {
		t.Fatal("frame above the frame limit accepted")
	}
	msg := []byte(`{"op":"message","message":{"snapshot":{"key_id":"` + strings.Repeat("a", int(big)) + `"}}}`)
	req, err := readRequest(bytes.NewReader(frameOf(uint32(len(msg)), msg)))
	if err != nil {
		t.Fatalf("large message refused: %v", err)
	}
	if req.Op != opMessage {
		t.Fatalf("op = %q", req.Op)
	}
	small := []byte(`{"op":"version"}`)
	if req, err := readRequest(bytes.NewReader(frameOf(uint32(len(small)), small))); err != nil || req.Op != opVersion {
		t.Fatalf("small request: %+v, %v", req, err)
	}
}

// Only one connection of the fetch process is served at a time: a second one waits until the first is closed.
func TestLocalConnectionsAreServedOneAtATime(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dir := filepath.Join(t.TempDir(), "sock")
	if err := os.Mkdir(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	socket := filepath.Join(dir, "apply.sock")
	ln, err := listenLocal(socket)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	a := &applier{eng: newTestEngine(t), kick: make(chan struct{}, 1)}
	go func() { _ = a.serveLocal(ctx, ln, uint32(os.Geteuid())) }()

	first, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	second, err := net.Dial("unix", socket)
	if err != nil {
		t.Fatal(err)
	}
	defer second.Close()
	if err := writeFrame(second, request{Op: opVersion}); err != nil {
		t.Fatal(err)
	}
	_ = second.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := second.Read(make([]byte, 1)); err == nil {
		t.Fatal("second connection answered while the first is open")
	}
	_ = first.Close()
	_ = second.SetReadDeadline(time.Now().Add(5 * time.Second))
	var rep reply
	if err := readFrame(second, &rep); err != nil {
		t.Fatalf("second connection after the first closed: %v", err)
	}
}

// The deltas answer may be as long as the bouncer keeps it: a longer body is still read in full.
func TestDeltasAnswerIsReadUpToTheProtocolLimit(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, "[")
		_, _ = io.WriteString(w, strings.Repeat(" ", wire.MaxListBytes+10))
		_, _ = io.WriteString(w, "]")
	}))
	defer srv.Close()
	f := &fetcher{base: srv.URL, cl: srv.Client()}
	var ds []wire.Signed
	if err := f.get(context.Background(), agentproto.PathDeltas+"?from=1", &ds, agentproto.MaxDeltasBody); err != nil {
		t.Fatalf("deltas answer of %d bytes: %v", wire.MaxListBytes+12, err)
	}
}

// The bouncer's CA names the bouncer; a CA of another name is no bouncer.
func TestBouncerIDComesFromTheAgentCA(t *testing.T) {
	cases := map[string]string{"swarmblock-ca-b1": "b1", "other-ca-b1": "", "swarmblock-ca-B1": ""}
	for cn, want := range cases {
		got, err := bouncerIDOf(certWithCN(t, cn))
		if want == "" {
			if err == nil {
				t.Fatalf("CN %q: got %q", cn, got)
			}
			continue
		}
		if err != nil || got != want {
			t.Fatalf("CN %q: got %q, %v", cn, got, err)
		}
	}
}

// certWithCN is a self-signed ML-DSA-65 certificate with the given common name.
func certWithCN(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{SerialNumber: big.NewInt(1),
		Subject: pkix.Name{CommonName: cn}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour)},
		&x509.Certificate{}, key.PublicKey(), key)
	if err != nil {
		t.Fatal(err)
	}
	return der
}
