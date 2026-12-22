package client

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"net"
	"net/http"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// silentListener accepts connections and never answers them, the way a connection looks after a router restart.
func silentListener(t *testing.T, tlsCfg *tls.Config) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				if tlsCfg != nil {
					tc := tls.Server(conn, tlsCfg)
					_ = tc.Handshake() // the handshake is the last thing the peer answers
					conn = tc
				}
				<-make(chan struct{}) // never reads, never writes, never closes
			}()
		}
	}()
	return ln.Addr().String()
}

// TestPostTimesOutOnSilentMaster: a request without an answer ends after session.RequestTimeout.
func TestPostTimesOutOnSilentMaster(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the request timeout")
	}
	t.Parallel()
	addr := silentListener(t, nil)
	cl := &http.Client{Transport: &http.Transport{}}
	done := make(chan error, 1)
	go func() {
		_, err := session.PostJSON(context.Background(), cl, "http://"+addr+wire.PathHeartbeat, wire.Heartbeat{}, nil)
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatal("request to a silent master succeeded")
		}
	case <-time.After(session.RequestTimeout + 15*time.Second):
		t.Fatal("request to a silent master hangs")
	}
}

// TestStreamEndsOnDeadConnection: after the TLS handshake the master stops answering. HTTP/2 pings close the
// connection, so the stream ends and the reconnect can start.
func TestStreamEndsOnDeadConnection(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the HTTP/2 ping timeouts")
	}
	t.Parallel()
	m := newMaster(t, filepath.Join(t.TempDir(), "log"))
	addr := silentListener(t, pki.StrictServerConfig(m.serverCert(t), poolOf(t, m.ca)))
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
	done := make(chan error, 1)
	go func() {
		err := session.StreamLoop(context.Background(), cl, "https://localhost",
			func(context.Context) (uint64, error) { return 0, nil },
			func(context.Context, wire.SyncMessage) (bool, error) { return false, nil })
		done <- err
	}()
	select {
	case err := <-done:
		if err == nil {
			t.Fatalf("stream on a dead connection: %v", err)
		}
	case <-time.After(90 * time.Second):
		t.Fatal("stream on a dead connection hangs")
	}
}
