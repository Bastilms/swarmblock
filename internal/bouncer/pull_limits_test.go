package bouncer

import (
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// The connection limit per source is enforced before the handshake: the surplus connection is closed while the
// first one still holds its slot, and a new one is accepted once the slot is free.
func TestConnLimiterRefusesSurplusConnectionsPerSource(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	lim := newConnLimiter(l, 1, nil)
	accepted := make(chan net.Conn, 4)
	go func() {
		for {
			c, err := lim.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	dial := func() net.Conn {
		c, err := net.Dial("tcp", l.Addr().String())
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	first := dial()
	defer first.Close()
	slot := <-accepted

	surplus := dial()
	defer surplus.Close()
	_ = surplus.SetReadDeadline(time.Now().Add(5 * time.Second))
	if _, err := surplus.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("surplus connection not closed: %v", err)
	}

	_ = slot.Close()
	third := dial()
	defer third.Close()
	select {
	case <-accepted:
	case <-time.After(5 * time.Second):
		t.Fatal("connection not accepted after the slot was freed")
	}
}

// A client that sends its headers slowly is cut off after the header timeout (ADR-0028 limits of own listeners).
func TestPullEndpointCutsOffSlowHeaders(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the header timeout")
	}
	cert, pool := pullTestCert(t)
	addr := freeAddr(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
	go func() { _ = serveTLS(ctx, addr, pki.PullServerConfig(cert), 10, nil, h) }()
	waitListening(t, addr)

	conn, err := tls.Dial("tcp", addr, &tls.Config{RootCAs: pool, CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
		MinVersion: tls.VersionTLS13, ServerName: "127.0.0.1"})
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nX-Slow: ")); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	_ = conn.SetReadDeadline(time.Now().Add(headerTimeout + 10*time.Second))
	if _, err := conn.Read(make([]byte, 1)); err == nil {
		t.Fatal("server answered an unfinished request")
	}
	if elapsed := time.Since(start); elapsed > headerTimeout+5*time.Second {
		t.Fatalf("slow headers cut off after %v, want about %v", elapsed, headerTimeout)
	}
}

// Connections from outside the allowed networks are closed before the handshake; allowed ones get through.
func TestListenerClosesConnectionsFromOtherNetworks(t *testing.T) {
	cert, _ := pullTestCert(t)
	for _, tc := range []struct {
		name    string
		allowed string
		closed  bool
	}{
		{"other network", "192.0.2.0/24", true},
		{"loopback allowed", "127.0.0.0/8", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := freeAddr(t)
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusOK) })
			go func() {
				_ = serveTLS(ctx, addr, pki.PullServerConfig(cert), 10, []netip.Prefix{netip.MustParsePrefix(tc.allowed)}, h)
			}()
			waitListening(t, addr)
			c, err := net.Dial("tcp", addr)
			if err != nil {
				t.Fatal(err)
			}
			defer c.Close()
			_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
			_, err = c.Read(make([]byte, 1))
			gotClosed := err == io.EOF
			if gotClosed != tc.closed {
				t.Fatalf("closed = %v (%v), want %v", gotClosed, err, tc.closed)
			}
		})
	}
}
