package portal

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

func TestTrustedProxiesDecideTheClientAddress(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name, peer, xff string
		proxies         []netip.Prefix
		want            string
		bad             bool
	}{
		{"no proxy configured: the header is ignored", "203.0.113.9:1", "198.51.100.7", nil, "203.0.113.9", false},
		{"untrusted peer: the header is ignored", "203.0.113.9:1", "198.51.100.7", trusted, "203.0.113.9", false},
		{"trusted proxy: the client is named", "10.0.0.1:443", "198.51.100.7", trusted, "198.51.100.7", false},
		{"chain through trusted proxies: the first untrusted entry from the right", "10.0.0.1:443",
			"198.51.100.7, 10.0.0.2", trusted, "198.51.100.7", false},
		{"malformed entry behind a trusted proxy is refused", "10.0.0.1:443", "not-an-address", trusted, "", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := &Portal{cfg: Config{TrustedProxies: c.proxies}}
			r := httptest.NewRequest(http.MethodGet, "/", nil)
			r.RemoteAddr = c.peer
			if c.xff != "" {
				r.Header.Set("X-Forwarded-For", c.xff)
			}
			addr, bad := p.clientAddr(r)
			if bad != c.bad || (!bad && addr.String() != c.want) {
				t.Fatalf("clientAddr = %v, bad %v; want %s, bad %v", addr, bad, c.want, c.bad)
			}
		})
	}
}

func TestMalformedForwardedAddressIsRefusedWithSecurityHeaders(t *testing.T) {
	p := &Portal{cfg: Config{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}}}
	r := httptest.NewRequest(http.MethodPost, "/login", nil)
	r.RemoteAddr = "10.0.0.1:443"
	r.Header.Set("X-Forwarded-For", "garbage")
	rec := httptest.NewRecorder()
	p.Handler().ServeHTTP(rec, r)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("status %d, want 400", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" || rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("refusal without the security headers")
	}
}

func TestConnectionsPerAddressAreBoundedAndReleasedOnce(t *testing.T) {
	l := &ipLimit{open: map[string]int{}}
	ip := netip.MustParseAddr("192.0.2.5")
	var releases []func()
	for i := 0; i < maxConnsPerIP; i++ {
		release, ok := l.take(ip)
		if !ok {
			t.Fatalf("connection %d of the address refused", i+1)
		}
		releases = append(releases, release)
	}
	if _, ok := l.take(ip); ok {
		t.Fatal("connection above the bound accepted")
	}
	if _, ok := l.take(netip.MustParseAddr("192.0.2.6")); !ok {
		t.Fatal("another address refused because of the first")
	}
	releases[0]()
	if _, ok := l.take(ip); !ok {
		t.Fatal("slot not released")
	}
	released := 0
	a, b := net.Pipe()
	defer b.Close()
	tc := &trackedConn{Conn: a, release: func() { released++ }}
	_ = tc.Close()
	_ = tc.Close()
	if released != 1 {
		t.Fatalf("slot released %d times, want once", released)
	}
}

// The bound of one client counts the /64 of an IPv6 address: its addresses share the bound.
func TestIPv6ConnectionsAreBoundedPerSixtyFour(t *testing.T) {
	l := &ipLimit{open: map[string]int{}}
	for i := 0; i < maxConnsPerIP; i++ {
		if _, ok := l.take(netip.MustParseAddr(fmt.Sprintf("2001:db8:1:2::%x", i+1))); !ok {
			t.Fatalf("connection %d of the /64 refused", i+1)
		}
	}
	if _, ok := l.take(netip.MustParseAddr("2001:db8:1:2::ffff")); ok {
		t.Fatal("another address of the same /64 is not bounded")
	}
	if _, ok := l.take(netip.MustParseAddr("2001:db8:1:3::1")); !ok {
		t.Fatal("another /64 refused because of the first")
	}
}

// Behind a trusted proxy all clients share the proxy's address: only the total bound applies there, and the
// connections of the proxy count toward it.
func TestTrustedProxyHasOnlyTheTotalBound(t *testing.T) {
	proxy := netip.MustParseAddr("192.0.2.10")
	l := &ipLimit{open: map[string]int{}, proxies: []netip.Prefix{netip.MustParsePrefix("192.0.2.0/24")}}
	for i := 0; i < maxConns; i++ {
		if _, ok := l.take(proxy); !ok {
			t.Fatalf("connection %d of the proxy refused before the total bound", i+1)
		}
	}
	if _, ok := l.take(proxy); ok {
		t.Fatal("connection above the total bound accepted")
	}
	if _, ok := l.take(netip.MustParseAddr("198.51.100.1")); ok {
		t.Fatal("direct client admitted above the total bound")
	}
}

// Without a proxy the total bound holds across all clients.
func TestTotalConnectionBoundAppliesToEveryClient(t *testing.T) {
	l := &ipLimit{open: map[string]int{}}
	for i := 0; i < maxConns; i++ {
		ip := netip.AddrFrom4([4]byte{198, 51, byte(i >> 8), byte(i)})
		if _, ok := l.take(ip); !ok {
			t.Fatalf("client %d refused before the total bound", i+1)
		}
	}
	if _, ok := l.take(netip.MustParseAddr("203.0.113.1")); ok {
		t.Fatal("client above the total bound accepted")
	}
}

// certPair writes a certificate and key of a new server certificate to dir.
func certPair(t *testing.T, ca *pki.CA, dir, name string) (certPath, keyPath string, der []byte) {
	t.Helper()
	der, key, err := ca.IssueServer(pki.Identity{Master: "portal", Role: pki.RoleMaster, Zone: "-", ID: "portal"},
		[]string{"localhost"}, []netip.Addr{netip.MustParseAddr("127.0.0.1")}, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	certPath, keyPath = filepath.Join(dir, name+".crt"), filepath.Join(dir, name+".key")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	return certPath, keyPath, der
}

func TestCertificateReloadWithoutRestartAndAHangingReloadBlocksNothing(t *testing.T) {
	ca, err := pki.NewCA("portal-reload")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	cert1, key1, der1 := certPair(t, ca, dir, "one")
	c, err := LoadCerts(cert1, key1)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := c.GetCertificate(nil); got == nil || string(got.Certificate[0]) != string(der1) {
		t.Fatal("initial certificate not served")
	}
	if c.Reload() {
		t.Fatal("unchanged files reloaded")
	}
	// New files at the same paths: the next reload serves them, no restart.
	_, _, der2 := certPair(t, ca, dir, "two")
	if err := os.Rename(filepath.Join(dir, "two.crt"), cert1); err != nil {
		t.Fatal(err)
	}
	if err := os.Rename(filepath.Join(dir, "two.key"), key1); err != nil {
		t.Fatal(err)
	}
	if !c.Reload() {
		t.Fatal("changed files not reloaded")
	}
	if got, _ := c.GetCertificate(nil); string(got.Certificate[0]) != string(der2) {
		t.Fatal("reloaded certificate not served")
	}
	// A reload that cannot finish (the certificate path is a FIFO nobody writes to) keeps handshakes going.
	if err := os.Remove(cert1); err != nil {
		t.Fatal(err)
	}
	if err := syscall.Mkfifo(cert1, 0o600); err != nil {
		t.Skipf("no FIFO here: %v", err)
	}
	reloaded := make(chan bool, 1)
	go func() { reloaded <- c.Reload() }()
	served := make(chan *tls.Certificate, 1)
	go func() {
		got, _ := c.GetCertificate(nil)
		served <- got
	}()
	select {
	case got := <-served:
		if string(got.Certificate[0]) != string(der2) {
			t.Fatal("certificate changed during a stuck reload")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("handshake blocked by a stuck reload")
	}
	_ = reloaded // the stuck reload may still be waiting on the FIFO; the test does not wait for it
}
