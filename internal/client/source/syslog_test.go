package source

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestParseSyslog(t *testing.T) {
	for _, tc := range []struct{ in, app, msg string }{
		{"<34>1 2003-10-11T22:14:15.003Z host sshd 123 ID47 - Failed password", "sshd", "Failed password"},
		{"<34>1 - host sshd - - - hi", "sshd", "hi"},
		{`<34>1 2003-10-11T22:14:15Z host app 1 m [x@1 k="a\]b\"c"] msg here`, "app", "msg here"},
		{"<34>1 2003-10-11T22:14:15Z host bad/app 1 m - text", "", "text"},
		{"<34>Oct 11 22:14:15 myhost sshd[42]: Failed password for x", "sshd", "Failed password for x"},
		{"warning: unknown[203.0.113.9]: SASL LOGIN failed", "warning", "unknown[203.0.113.9]: SASL LOGIN failed"},
		{"plain message without tag", "", "plain message without tag"},
	} {
		app, msg, ok := parseSyslog([]byte(tc.in))
		if !ok || app != tc.app || msg != tc.msg {
			t.Errorf("%q: got app=%q msg=%q ok=%v, want app=%q msg=%q", tc.in, app, msg, ok, tc.app, tc.msg)
		}
	}
	if _, _, ok := parseSyslog([]byte{0xff, 0xfe}); ok {
		t.Error("invalid UTF-8 accepted")
	}
}

func TestSyslogStructuredDataMustBeComplete(t *testing.T) {
	// Unterminated structured data is not RFC 5424; it must not yield the application name.
	app, _, _ := parseSyslog([]byte(`<34>1 2003-10-11T22:14:15Z h app 1 m [x@1 k="unterminated`))
	if app == "app" {
		t.Error("broken structured data parsed as RFC 5424")
	}
}

func TestReadSyslogFrame(t *testing.T) {
	br := bufio.NewReader(strings.NewReader("5 hello" + "x\n" + "0 \n"))
	if kind, msg, _ := readSyslogFrame(br, 16); kind != frameMessage || string(msg) != "hello" {
		t.Fatalf("octet count: %v %q", kind, msg)
	}
	if kind, msg, _ := readSyslogFrame(br, 16); kind != frameMessage || string(msg) != "x" {
		t.Fatalf("LF framing: %v %q", kind, msg)
	}
	if kind, _, _ := readSyslogFrame(br, 16); kind != frameViolation {
		t.Fatalf("zero length: %v", kind)
	}
}

// testCert returns a self-signed certificate for 127.0.0.1 (external path: ECDSA is allowed here).
func testCert(t *testing.T) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "syslog-test"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

// startSyslog runs a receiver on 127.0.0.1 and returns its address and output.
func startSyslog(t *testing.T, cfg SyslogConfig) (*Syslog, string, <-chan Line) {
	t.Helper()
	s, err := NewSyslog(cfg)
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	out := make(chan Line, 16)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		_ = s.Run(ctx, ln, out)
		close(done)
	}()
	t.Cleanup(func() {
		cancel()
		<-done
	})
	return s, ln.Addr().String(), out
}

func recvLine(t *testing.T, out <-chan Line) Line {
	t.Helper()
	select {
	case l := <-out:
		return l
	case <-time.After(5 * time.Second):
		t.Fatal("no line received")
	}
	return Line{}
}

const syslogMsg = "<34>1 2003-10-11T22:14:15Z host sshd 1 - - Failed password\n"

func TestSyslogPlaintextFraming(t *testing.T) {
	allowed := []netip.Addr{netip.MustParseAddr("127.0.0.1")}
	_, addr, out := startSyslog(t, SyslogConfig{Allowed: allowed})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(syslogMsg)); err != nil {
		t.Fatal(err)
	}
	l := recvLine(t, out)
	if l.SourceID != "syslog:sshd" || l.Text != "Failed password" || l.Trust != SyslogPlain {
		t.Errorf("got %+v", l)
	}
}

func TestSyslogRejectsUnlistedSender(t *testing.T) {
	_, addr, out := startSyslog(t, SyslogConfig{Allowed: []netip.Addr{netip.MustParseAddr("192.0.2.1")}})
	c, err := net.Dial("tcp", addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_, _ = c.Write([]byte(syslogMsg))
	select {
	case l := <-out:
		t.Fatalf("line from unlisted sender: %+v", l)
	case <-time.After(300 * time.Millisecond):
	}
}

// pqTest runs a TLS receiver with the given setting and dials it with the given curve preference.
func pqTest(t *testing.T, pqOnly bool, clientCurves []tls.CurveID) (accepted bool, classical uint64) {
	t.Helper()
	srv := &tls.Config{Certificates: []tls.Certificate{testCert(t)}}
	s, addr, out := startSyslog(t, SyslogConfig{
		Allowed: []netip.Addr{netip.MustParseAddr("127.0.0.1")},
		TLS:     srv,
		PQOnly:  pqOnly,
	})
	client := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		ServerName:       "127.0.0.1",
		RootCAs:          certPool(t, srv.Certificates[0]),
		CurvePreferences: clientCurves,
	}
	c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr, client)
	if err != nil {
		return false, s.Classical.Load()
	}
	defer c.Close()
	if _, err := c.Write([]byte(syslogMsg)); err != nil {
		return false, s.Classical.Load()
	}
	select {
	case <-out:
		return true, s.Classical.Load()
	case <-time.After(5 * time.Second):
		return false, s.Classical.Load()
	}
}

func certPool(t *testing.T, c tls.Certificate) *x509.CertPool {
	t.Helper()
	leaf, err := x509.ParseCertificate(c.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	p := x509.NewCertPool()
	p.AddCert(leaf)
	return p
}

func TestSyslogTLSClassicalPeerAcceptedAndCounted(t *testing.T) {
	ok, n := pqTest(t, false, []tls.CurveID{tls.X25519})
	if !ok || n != 1 {
		t.Fatalf("classical peer by default: accepted=%v counted=%d, want true 1", ok, n)
	}
}

func TestSyslogTLSPostQuantumPeerNotCounted(t *testing.T) {
	ok, n := pqTest(t, false, []tls.CurveID{tls.X25519MLKEM768})
	if !ok || n != 0 {
		t.Fatalf("post-quantum peer: accepted=%v counted=%d, want true 0", ok, n)
	}
}

func TestSyslogPQOnlyRefusesClassicalPeer(t *testing.T) {
	ok, _ := pqTest(t, true, []tls.CurveID{tls.X25519})
	if ok {
		t.Fatal("classical peer accepted with pq_only")
	}
	ok, _ = pqTest(t, true, []tls.CurveID{tls.X25519MLKEM768})
	if !ok {
		t.Fatal("post-quantum peer refused with pq_only")
	}
}
