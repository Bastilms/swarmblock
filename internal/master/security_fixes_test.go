package master

import (
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A source with many silent connections must not hold the handshake slots of the others.
func TestSilentSourceDoesNotBlockOtherSources(t *testing.T) {
	e := newEnv(t)
	inner, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	hl := newHandshakeListener(newLimitedListener(inner), pki.EnrollServerConfig(e.m.server), 16)
	t.Cleanup(func() { _ = hl.Close() })
	go func() {
		for {
			c, err := hl.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	addr := inner.Addr().String()
	for i := 0; i < 32; i++ {
		c, err := net.Dial("tcp", addr)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = c.Close() })
	}
	other := &net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP("127.0.0.2")}, Timeout: time.Second}
	conn, err := other.Dial("tcp", addr)
	if err != nil {
		t.Skipf("no second loopback address: %v", err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	tc := tls.Client(conn, pki.EnrollClientConfig(pki.Fingerprint(e.ca.DER()), "localhost"))
	_ = tc.SetDeadline(time.Now().Add(time.Second))
	if err := tc.Handshake(); err != nil {
		t.Fatalf("other source within a second: %v", err)
	}
}

// Only POST requests get a body read deadline; the long-lived GET stream must not.
func TestBodyDeadlineIsSetPerPost(t *testing.T) {
	h := bodyDeadline(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	for _, method := range []string{http.MethodPost, http.MethodGet} {
		w := &readDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
		h.ServeHTTP(w, httptest.NewRequest(method, "/", nil))
		set := !w.read.IsZero()
		if want := method == http.MethodPost; set != want {
			t.Errorf("%s: read deadline set %v, want %v", method, set, want)
		}
		if set && time.Until(w.read) > bodyReadTimeout {
			t.Errorf("%s: deadline %v too far away", method, time.Until(w.read))
		}
	}
}

type readDeadlineWriter struct {
	*httptest.ResponseRecorder
	read time.Time
}

func (w *readDeadlineWriter) SetReadDeadline(t time.Time) error {
	w.read = t
	return nil
}

// The write deadline of a stream line must be cleared after the line, so an idle stream is not reset by it.
func TestStreamWriteDeadlineIsClearedAfterLine(t *testing.T) {
	w := &writeDeadlineWriter{ResponseRecorder: httptest.NewRecorder()}
	if err := writeRaw(w, http.NewResponseController(w), []byte("{}\n")); err != nil {
		t.Fatal(err)
	}
	if len(w.deadlines) != 2 || w.deadlines[0].IsZero() || !w.deadlines[1].IsZero() {
		t.Errorf("write deadlines %v, want one set before the write and one cleared after it", w.deadlines)
	}
}

type writeDeadlineWriter struct {
	*httptest.ResponseRecorder
	deadlines []time.Time
}

func (w *writeDeadlineWriter) SetWriteDeadline(t time.Time) error {
	w.deadlines = append(w.deadlines, t)
	return nil
}

// Signal IDs of one client are capped; the refused ones are counted as their own reason and as abuse input.
func TestSignalIDsAreCappedPerClient(t *testing.T) {
	e := newEnv(t)
	e.m.cfg.DedupCapacity = 3
	z, err := e.m.zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	c := caller{zone: "z1", id: "c1", client: store.Client{Trust: 0.5}, addr: netip.MustParseAddr("192.0.2.1")}
	now := e.m.Now()
	var ok []validSignal
	for i := 0; i < 5; i++ {
		id := make([]byte, 16)
		id[0] = byte(i + 1)
		ok = append(ok, validSignal{addr: netip.MustParseAddr("198.51.100.1"), sig: wire.Signal{
			ID: hex.EncodeToString(id), IP: netip.MustParseAddr("198.51.100.1"), Scenario: "ssh", ObservedAtMs: now}})
	}
	_, res, err := e.m.score(z, c, ok, 1, now, &batchTally{})
	if err != nil {
		t.Fatal(err)
	}
	if res.capped != 2 || res.accepted != 3 || len(z.seen["c1"]) != 3 {
		t.Errorf("capped %d, accepted %d, remembered %d; want 2, 3, 3", res.capped, res.accepted, len(z.seen["c1"]))
	}
}

// The prune job drops replay records, reporter markers and observations that are outside their retention.
func TestPruneZonesDropsExpiredState(t *testing.T) {
	e := newEnv(t)
	z, err := e.m.zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	c := caller{zone: "z1", id: "c1", client: store.Client{Trust: 0.5}, addr: netip.MustParseAddr("192.0.2.1")}
	now := e.m.Now()
	ok := []validSignal{{addr: netip.MustParseAddr("198.51.100.1"), sig: wire.Signal{
		ID: hex.EncodeToString(make([]byte, 16)), IP: netip.MustParseAddr("198.51.100.1"), Scenario: "ssh",
		ObservedAtMs: now}}}
	if _, _, err := e.m.score(z, c, ok, 1, now, &batchTally{}); err != nil {
		t.Fatal(err)
	}
	if len(z.seen) == 0 || len(z.reporters) == 0 {
		t.Fatalf("setup: seen %d, reporters %d", len(z.seen), len(z.reporters))
	}
	e.m.pruneZones(now + (2 * time.Hour).Milliseconds())
	ev := z.board.Evaluate(netip.MustParsePrefix("198.51.100.1/32"), now/1000+7200, 1)
	if len(z.seen) != 0 || len(z.reporters) != 0 || ev.Distinct != 0 {
		t.Errorf("after prune: seen %d, reporters %d, observed clients %d", len(z.seen), len(z.reporters), ev.Distinct)
	}
}

// A zone may not take a name that means something as scope or audit target.
func TestReservedZoneNamesAreRefused(t *testing.T) {
	e := newEnv(t)
	for _, name := range []string{"global", "master"} {
		err := e.m.CreateZone(e.ctx, admin(), name, testPolicy(t))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("zone %q: err %v, want ErrInvalid", name, err)
		}
	}
}

// Active allow decisions protect: a manual block over them is cut around them.
func TestManualBlockIsCutAroundManualAllow(t *testing.T) {
	e := newEnv(t)
	if err := e.m.ManualAllow(e.ctx, operator(), "z1", netip.MustParsePrefix("185.10.20.0/25"), "trusted office", time.Hour); err != nil {
		t.Fatal(err)
	}
	parts, err := e.m.ManualBlock(e.ctx, operator(), "z1", netip.MustParsePrefix("185.10.20.0/24"), "scan", time.Hour, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(parts) != 1 || parts[0] != netip.MustParsePrefix("185.10.20.128/25") {
		t.Errorf("parts %v, want [185.10.20.128/25]", parts)
	}
}

// The admin listener's classical TLS connections are one series of the external metric.
func TestClassicalAdminConnectionsAreExported(t *testing.T) {
	e := newEnv(t)
	e.m.Metrics().CountClassical("admin")
	var b strings.Builder
	if _, err := e.m.Metrics().WriteTo(&b); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), `swarmblock_external_classical_tls_total{path="admin"} 1`) {
		t.Errorf("metrics lack the admin series:\n%s", b.String())
	}
}

// The server certificate carries IP literals as IP addresses, not as DNS names.
func TestServerCertificateSplitsIPNames(t *testing.T) {
	e := newEnv(t)
	e.m.cfg.ServerNames = []string{"localhost", "127.0.0.1", "::1"}
	if err := e.m.IssueServerCert(); err != nil {
		t.Fatal(err)
	}
	cert, err := e.m.server.GetCertificate(nil)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != "localhost" || len(leaf.IPAddresses) != 2 {
		t.Errorf("DNS names %v, IP addresses %v", leaf.DNSNames, leaf.IPAddresses)
	}
}

// The admin keys of the reference are read from master.toml and unknown keys are still refused.
func TestAdminKeysAreConfigurable(t *testing.T) {
	dir := t.TempDir()
	base := "master_id = \"m1\"\ndata_dir = \"/var/lib/swarmblock\"\n"
	write := func(extra string) string {
		p := filepath.Join(dir, "master.toml")
		if err := os.WriteFile(p, []byte(base+extra), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cfg, err := LoadConfig(write("admin_allowed_networks = [\"10.0.0.0/8\"]\nadmin_trusted_proxies = [\"10.0.0.1/32\"]\n" +
		"admin_allowed_sources = [\"10.0.0.0/8\"]\nadmin_panel_dir = \"/usr/share/swarmblock/panel\"\n" +
		"admin_cert_file = \"/c.pem\"\nadmin_key_file = \"/k.pem\"\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AdminAllowedNetworks) != 1 || len(cfg.AdminTrustedProxies) != 1 || cfg.AdminPanelDir == "" {
		t.Errorf("admin keys not read: %+v", cfg)
	}
	if _, err := LoadConfig(write("admin_cert_file = \"/c.pem\"\n")); err == nil {
		t.Error("a certificate without its key must be refused")
	}
	if _, err := LoadConfig(write("admin_unknown = true\n")); err == nil {
		t.Error("unknown keys must still be refused")
	}
}

// A running request of a client with an expired certificate is not authenticated, even without a new wake-up.
func TestAuthenticateRefusesExpiredCertificate(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	leaf, err := x509.ParseCertificate(c.cert)
	if err != nil {
		t.Fatal(err)
	}
	r := httptest.NewRequest(http.MethodGet, wire.PathStream, nil)
	r.RemoteAddr = "192.0.2.7:1234"
	// The TLS stack verified the chain at the handshake; the test stands in for it.
	r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf},
		VerifiedChains: [][]*x509.Certificate{{leaf}}}
	if _, err := e.m.authenticate(e.ctx, r, store.KindClient); err != nil {
		t.Fatalf("valid certificate: %v", err)
	}
	e.clock.Add(leaf.NotAfter.Sub(time.UnixMilli(e.m.Now())) + 10*time.Second)
	if _, err := e.m.authenticate(e.ctx, r, store.KindClient); !errors.Is(err, errUnauthenticated) {
		t.Errorf("expired certificate: err %v, want errUnauthenticated", err)
	}
}
