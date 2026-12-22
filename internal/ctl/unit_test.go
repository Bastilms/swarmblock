package ctl

import (
	"bufio"
	"context"
	"crypto/x509"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

func TestFormatsTime(t *testing.T) {
	cases := map[int64]string{
		0:                 "1970-01-01 00:00:00",
		1_700_000_000_000: "2023-11-14 22:13:20",
		951_782_400_000:   "2000-02-29 00:00:00",
	}
	for ms, want := range cases {
		if got := fmtMs(ms); got != want {
			t.Errorf("fmtMs(%d) = %q, want %q", ms, got, want)
		}
	}
}

func TestAlignsColumns(t *testing.T) {
	var b strings.Builder
	err := writeTable(&b, []string{"A", "BB"}, [][]string{{"xxx", "1"}, {"y", "22"}})
	if err != nil {
		t.Fatal(err)
	}
	if want := "A    BB\nxxx  1\ny    22\n"; b.String() != want {
		t.Fatalf("got %q, want %q", b.String(), want)
	}
}

func TestServerTextCannotBreakTheTerminal(t *testing.T) {
	if got := safe("a\x1b[31mb\tc\n"); strings.ContainsAny(got, "\x1b\t\n") {
		t.Fatalf("control characters left: %q", got)
	}
}

func TestDurations(t *testing.T) {
	ok := map[string]time.Duration{"90s": 90 * time.Second, "2h": 2 * time.Hour, "7d": 7 * 24 * time.Hour, "15m": 15 * time.Minute}
	for in, want := range ok {
		if got, err := parseDuration(in); err != nil || got != want {
			t.Errorf("parseDuration(%q) = %v, %v; want %v", in, got, err, want)
		}
	}
	for _, bad := range []string{"5", "5w", "", "h", "99999999999999999d"} {
		if _, err := parseDuration(bad); err == nil {
			t.Errorf("parseDuration(%q) accepted", bad)
		}
	}
}

func TestStartTrustParserAcceptsOnlyFiniteNumbers(t *testing.T) {
	if v, err := parseStartTrust(" 0.25 "); err != nil || v != 0.25 {
		t.Fatalf("0.25: %v, %v", v, err)
	}
	for _, bad := range []string{"0", "-1", "NaN", "infinity", "x", ""} {
		if _, err := parseStartTrust(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestClientAddressIsCanonical(t *testing.T) {
	if got, err := parseClientAddress(" 2001:DB8::0:1 "); err != nil || got != "2001:db8::1" {
		t.Fatalf("canonical form: %q, %v", got, err)
	}
	if got, err := parseClientAddress("203.0.113.7"); err != nil || got != "203.0.113.7" {
		t.Fatalf("IPv4: %q, %v", got, err)
	}
	for _, bad := range []string{"", "203.0.113", "203.0.113.7/32", "example.test", "1.2.3.4:80", "fe80::1%eth0"} {
		if _, err := parseClientAddress(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestUserNamesFollowTheMasterRule(t *testing.T) {
	for _, ok := range []string{"a", "alice.b_c-1", strings.Repeat("a", 64)} {
		if !validUserName(ok) {
			t.Errorf("refused %q", ok)
		}
	}
	for _, bad := range []string{"", "Alice", "a b", "a/b", "a?b", "a%2fb", "../x", ".", "..", strings.Repeat("a", 65)} {
		if validUserName(bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestKnownServiceNames(t *testing.T) {
	if !validKnownName("cloudflare-1") || validKnownName("Cloud") || validKnownName("a/b") || validKnownName("") {
		t.Fatal("known service name rule")
	}
}

func TestFirstLineStripsLineEndings(t *testing.T) {
	for in, want := range map[string]string{"secret\n": "secret", "secret\r\nmore": "secret", "secret": "secret", "": ""} {
		if got := firstLine(in); got != want {
			t.Errorf("firstLine(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestPasswordFilesMustBePrivate(t *testing.T) {
	isolate(t)
	dir := t.TempDir()
	path := filepath.Join(dir, "pw")
	if err := os.WriteFile(path, []byte("correct horse battery\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	e := &env{}
	for _, mode := range []os.FileMode{0o600, 0o400, 0o640, 0o644, 0o660} {
		if err := os.Chmod(path, mode); err != nil {
			t.Fatal(err)
		}
		got, err := e.readSecret(path)
		if ok := mode&0o077 == 0; ok != (err == nil) {
			t.Errorf("mode %o: err %v", mode, err)
		}
		if err == nil && got != "correct horse battery" {
			t.Errorf("mode %o: got %q", mode, got)
		}
	}
}

func TestAnOversizedIdentityIsRejectedFromStdinAndFromAFile(t *testing.T) {
	max := strings.Repeat("a", maxIdentityBytes)
	e := &env{in: newReader(max)}
	if got, err := e.readIdentity("-"); err != nil || len(got) != maxIdentityBytes {
		t.Fatalf("stdin at the limit: %v", err)
	}
	e = &env{in: newReader(max + "a")}
	if _, err := e.readIdentity("-"); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Fatalf("stdin over the limit: %v", err)
	}
	path := filepath.Join(t.TempDir(), "id")
	if err := os.WriteFile(path, []byte(max+"a"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := e.readIdentity(path); err == nil {
		t.Fatal("file over the limit accepted")
	}
}

func TestPemAndDerAreAccepted(t *testing.T) {
	ca, err := pki.NewCA("m1")
	if err != nil {
		t.Fatal(err)
	}
	der := ca.DER()
	dir := t.TempDir()
	pemPath := filepath.Join(dir, "ca.pem")
	derPath := filepath.Join(dir, "ca.der")
	if err := os.WriteFile(pemPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(derPath, der, 0o600); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{pemPath, derPath} {
		if _, err := loadCA(p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	junk := filepath.Join(dir, "junk")
	if err := os.WriteFile(junk, []byte("not a certificate"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadCA(junk); err == nil {
		t.Error("junk accepted")
	}
	if _, err := x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
}

func TestConfigRejectsUnknownKeys(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ctl.toml")
	if err := os.WriteFile(path, []byte("url = \"https://x\"\nbogus = 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadFileConfig(path); err == nil {
		t.Fatal("unknown key accepted")
	}
	if err := os.WriteFile(path, []byte("url = \"https://x\"\nca = \"/a\"\ntoken_file = \"/t\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	fc, err := loadFileConfig(path)
	if err != nil || fc.URL != "https://x" || fc.CA != "/a" || fc.TokenFile != "/t" {
		t.Fatalf("config: %+v, %v", fc, err)
	}
	if _, err := loadFileConfig(filepath.Join(dir, "missing.toml")); err == nil {
		t.Fatal("missing explicit configuration accepted")
	}
}

func TestOnlyLoopbackMayUseHTTP(t *testing.T) {
	for _, u := range []string{
		"http://192.0.2.1:8080", "http://10.0.0.1:8080", "http://[2001:db8::1]:8080", "http://m.example:8080",
		"http://localhost.example:8080", "http://x", "ftp://127.0.0.1:21", "https://m.example:8443/x?y=1",
	} {
		if _, err := newAPIClient(u, nil, "t"); err == nil {
			t.Errorf("%s accepted", u)
		}
	}
	for _, u := range []string{"http://127.0.0.1:8080", "http://127.5.6.7:8080", "http://[::1]:8080", "http://localhost:8080",
		"https://m.example:8443"} {
		if _, err := newAPIClient(u, nil, "t"); err != nil {
			t.Errorf("%s refused: %v", u, err)
		}
	}
}

// A name that resolves to a non-loopback address is refused in the dialer, before any connection is made.
func TestLocalhostResolvingElsewhereIsRefused(t *testing.T) {
	ctx := context.Background()
	for name, ips := range map[string][]string{
		"elsewhere":  {"192.0.2.7"},
		"mixed":      {"127.0.0.1", "192.0.2.7"},
		"no address": {},
	} {
		lookup := func(context.Context, string) ([]net.IPAddr, error) {
			var out []net.IPAddr
			for _, s := range ips {
				out = append(out, net.IPAddr{IP: net.ParseIP(s)})
			}
			return out, nil
		}
		if _, err := dialLoopback(lookup)(ctx, "tcp", "localhost:8080"); err == nil {
			t.Errorf("%s: localhost dialled", name)
		}
	}
}

func TestApiErrorsNeverEchoTheToken(t *testing.T) {
	err := apiError(409, []byte("{\"error\":\"conflict\",\"message\":\"a\\u001b[2Jb\",\"protected\":[\"10.0.0.0/8\"]}"))
	if want := `409 conflict: a\u001b[2Jb (protected: 10.0.0.0/8)`; err.Error() != want {
		t.Fatalf("message %q, want %q", err.Error(), want)
	}
	if err := apiError(401, nil); !strings.Contains(err.Error(), "401") {
		t.Fatalf("401: %v", err)
	}
}

func TestTokenFileIsPrivateAndNeverShownInErrors(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "token")
	if err := os.WriteFile(path, []byte(testToken+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", dir)
	t.Setenv(tokenEnv, "")
	code, _, errw := cli(t, "", "--url", "https://127.0.0.1:1", "--token-file", path, "zone", "list")
	if code != ExitError || !strings.Contains(errw, "token file") {
		t.Fatalf("code %d, stderr %q", code, errw)
	}
	if strings.Contains(errw, testToken) {
		t.Fatal("token in error")
	}
}

func newReader(s string) *bufio.Reader { return bufio.NewReader(strings.NewReader(s)) }

func TestStdinLinesAreBounded(t *testing.T) {
	e := &env{in: newReader(strings.Repeat("a", 20) + "\n")}
	if _, err := e.readLine(10); err == nil {
		t.Fatal("line over the limit accepted")
	}
	e = &env{in: newReader(strings.Repeat("a", 5000) + "\n")}
	if got, err := e.readLine(10000); err != nil || len(got) != 5001 {
		t.Fatalf("line longer than the reader buffer: %d, %v", len(got), err)
	}
	e = &env{in: newReader("abc")}
	if got, err := e.readLine(10); err != nil || got != "abc" {
		t.Fatalf("last line without newline: %q, %v", got, err)
	}
	e = &env{in: newReader("")}
	if _, err := e.readLine(10); err == nil {
		t.Fatal("empty stdin accepted")
	}
}
