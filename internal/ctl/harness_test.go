package ctl

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// testToken is a token in the format of the master; it must never show up in output or errors.
const testToken = "swbt1.000000000000000000000001.c2VjcmV0LXRva2Vu"

// isolate gives a test its own home (no real configuration file) and the token from the environment.
func isolate(t *testing.T) {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv(tokenEnv, testToken)
}

// cli runs swarmblockctl and returns the exit code, stdout and stderr.
func cli(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	var out, errw bytes.Buffer
	code := Main(context.Background(), args, strings.NewReader(stdin), &out, &errw)
	if strings.Contains(out.String()+errw.String(), testToken) {
		t.Fatal("the token appeared in the output")
	}
	return code, out.String(), errw.String()
}

// adminPEM issues an ordinary ECDSA server certificate for the names and addresses, signed by a new test CA.
// It returns the certificate, its key and the CA certificate, PEM encoded.
func adminPEM(t *testing.T, names []string, ips []net.IP) (certPEM, keyPEM, caPEM []byte) {
	t.Helper()
	newKey := func() *ecdsa.PrivateKey {
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		return k
	}
	now := time.Now()
	caKey := newKey()
	caTpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test admin CA"},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, caTpl, caTpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	key := newKey()
	leafTpl := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), DNSNames: names, IPAddresses: ips,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTpl, caCert, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})
}

// seen is one request received by the fake API.
type seen struct {
	method, uri, auth, ctype, body string
}

// fakeAPI records requests and answers with a fixed status and body.
type fakeAPI struct {
	srv   *httptest.Server
	ca    string // CA file that signs the server certificate, for --ca
	reqs  []seen
	code  int
	reply string
	// replyFor, if set, gives the reply of a request by its URI (paging, several endpoints).
	replyFor func(uri string) string
}

// newFakeAPI starts the fake API for localhost and 127.0.0.1 with a certificate of a test CA.
func newFakeAPI(t *testing.T) *fakeAPI {
	t.Helper()
	certPEM, keyPEM, caPEM := adminPEM(t, []string{"localhost"}, []net.IP{net.IPv4(127, 0, 0, 1)})
	f := startFakeAPI(t, certPEM, keyPEM, nil)
	f.ca = fixture(t, "ca.pem", string(caPEM), 0o600)
	return f
}

// startFakeAPI serves the fake API over TLS with the given certificate; tweak changes the TLS configuration.
func startFakeAPI(t *testing.T, certPEM, keyPEM []byte, tweak func(*tls.Config)) *fakeAPI {
	t.Helper()
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeAPI{code: http.StatusOK, reply: "{}"}
	f.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
		f.reqs = append(f.reqs, seen{r.Method, r.URL.RequestURI(), r.Header.Get("Authorization"),
			r.Header.Get("Content-Type"), string(body)})
		reply := f.reply
		if f.replyFor != nil {
			reply = f.replyFor(r.URL.RequestURI())
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(f.code)
		_, _ = io.WriteString(w, reply)
	}))
	cfg := &tls.Config{Certificates: []tls.Certificate{pair}}
	if tweak != nil {
		tweak(cfg)
	}
	f.srv.TLS = cfg
	f.srv.StartTLS()
	t.Cleanup(f.srv.Close)
	return f
}

// noRequest checks that a refused server received nothing, so the token was not sent.
func noRequest(t *testing.T, f *fakeAPI) {
	t.Helper()
	if len(f.reqs) != 0 {
		t.Fatalf("%d request(s) reached a refused server", len(f.reqs))
	}
}

// run runs the command against the fake API, with the URL in front of the arguments.
func (f *fakeAPI) run(t *testing.T, stdin string, args ...string) (int, string, string) {
	t.Helper()
	return cli(t, stdin, append([]string{"--url", f.srv.URL, "--ca", f.ca}, args...)...)
}

// last returns the last request; the test fails if none was made.
func (f *fakeAPI) last(t *testing.T) seen {
	t.Helper()
	if len(f.reqs) == 0 {
		t.Fatal("no request reached the API")
	}
	return f.reqs[len(f.reqs)-1]
}

// wantRequest checks method, path and the headers every call carries.
func (f *fakeAPI) wantRequest(t *testing.T, method, uri string) seen {
	t.Helper()
	r := f.last(t)
	if r.method != method || r.uri != uri {
		t.Fatalf("request %s %s, want %s %s", r.method, r.uri, method, uri)
	}
	if r.auth != "Bearer "+testToken {
		t.Fatalf("authorization header %q", r.auth)
	}
	if r.body != "" && r.ctype != "application/json" {
		t.Fatalf("content type %q for a body", r.ctype)
	}
	return r
}
