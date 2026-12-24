// Package session is the master connection shared by the client daemon and the remote bouncer: enrollment with a
// token, the stored identity, the mutual TLS client, heartbeat, certificate renewal, reconnects with backoff and
// reading the signed stream from a cursor. What differs between the two is passed in as functions.
package session

import (
	"bufio"
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/http/httptrace"
	"net/netip"
	"path/filepath"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Files of the key material in the keys directory: one ML-DSA-65 key (32-byte seed) and its DER certificate.
const (
	keyFile  = "identity.key"
	certFile = "identity.crt"
)

// Names of the pinned values written at enrollment.
const (
	pinMasterKey = "master_key"
	pinCA        = "ca"
	pinZone      = "zone"
	pinClientID  = "client_id"
)

// RequestTimeout bounds every request except the stream, so that a dead connection cannot hang a loop.
const RequestTimeout = 30 * time.Second

// errRenewed ends a session after a certificate renewal: the next connection uses the new certificate.
var errRenewed = errors.New("certificate renewed")

// Pins stores small values that must survive restarts: the pinned master values and, for the caller, its stream
// cursor. The client keeps them in its state database.
type Pins interface {
	Pinned(ctx context.Context, name string) ([]byte, bool, error)
	SetPinned(ctx context.Context, name string, value []byte) error
}

// Identity is an enrolled client: its key and certificate, the pinned CA and master key, and its place.
type Identity struct {
	Dir     string // directory of the key and certificate
	Key     *mldsa.PrivateKey
	CertDER []byte
	Cert    *x509.Certificate
	CADER   []byte
	Master  *sign.PublicKey
	Zone    string
	ID      string
}

func (id Identity) tlsCert() tls.Certificate {
	return tls.Certificate{Certificate: [][]byte{id.CertDER}, PrivateKey: id.Key, Leaf: id.Cert}
}

func (id Identity) pool() (*x509.CertPool, error) {
	ca, err := x509.ParseCertificate(id.CADER)
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p, nil
}

// Load reads the enrolled client identity from dir. The certificate must match the key, the pinned CA and the identity.
func Load(ctx context.Context, dir string, pins Pins) (Identity, error) {
	return LoadAs(ctx, pki.RoleClient, dir, pins)
}

// LoadAs is Load for the given role: pki.RoleClient or pki.RoleBouncer.
func LoadAs(ctx context.Context, role pki.Role, dir string, pins Pins) (Identity, error) {
	id := Identity{Dir: dir}
	get := func(name string) ([]byte, error) {
		v, ok, err := pins.Pinned(ctx, name)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, errors.New("not enrolled: run `enroll` first")
		}
		return v, nil
	}
	mk, err := get(pinMasterKey)
	if err != nil {
		return id, err
	}
	if id.Master, err = sign.ParsePublicKey(mk); err != nil {
		return id, fmt.Errorf("pinned master key: %w", err)
	}
	if id.CADER, err = get(pinCA); err != nil {
		return id, err
	}
	zone, err := get(pinZone)
	if err != nil {
		return id, err
	}
	cid, err := get(pinClientID)
	if err != nil {
		return id, err
	}
	id.Zone, id.ID = string(zone), string(cid)
	seed, err := fsutil.ReadLimited(filepath.Join(dir, keyFile), 64, fsutil.ForbidSecret)
	if err != nil {
		return id, err
	}
	if id.Key, err = mldsa.NewPrivateKey(mldsa.MLDSA65(), seed); err != nil {
		return id, fmt.Errorf("client key: %w", err)
	}
	if id.CertDER, err = fsutil.ReadLimited(filepath.Join(dir, certFile), 64<<10, fsutil.ForbidSecret); err != nil {
		return id, err
	}
	if id.Cert, err = checkCert(id.CertDER, id.Key.PublicKey(), id.CADER, role, id.Zone, id.ID); err != nil {
		return id, err
	}
	return id, nil
}

// checkCert parses a certificate of the given role and checks key, CA chain and identity. A key of another type
// (a certificate from a foreign issuer) is an error, not a panic.
func checkCert(der []byte, pub *mldsa.PublicKey, caDER []byte, role pki.Role, zone, id string) (*x509.Certificate, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("certificate: %w", err)
	}
	certKey, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || !certKey.Equal(pub) {
		return nil, errors.New("certificate does not match the key")
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	// The chain is checked at issuance: an expired certificate must still load, so that the caller can report it
	// (Link.Keep does not connect with one).
	at := x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}, CurrentTime: cert.NotBefore}
	if _, err := cert.Verify(at); err != nil {
		return nil, fmt.Errorf("client certificate does not chain to the pinned CA: %w", err)
	}
	ident, err := pki.IdentityOf(cert)
	if err != nil || ident.Role != role || ident.Zone != zone || ident.ID != id {
		return nil, errors.New("certificate carries another identity")
	}
	return cert, nil
}

// installCert replaces the certificate file atomically (renewal keeps the key).
func installCert(dir string, der []byte) error {
	return fsutil.WriteAtomic(filepath.Join(dir, certFile), der, 0o600)
}

// Enroll registers a client with the master using a one-time token. It pins the CA and the master key from the
// token and stores the key and certificate in dir. persist, if not nil, gets the master key before the pins are
// set, so a failure leaves the client unenrolled and enrollment can be retried.
func Enroll(ctx context.Context, dir string, pins Pins, tokenText string, persist func(masterKey []byte) error) (zone, id string, err error) {
	return EnrollAs(ctx, pki.RoleClient, dir, pins, tokenText, persist)
}

// EnrollAs is Enroll for the given role: pki.RoleClient or pki.RoleBouncer.
func EnrollAs(ctx context.Context, role pki.Role, dir string, pins Pins, tokenText string,
	persist func(masterKey []byte) error) (zone, id string, err error) {
	tok, err := enrolltoken.Parse(strings.TrimSpace(tokenText))
	if err != nil {
		return "", "", err
	}
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		return "", "", err
	}
	if _, ok, err := pins.Pinned(ctx, pinClientID); err != nil {
		return "", "", err
	} else if ok {
		return "", "", errors.New("already enrolled; remove the state directory to enroll again")
	}

	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return "", "", err
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		return "", "", err
	}
	host, _, err := net.SplitHostPort(tok.Endpoint)
	if err != nil {
		return "", "", fmt.Errorf("token endpoint: %w", err)
	}
	m := &http.Client{Transport: &http.Transport{
		TLSClientConfig:     pki.EnrollClientConfig(tok.CAFingerprint, host),
		ForceAttemptHTTP2:   true,
		DialContext:         dialTo(tok.Endpoint),
		TLSHandshakeTimeout: 20 * time.Second,
		HTTP2:               http2Config(),
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer m.CloseIdleConnections()
	var resp wire.EnrollResponse
	status, err := PostJSON(ctx, m, "https://"+tok.Endpoint+wire.PathEnroll,
		wire.EnrollRequest{Token: strings.TrimSpace(tokenText), CSR: csr}, &resp)
	if err != nil {
		return "", "", fmt.Errorf("enrollment: %w", err)
	}
	if status != http.StatusOK {
		return "", "", fmt.Errorf("enrollment rejected (HTTP %d)", status)
	}

	// The CA is adopted only if its fingerprint matches the token; the master key only if its key ID matches.
	if pki.Fingerprint(resp.CA) != tok.CAFingerprint {
		return "", "", errors.New("enrollment: CA in the answer does not match the token")
	}
	mk, err := sign.ParsePublicKey(resp.MasterKey)
	if err != nil {
		return "", "", fmt.Errorf("enrollment: master key: %w", err)
	}
	if mk.KeyID() != fmt.Sprintf("%x", tok.MasterKeyID) {
		return "", "", errors.New("enrollment: master key does not match the token")
	}
	if _, err := checkCert(resp.Cert, key.PublicKey(), resp.CA, role, tok.Zone, resp.ID); err != nil {
		return "", "", fmt.Errorf("enrollment: %w", err)
	}

	if err := fsutil.WriteAtomic(filepath.Join(dir, keyFile), key.Bytes(), 0o600); err != nil {
		return "", "", err
	}
	if err := installCert(dir, resp.Cert); err != nil {
		return "", "", err
	}
	if persist != nil {
		if err := persist(mk.Bytes()); err != nil {
			return "", "", err
		}
	}
	// The client ID is written last: it marks the machine as enrolled, so an earlier failure must not leave it so.
	ordered := []struct {
		name  string
		value []byte
	}{{pinMasterKey, mk.Bytes()}, {pinCA, resp.CA}, {pinZone, []byte(tok.Zone)}, {pinClientID, []byte(resp.ID)}}
	for _, p := range ordered {
		if err := pins.SetPinned(ctx, p.name, p.value); err != nil {
			return "", "", err
		}
	}
	return tok.Zone, resp.ID, nil
}

// NewClient returns the mutual TLS client for the master. Connections go to addr; the TLS server name is the host
// of the URL the requests are sent to.
func NewClient(id Identity, addr string) (*http.Client, error) {
	roots, err := id.pool()
	if err != nil {
		return nil, err
	}
	tc := id.tlsCert()
	return &http.Client{Transport: &http.Transport{
		TLSClientConfig:     pki.ClientConfig(roots, &tc),
		ForceAttemptHTTP2:   true,
		DialContext:         dialTo(addr),
		TLSHandshakeTimeout: 20 * time.Second,
		IdleConnTimeout:     90 * time.Second,
		HTTP2:               http2Config(),
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// dialTo ignores the address the HTTP layer asks for and dials addr.
func dialTo(addr string) func(ctx context.Context, network, _ string) (net.Conn, error) {
	return func(ctx context.Context, network, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, network, addr)
	}
}

// http2Config pings an idle HTTP/2 connection, so that a connection that died without a FIN (router restart, NAT
// timeout) is closed within about a minute and the reconnect starts.
func http2Config() *http.HTTP2Config {
	return &http.HTTP2Config{SendPingTimeout: 20 * time.Second, PingTimeout: 15 * time.Second}
}

// PostJSON sends a JSON body and decodes a JSON answer of up to 1 MiB. The status is returned for every answer;
// a non-2xx answer is not decoded. The request times out after RequestTimeout.
func PostJSON(ctx context.Context, cl *http.Client, url string, body, out any) (int, error) {
	b, err := json.Marshal(body)
	if err != nil {
		return 0, err
	}
	ctx, cancel := context.WithTimeout(ctx, RequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(b))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := cl.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return resp.StatusCode, nil
	}
	if out != nil {
		if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(out); err != nil {
			return resp.StatusCode, fmt.Errorf("answer: %w", err)
		}
	}
	return resp.StatusCode, nil
}

// postOK is PostJSON for requests that must be answered with 2xx.
func postOK(ctx context.Context, cl *http.Client, url, path string, body, out any) error {
	status, err := PostJSON(ctx, cl, url, body, out)
	if err != nil {
		return err
	}
	if status/100 != 2 {
		return fmt.Errorf("%s: HTTP %d", path, status)
	}
	return nil
}

// Link is the connection to the master. The tasks are what the caller runs next to the heartbeat and the
// renewal in every session; the first one that ends ends the session.
type Link struct {
	Role          pki.Role      // pki.RoleBouncer for a bouncer; empty means client
	Dir           string        // directory of the key and certificate
	Pins          Pins          // the pinned values of the enrollment
	URL           string        // https://host[:port] of the master; its host is the TLS server name
	Addr          string        // host:port that is dialled
	ReconnectMin  time.Duration // first reconnect wait, doubled up to ReconnectMax
	ReconnectMax  time.Duration
	Heartbeat     time.Duration // heartbeat interval
	RenewFraction float64       // renew when this fraction of the certificate lifetime is left
	Beat          func(context.Context) wire.Heartbeat
	Tasks         []func(context.Context, *http.Client) error
	// Connected gets the address of the master's end of each session, after its first request passed mutual
	// TLS with the pinned CA. Nothing else (DNS, configuration) is taken as the master's address.
	Connected func(netip.Addr)
}

// Keep holds a session to the master up until ctx ends, reconnecting with jittered exponential backoff. The
// identity is read from disk for every session, so a renewal that finished after its session ended is used at once.
func (l Link) Keep(ctx context.Context) error {
	backoff := l.ReconnectMin
	for ctx.Err() == nil {
		id, err := LoadAs(ctx, l.role(), l.Dir, l.Pins)
		if err != nil {
			return err
		}
		if !time.Now().Before(id.Cert.NotAfter) {
			// Not contacting the master with an expired certificate; the caller's other work goes on.
			slog.Error("ALARM: the certificate has expired; not connecting to the master until the client is enrolled again",
				"expired_at", id.Cert.NotAfter)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(l.ReconnectMax):
			}
			continue
		}
		err = l.session(ctx, id, &backoff)
		if errors.Is(err, errRenewed) {
			backoff = l.ReconnectMin
			continue
		}
		if ctx.Err() != nil {
			return nil
		}
		slog.Warn("master connection ended", "err", err, "retry_in", backoff)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(jittered(backoff)):
		}
		backoff = min(backoff*2, l.ReconnectMax)
	}
	return nil
}

func (l Link) role() pki.Role {
	if l.Role == "" {
		return pki.RoleClient
	}
	return l.Role
}

// jittered waits between half and the full backoff.
func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.5 + 0.5*rand.Float64()))
}

// session runs one connection: heartbeat first, then the tasks, heartbeat and renewal side by side until one ends.
func (l Link) session(ctx context.Context, id Identity, backoff *time.Duration) error {
	cl, err := NewClient(id, l.Addr)
	if err != nil {
		return err
	}
	defer cl.CloseIdleConnections()
	var remote net.Addr
	trace := &httptrace.ClientTrace{GotConn: func(ci httptrace.GotConnInfo) { remote = ci.Conn.RemoteAddr() }}
	if err := postOK(httptrace.WithClientTrace(ctx, trace), cl, l.URL+wire.PathHeartbeat, wire.PathHeartbeat,
		l.Beat(ctx), nil); err != nil {
		return fmt.Errorf("heartbeat: %w", err)
	}
	if remote != nil && l.Connected != nil {
		if ap, err := netip.ParseAddrPort(remote.String()); err == nil {
			l.Connected(ap.Addr())
		}
	}
	slog.Info("master reachable")
	*backoff = l.ReconnectMin

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	errs := make(chan error, len(l.Tasks)+2)
	for _, task := range l.Tasks {
		go func() { errs <- task(ctx, cl) }()
	}
	go func() { errs <- l.heartbeatLoop(ctx, cl) }()
	go func() { errs <- l.renewLoop(ctx, cl, id) }()
	return <-errs
}

func (l Link) heartbeatLoop(ctx context.Context, cl *http.Client) error {
	t := time.NewTicker(l.Heartbeat)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		}
		if err := postOK(ctx, cl, l.URL+wire.PathHeartbeat, wire.PathHeartbeat, l.Beat(ctx), nil); err != nil {
			return fmt.Errorf("heartbeat: %w", err)
		}
	}
}

// renewLoop renews the certificate when the configured part of its lifetime is left. The key stays the same.
func (l Link) renewLoop(ctx context.Context, cl *http.Client, id Identity) error {
	fails := 0
	for {
		delay := pki.RenewalDelay(id.Cert.NotBefore, id.Cert.NotAfter, time.Now(), l.RenewFraction, rand.Float64())
		if delay > 0 {
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(min(delay, time.Hour)): // short steps: robust against clock jumps
			}
			continue
		}
		err := l.renewOnce(ctx, cl, id)
		if err == nil {
			slog.Info("client certificate renewed")
			return errRenewed
		}
		slog.Warn("certificate renewal failed", "attempt", fails+1, "err", err)
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(pki.RetryDelay(fails)):
		}
		fails++
	}
}

func (l Link) renewOnce(ctx context.Context, cl *http.Client, id Identity) error {
	csr, err := pki.NewCSR(id.Key)
	if err != nil {
		return err
	}
	var resp wire.CertResponse
	if err := postOK(ctx, cl, l.URL+wire.PathRenew, wire.PathRenew, wire.RenewRequest{CSR: csr}, &resp); err != nil {
		return err
	}
	if _, err := checkCert(resp.Cert, id.Key.PublicKey(), id.CADER, l.role(), id.Zone, id.ID); err != nil {
		return err
	}
	return installCert(id.Dir, resp.Cert)
}

// StreamLoop reads the master's stream from the cursor and passes each message to handle. handle returns true when
// the enforcer asks for a snapshot; the stream is then opened again from version 0.
func StreamLoop(ctx context.Context, cl *http.Client, baseURL string, cursor func(context.Context) (uint64, error),
	handle func(context.Context, wire.SyncMessage) (bool, error)) error {
	from, err := cursor(ctx)
	if err != nil {
		return err
	}
	for {
		needSnapshot, err := readStream(ctx, cl, baseURL, from, handle)
		if err != nil {
			return err
		}
		if needSnapshot {
			slog.Info("enforcer needs a snapshot; resubscribing from version 0")
			from = 0
		}
	}
}

// readStream reads one stream until it ends. Lines that do not decode are skipped.
func readStream(ctx context.Context, cl *http.Client, baseURL string, from uint64,
	handle func(context.Context, wire.SyncMessage) (bool, error)) (bool, error) {
	u := baseURL + wire.PathStream + "?from=" + fmt.Sprint(from)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return false, err
	}
	resp, err := cl.Do(req)
	if err != nil {
		return false, fmt.Errorf("stream: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("stream: HTTP %d", resp.StatusCode)
	}
	sc := bufio.NewScanner(resp.Body)
	sc.Buffer(make([]byte, 0, 64<<10), wire.MaxListBytes)
	for sc.Scan() {
		var sm wire.SyncMessage
		if err := json.Unmarshal(sc.Bytes(), &sm); err != nil {
			slog.Warn("stream message ignored", "err", err)
			continue
		}
		if needSnap, err := handle(ctx, sm); err != nil || needSnap {
			return needSnap, err
		}
	}
	if err := sc.Err(); err != nil {
		return false, fmt.Errorf("stream: %w", err)
	}
	return false, errors.New("stream ended")
}
