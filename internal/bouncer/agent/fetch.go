package agent

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"path/filepath"
	"strconv"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Files of the enrolled identity in the fetch process' state directory.
const (
	keyFileName  = "agent.key" // ML-DSA-65 seed, owner only
	certFileName = "agent.crt" // DER certificate, owner only
	caFileName   = "ca.der"    // the bouncer's CA, pinned at enrollment
	renewBefore  = 1.0 / 3.0   // renew when a third of the lifetime is left
)

// RunFetch is the unprivileged process: it keeps the agent's certificate current, fetches the master's signed
// messages from the bouncer's agent endpoint and forwards them unchanged to the apply process.
func RunFetch(ctx context.Context, cfg Config) error {
	if !privSeparated {
		return errors.New("fetch and apply run in one process on this platform: start `agent apply`")
	}
	f, err := newFetcher(cfg, socketSender(cfg.SocketPath))
	if err != nil {
		return err
	}
	slog.Info("fetch process started", "agent", f.id.ID, "bouncer", cfg.BouncerURL)
	return f.loop(ctx, cfg.IntervalSecs)
}

// sender delivers one request to the apply process: over the local socket, or in-process where there is none.
type sender func(context.Context, request) (reply, error)

func socketSender(socket string) sender {
	return func(ctx context.Context, req request) (reply, error) { return call(ctx, socket, req) }
}

// newFetcher loads the enrolled identity and the client of the bouncer's agent endpoint.
func newFetcher(cfg Config, send sender) (*fetcher, error) {
	id, err := loadIdentity(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	if id.Zone != cfg.Zone {
		return nil, fmt.Errorf("enrolled in zone %q, configuration says %q", id.Zone, cfg.Zone)
	}
	f := &fetcher{cfg: cfg, base: cfg.BouncerURL, id: id, send: send}
	if f.cl, err = session.NewClient(id.identity, mustHost(cfg.BouncerURL)); err != nil {
		return nil, err
	}
	return f, nil
}

// loop runs rounds until ctx ends. The wait is the interval; after failed rounds it grows (see backoff).
func (f *fetcher) loop(ctx context.Context, intervalSecs int) error {
	interval := time.Duration(intervalSecs) * time.Second
	failures := 0
	for {
		wait := interval
		if err := f.round(ctx); err != nil {
			slog.Warn("fetch round failed", "err", err)
			failures++
			wait = backoff(interval, failures, rand.Float64())
		} else {
			failures = 0
		}
		t := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			t.Stop()
			return nil
		case <-t.C:
		}
	}
}

// backoff is the wait after the failures-th failed round: the interval doubled per failure, at most 16 intervals,
// plus up to a quarter of that as jitter (u in [0, 1)), so that many agents do not retry in step.
func backoff(interval time.Duration, failures int, u float64) time.Duration {
	d := interval
	for i := 1; i < failures && d < 16*interval; i++ {
		d *= 2
	}
	d = min(d, 16*interval)
	return d + time.Duration(float64(d)/4*u)
}

// enrolledIdentity is the agent's identity as the fetch process holds it.
type enrolledIdentity struct {
	ID       string
	Zone     string
	identity session.Identity
}

type fetcher struct {
	cfg  Config
	base string
	id   enrolledIdentity
	cl   *http.Client
	send sender
}

// loadIdentity reads the key, the certificate and the pinned CA. The certificate must chain to the CA and carry
// the agent's identity.
func loadIdentity(dir string) (enrolledIdentity, error) {
	var out enrolledIdentity
	ident, err := readIdentity(dir)
	if err != nil {
		return out, err
	}
	seed, err := fsutil.ReadLimited(filepath.Join(dir, keyFileName), 64, fsutil.ForbidSecret)
	if err != nil {
		return out, err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return out, fmt.Errorf("agent key: %w", err)
	}
	certDER, err := fsutil.ReadLimited(filepath.Join(dir, certFileName), 64<<10, fsutil.ForbidSecret)
	if err != nil {
		return out, err
	}
	caDER, err := fsutil.ReadLimited(filepath.Join(dir, caFileName), 64<<10, fsutil.ForbidTrust)
	if err != nil {
		return out, err
	}
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return out, fmt.Errorf("agent certificate: %w", err)
	}
	return enrolledIdentity{ID: ident.ID, Zone: ident.Zone, identity: session.Identity{
		Dir: dir, Key: key, CertDER: certDER, Cert: cert, CADER: caDER, Zone: ident.Zone, ID: ident.ID}}, nil
}

// round renews the certificate when due, then fetches what is new since the version the apply process accepted.
// errCertExpired is the round error of an agent whose certificate has run out: the bouncer refuses it, and only a
// new enrollment helps. The loop backs off as for any failed round.
var errCertExpired = errors.New("agent certificate has expired: enroll the agent again with a new token")

func (f *fetcher) round(ctx context.Context) error {
	if time.Now().After(f.id.identity.Cert.NotAfter) {
		return errCertExpired
	}
	if err := f.renewIfDue(ctx); err != nil {
		slog.Warn("certificate renewal failed", "err", err)
	}
	if err := f.control(ctx); err != nil {
		slog.Warn("control frame not passed on", "err", err)
	}
	rep, err := f.send(ctx, request{Op: opVersion})
	if err != nil {
		return err
	}
	if rep.Version == 0 {
		return f.snapshot(ctx)
	}
	return f.deltas(ctx, rep.Version)
}

// control passes the master's control frame of the bouncer on to the apply process, which verifies it itself. The
// bouncer answers 503 while it has no valid frame; that is no error.
func (f *fetcher) control(ctx context.Context) error {
	var s wire.Signed
	err := f.get(ctx, agentproto.PathControl, &s, wire.MaxListBytes)
	var se statusError
	if errors.As(err, &se) && se.code == http.StatusServiceUnavailable {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := f.send(ctx, request{Op: opMessage, Message: &wire.SyncMessage{Control: &s}}); err != nil {
		return fmt.Errorf("control frame refused by apply: %w", err)
	}
	return nil
}

func (f *fetcher) snapshot(ctx context.Context) error {
	var s wire.Signed
	if err := f.get(ctx, agentproto.PathSnapshot, &s, wire.MaxListBytes); err != nil {
		return err
	}
	rep, err := f.send(ctx, request{Op: opMessage, Message: &wire.SyncMessage{Snapshot: &s}})
	if err != nil {
		return fmt.Errorf("snapshot refused by apply: %w", err)
	}
	slog.Info("snapshot forwarded", "version", rep.Version)
	return nil
}

// deltas forwards the signed deltas that follow version from. A base the bouncer does not know gives a
// snapshot instead.
func (f *fetcher) deltas(ctx context.Context, from uint64) error {
	var ds []wire.Signed
	err := f.get(ctx, agentproto.PathDeltas+"?from="+strconv.FormatUint(from, 10), &ds, agentproto.MaxDeltasBody)
	if err != nil {
		var se statusError
		if errors.As(err, &se) && se.code == http.StatusConflict {
			return f.snapshot(ctx)
		}
		return err
	}
	for i := range ds {
		rep, err := f.send(ctx, request{Op: opMessage, Message: &wire.SyncMessage{Delta: &ds[i]}})
		if err != nil {
			return fmt.Errorf("delta refused by apply: %w", err)
		}
		if rep.NeedSnapshot {
			return f.snapshot(ctx)
		}
	}
	return nil
}

// statusError is a non-2xx answer of the bouncer.
type statusError struct{ code int }

func (e statusError) Error() string { return fmt.Sprintf("bouncer answered HTTP %d", e.code) }

// get performs a GET on the bouncer's agent endpoint and decodes the JSON answer of at most limit bytes.
func (f *fetcher) get(ctx context.Context, path string, out any, limit int64) error {
	ctx, cancel := context.WithTimeout(ctx, session.RequestTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, f.base+path, nil)
	if err != nil {
		return err
	}
	resp, err := f.cl.Do(req)
	if err != nil {
		return fmt.Errorf("bouncer: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		return statusError{code: resp.StatusCode}
	}
	return json.NewDecoder(io.LimitReader(resp.Body, limit)).Decode(out)
}

// renewIfDue asks the bouncer for a new certificate once a third of the lifetime is left. The key stays.
func (f *fetcher) renewIfDue(ctx context.Context) error {
	cert := f.id.identity.Cert
	if pki.RenewalDelay(cert.NotBefore, cert.NotAfter, time.Now(), renewBefore, 0.5) > 0 {
		return nil
	}
	csr, err := pki.NewCSR(f.id.identity.Key)
	if err != nil {
		return err
	}
	var resp agentproto.CertResponse
	status, err := session.PostJSON(ctx, f.cl, f.base+agentproto.PathRenew, agentproto.RenewRequest{CSR: csr}, &resp)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return statusError{code: status}
	}
	if err := installCert(f.id.identity.Dir, resp.CA, resp.Cert, f.id.ID, f.id.Zone); err != nil {
		return err
	}
	f.cl.CloseIdleConnections()
	updated, err := loadIdentity(f.id.identity.Dir)
	if err != nil {
		return err
	}
	f.id = updated
	f.cl, err = session.NewClient(updated.identity, mustHost(f.base))
	return err
}

func mustHost(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Host
}

// installCert checks a new certificate against the pinned CA and the agent identity, then replaces the file.
func installCert(dir string, caDER, certDER []byte, id, zone string) error {
	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return err
	}
	pool := x509.NewCertPool()
	pool.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: pool, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return fmt.Errorf("certificate does not chain to the pinned CA: %w", err)
	}
	ident, err := pki.IdentityOf(cert)
	if err != nil || ident.Role != pki.RoleAgent || ident.Zone != zone || ident.ID != id {
		return errors.New("certificate carries another identity")
	}
	return fsutil.WriteAtomic(filepath.Join(dir, certFileName), certDER, 0o600)
}
