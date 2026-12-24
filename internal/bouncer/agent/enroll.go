package agent

import (
	"context"
	"crypto/mldsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
)

// Enroll registers the agent with its bouncer using a one-time token. The token pins the bouncer's CA; the
// agent's key is created here and never leaves the host. Run as the service user, it writes the apply process'
// identity itself.
func Enroll(ctx context.Context, cfg Config, tokenText string) (id string, err error) {
	ident, err := enrollFetch(ctx, cfg, tokenText)
	if err != nil {
		return "", err
	}
	// The apply process reads the identity from its own directory: the fetch process's files are not trusted
	// there (root checks the owner).
	if err := writeApplyIdentity(cfg.ApplyStateDir, ident.ID, ident.Zone, ident.Bouncer); err != nil {
		return "", err
	}
	return ident.ID, nil
}

// EnrollHandover is the enrollment that EnrollAsRoot starts as the service user: it writes the result to w and
// keeps all files in the fetch state directory of the service user.
func EnrollHandover(ctx context.Context, cfg Config, tokenText string, w io.Writer) error {
	ident, err := enrollFetch(ctx, cfg, tokenText)
	if err != nil {
		return err
	}
	return session.WriteHandover(w, session.Enrolled{Zone: ident.Zone, ID: ident.ID, Bouncer: ident.Bouncer})
}

// EnrollAsRoot enrolls as the service user, started from root: the token goes on stdin and the fetch state is
// written by the service user only. Root then writes the apply identity into the apply state directory, which
// must be root's own. configPath must be absolute: the child runs in another directory.
func EnrollAsRoot(ctx context.Context, configPath string, cfg Config, tokenText string) (id string, err error) {
	if cfg.ServiceUser == "" {
		return "", errors.New("agent enroll as root needs service_user in the agent configuration")
	}
	tok, err := enrolltoken.Parse(strings.TrimSpace(tokenText))
	if err != nil {
		return "", err
	}
	args := []string{"agent", "enroll", "-config", configPath, "-token-file", "-", "-handover"}
	e, err := session.EnrollAsUser(ctx, cfg.ServiceUser, args, tokenText)
	if err != nil {
		return "", err
	}
	// An agent pins no master key; the zone is the token's, and the bouncer ID must be present.
	if err := e.CheckAnswer(cfg.ServiceUser, tok, false); err != nil {
		return "", err
	}
	if e.Bouncer == "" {
		return "", errors.New("enrollment answer: no bouncer ID")
	}
	if err := fsutil.EnsurePrivateDir(cfg.ApplyStateDir); err != nil {
		return "", err
	}
	if err := writeApplyIdentity(cfg.ApplyStateDir, e.ID, e.Zone, e.Bouncer); err != nil {
		return "", err
	}
	return e.ID, nil
}

// enrollFetch does the enrollment and writes the key, certificate and CA into the fetch state directory.
func enrollFetch(ctx context.Context, cfg Config, tokenText string) (agentIdentity, error) {
	tok, err := enrolltoken.Parse(strings.TrimSpace(tokenText))
	if err != nil {
		return agentIdentity{}, err
	}
	if tok.Zone != cfg.Zone {
		return agentIdentity{}, fmt.Errorf("token is for zone %q, configuration says %q", tok.Zone, cfg.Zone)
	}
	if err := fsutil.EnsurePrivateDir(cfg.StateDir); err != nil {
		return agentIdentity{}, err
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return agentIdentity{}, err
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		return agentIdentity{}, err
	}
	host, _, err := net.SplitHostPort(tok.Endpoint)
	if err != nil {
		return agentIdentity{}, fmt.Errorf("token endpoint: %w", err)
	}
	cl := &http.Client{Transport: &http.Transport{
		TLSClientConfig:   pki.EnrollClientConfig(tok.CAFingerprint, host),
		ForceAttemptHTTP2: true,
		DialContext: func(ctx context.Context, network, _ string) (net.Conn, error) {
			return (&net.Dialer{}).DialContext(ctx, network, tok.Endpoint)
		},
		TLSHandshakeTimeout: 20 * time.Second,
	}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	defer cl.CloseIdleConnections()
	var resp agentproto.CertResponse
	status, err := session.PostJSON(ctx, cl, "https://"+tok.Endpoint+agentproto.PathEnroll,
		agentproto.EnrollRequest{Token: base64.RawURLEncoding.EncodeToString(tok.Secret[:]), CSR: csr}, &resp)
	if err != nil {
		return agentIdentity{}, fmt.Errorf("enrollment: %w", err)
	}
	if status != http.StatusOK {
		return agentIdentity{}, fmt.Errorf("enrollment refused (HTTP %d)", status)
	}
	if pki.Fingerprint(resp.CA) != tok.CAFingerprint {
		return agentIdentity{}, errors.New("enrollment: CA in the answer does not match the token")
	}
	cert, err := x509.ParseCertificate(resp.Cert)
	if err != nil {
		return agentIdentity{}, err
	}
	ident, err := pki.IdentityOf(cert)
	if err != nil || ident.Role != pki.RoleAgent || ident.Zone != tok.Zone {
		return agentIdentity{}, errors.New("enrollment: certificate carries another identity")
	}
	bouncer, err := bouncerIDOf(resp.CA)
	if err != nil {
		return agentIdentity{}, fmt.Errorf("enrollment: %w", err)
	}
	ai := agentIdentity{ID: ident.ID, Zone: tok.Zone, Bouncer: bouncer}
	if err := writeIdentity(cfg.StateDir, key.Bytes(), resp.Cert, resp.CA, ai); err != nil {
		return agentIdentity{}, err
	}
	return ai, nil
}

// bouncerIDOf reads the bouncer's ID from the subject of its agent CA, which pki.NewCA names "swarmblock-ca-<id>".
func bouncerIDOf(caDER []byte) (string, error) {
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return "", err
	}
	id, ok := strings.CutPrefix(ca.Subject.CommonName, "swarmblock-ca-")
	if !ok || !session.ValidName(id) {
		return "", errors.New("CA does not name a bouncer")
	}
	return id, nil
}

// writeApplyIdentity writes the identity the apply process checks its control frames against.
func writeApplyIdentity(dir, id, zone, bouncer string) error {
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		return err
	}
	b, err := json.Marshal(agentIdentity{ID: id, Zone: zone, Bouncer: bouncer})
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(dir, identityFile), b, 0o644)
}

// writeIdentity stores the identity: key and certificate owner-only, the CA and the id/zone file readable by the
// apply process.
func writeIdentity(dir string, seed, certDER, caDER []byte, ai agentIdentity) error {
	if err := fsutil.WriteAtomic(filepath.Join(dir, keyFileName), seed, 0o600); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(filepath.Join(dir, certFileName), certDER, 0o600); err != nil {
		return err
	}
	if err := fsutil.WriteAtomic(filepath.Join(dir, caFileName), caDER, 0o644); err != nil {
		return err
	}
	b, err := json.Marshal(ai)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(dir, identityFile), b, 0o644)
}
