package bouncer

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/netip"
	"path/filepath"
	"strconv"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer/agentproto"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
)

// agentServer serves the bouncer agents: enrollment on its own listener, and control frame, snapshot, deltas and
// renewal on the mutual TLS listener. Certificates come from the bouncer's own small CA; the master's signed
// messages pass through unchanged.
type agentServer struct {
	zone           string
	bouncerID      string
	ca             *pki.CA
	store          *agentStore
	eng            *Engine
	validity       time.Duration
	byName         *rateLimiter
	bySource       *rateLimiter
	enrollBySource *rateLimiter
	now            func() time.Time
}

// agentRef is the agent of an authenticated request: its name and the hash of its key.
type agentRef struct {
	name, keyHash string
}

// serverCert issues the server certificate of the agent listeners for the server names and addresses.
// shortcut: issued once per start, valid for 365 days; a bouncer that runs longer restarts before expiry.
func (s *agentServer) serverCert(names []string) (*pki.ServerCert, error) {
	var dns []string
	var ips []netip.Addr
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil {
			ips = append(ips, a)
		} else {
			dns = append(dns, n)
		}
	}
	id := pki.Identity{Master: s.bouncerID, Role: pki.RoleBouncer, Zone: "-", ID: s.bouncerID}
	leaf, key, err := s.ca.IssueServer(id, dns, ips, 365*24*time.Hour)
	if err != nil {
		return nil, err
	}
	cert := &pki.ServerCert{}
	// The CA follows the leaf: enrolling agents pin the CA and need exactly leaf and CA (pki.EnrollClientConfig).
	if err := cert.Set(leaf, key, s.ca.DER()); err != nil {
		return nil, err
	}
	return cert, nil
}

// clientPool trusts exactly the agents' CA.
func (s *agentServer) clientPool() (*x509.CertPool, error) {
	ca, err := x509.ParseCertificate(s.ca.DER())
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p, nil
}

// enrollMux is the handler of the enrollment listener.
func (s *agentServer) enrollMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(agentproto.PathEnroll, s.enroll)
	return mux
}

// agentMux is the handler of the mutual TLS listener.
func (s *agentServer) agentMux() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc(agentproto.PathControl, s.control)
	mux.HandleFunc(agentproto.PathSnapshot, s.snapshot)
	mux.HandleFunc(agentproto.PathDeltas, s.deltas)
	mux.HandleFunc(agentproto.PathRenew, s.renew)
	return mux
}

func (s *agentServer) enroll(w http.ResponseWriter, r *http.Request) {
	if !s.postOK(w, r) {
		return
	}
	src, err := sourceOf(r)
	if err != nil || !s.enrollBySource.allow(limitKey(src).String()) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return
	}
	var req agentproto.EnrollRequest
	if !decodeLimited(w, r, &req) {
		return
	}
	// The key is checked before the token is spent: a malformed request does not use up the token.
	keyHash, err := csrKeyHash(req.CSR)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	rec, err := s.store.ClaimAgent(req.Token, keyHash, s.now())
	if err != nil {
		slog.Info("agent enrollment refused", "reason", err)
		http.Error(w, "enrollment refused", http.StatusForbidden)
		return
	}
	cert, err := s.issue(req.CSR, rec.Name)
	if err != nil {
		slog.Warn("agent certificate not issued", "agent", rec.Name, "err", err)
		http.Error(w, "certificate not issued", http.StatusBadRequest)
		return
	}
	slog.Info("agent enrolled", "agent", rec.Name)
	writeJSON(w, agentproto.CertResponse{Cert: cert, CA: s.ca.DER()})
}

func (s *agentServer) renew(w http.ResponseWriter, r *http.Request) {
	ref, ok := s.authAgent(w, r)
	if !ok || !s.postOK(w, r) {
		return
	}
	var req agentproto.RenewRequest
	if !decodeLimited(w, r, &req) {
		return
	}
	newHash, err := csrKeyHash(req.CSR)
	if err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	cert, err := s.issue(req.CSR, ref.name)
	if err != nil {
		http.Error(w, "certificate not issued", http.StatusBadRequest)
		return
	}
	// The key moves only after the request was authenticated with the old one.
	if err := s.store.RenewAgentKey(ref.name, ref.keyHash, newHash); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}
	writeJSON(w, agentproto.CertResponse{Cert: cert, CA: s.ca.DER()})
}

// control answers the last control frame of the master that the bouncer accepted, unchanged. 503 means there is
// none that is still valid: the agent then keeps its own state.
func (s *agentServer) control(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authAgent(w, r); !ok {
		return
	}
	c := s.eng.Control(s.now())
	if c == nil {
		http.Error(w, "no valid control frame", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, c)
}

func (s *agentServer) snapshot(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authAgent(w, r); !ok {
		return
	}
	snap := s.eng.Snapshot()
	if snap == nil {
		http.Error(w, "no list accepted yet", http.StatusServiceUnavailable)
		return
	}
	writeJSON(w, snap)
}

func (s *agentServer) deltas(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.authAgent(w, r); !ok {
		return
	}
	from, err := strconv.ParseUint(r.URL.Query().Get("from"), 10, 64)
	if err != nil {
		http.Error(w, "from must be a version", http.StatusBadRequest)
		return
	}
	out, ok := s.eng.DeltasFrom(from)
	if !ok {
		http.Error(w, "snapshot needed", http.StatusConflict)
		return
	}
	writeJSON(w, out)
}

// authAgent checks the agent certificate, its zone, its enrollment with this key and the rate limits.
func (s *agentServer) authAgent(w http.ResponseWriter, r *http.Request) (agentRef, bool) {
	id, err := pki.PeerIdentity(r, pki.RoleAgent)
	if err != nil || id.Zone != s.zone {
		http.Error(w, "forbidden", http.StatusForbidden)
		return agentRef{}, false
	}
	cert := r.TLS.PeerCertificates[0]
	// TLS checks the expiry only at the handshake; a connection that stays open must not outlive the certificate.
	if s.now().After(cert.NotAfter) {
		http.Error(w, "certificate expired", http.StatusForbidden)
		return agentRef{}, false
	}
	src, err := sourceOf(r)
	if err != nil || !s.bySource.allow(limitKey(src).String()) || !s.byName.allow(id.ID) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
		return agentRef{}, false
	}
	ref := agentRef{name: id.ID, keyHash: spkiHash(cert.RawSubjectPublicKeyInfo)}
	active, err := s.store.AgentActive(ref.name, ref.keyHash)
	if err != nil || !active {
		http.Error(w, "forbidden", http.StatusForbidden)
		return agentRef{}, false
	}
	return ref, true
}

// issue signs a CSR for an agent name. The CSR's key must be ML-DSA-65 and prove possession (pki checks it).
func (s *agentServer) issue(csr []byte, name string) ([]byte, error) {
	id := pki.Identity{Master: s.bouncerID, Role: pki.RoleAgent, Zone: s.zone, ID: name}
	return s.ca.IssueLeaf(csr, id, s.validity)
}

func (s *agentServer) postOK(w http.ResponseWriter, r *http.Request) bool {
	if r.Method != http.MethodPost {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return false
	}
	return true
}

// decodeLimited reads a JSON body of at most agentproto.MaxBodyBytes (ADR-0021).
func decodeLimited(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, agentproto.MaxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return false
	}
	return true
}

// AgentListeners are the agent endpoints of a bouncer on their two listeners. Run serves them with the bouncer's
// engine; the end-to-end test of the agent serves them without a master session.
type AgentListeners struct {
	srv  *agentServer
	cfg  AgentConfig
	cert *pki.ServerCert
	pool *x509.CertPool
}

// NewAgentListeners prepares the agent endpoints: the agent CA (its key sealed with the passphrase file of cfg),
// the server certificate and the agent registry in stateDir.
func NewAgentListeners(ctx context.Context, stateDir, zone, bouncerID string, eng *Engine,
	cfg AgentConfig) (*AgentListeners, error) {
	passphrase, err := readSecret(cfg.CAPassphrase)
	if err != nil {
		return nil, err
	}
	ca, err := loadOrCreateCA(ctx, filepath.Join(stateDir, agentCASub), []byte(passphrase), bouncerID)
	if err != nil {
		return nil, err
	}
	srv := &agentServer{zone: zone, bouncerID: bouncerID, ca: ca, validity: secs(cfg.CertValidity),
		store: &agentStore{path: filepath.Join(stateDir, agentTokens)}, eng: eng,
		byName: newRateLimiter(cfg.RatePerMin), bySource: newRateLimiter(cfg.RatePerMin),
		enrollBySource: newRateLimiter(cfg.RatePerMin), now: time.Now}
	l := &AgentListeners{srv: srv, cfg: cfg}
	if l.cert, err = srv.serverCert(cfg.ServerNames); err != nil {
		return nil, err
	}
	if l.pool, err = srv.clientPool(); err != nil {
		return nil, err
	}
	return l, nil
}

// Serve starts the enrollment and the mutual TLS listener until ctx ends.
func (l *AgentListeners) Serve(ctx context.Context) {
	allowed := mustPrefixes(l.cfg.AllowedNets)
	// The calls run in their goroutines: the arguments of a go statement are evaluated before it starts.
	go func() {
		logServe(serveTLS(ctx, l.cfg.Listen, pki.StrictServerConfig(l.cert, l.pool), l.cfg.ConnsPerIP, allowed,
			l.srv.agentMux()))
	}()
	go func() {
		logServe(serveTLS(ctx, l.cfg.EnrollListen, pki.EnrollServerConfig(l.cert), l.cfg.ConnsPerIP, allowed,
			l.srv.enrollMux()))
	}()
}

// Token creates a single-use enrollment token for the agent name, valid for ttl from now. It names the enrollment
// endpoint and pins the agent CA.
func (l *AgentListeners) Token(name string, ttl time.Duration, now time.Time) (string, error) {
	secret, err := l.srv.store.CreateAgentToken(name, l.srv.zone, ttl, now)
	if err != nil {
		return "", err
	}
	raw, err := base64.RawURLEncoding.DecodeString(secret)
	if err != nil {
		return "", err
	}
	tok := enrolltoken.Token{Zone: l.srv.zone, Endpoint: l.cfg.Endpoint, CAFingerprint: pki.Fingerprint(l.srv.ca.DER())}
	copy(tok.Secret[:], raw)
	return tok.Encode()
}
