package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/portal"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// AccessConfig is the [access] section of master.toml (ADR-0014). The access master is off unless enabled.
type AccessConfig struct {
	Enabled  bool   `toml:"enabled"`
	Zone     string `toml:"zone"`     // zone of the decisions; default "access"
	Endpoint string `toml:"endpoint"` // host:port of the enrollment listener as small masters reach it (in tokens)
	// ClientEndpoint is host:port of the client listener as small masters reach it; the members connect there.
	ClientEndpoint string `toml:"client_endpoint"`
	// CommunityID and CommunityKeyFile pin the community master whose key goes into tokens and join answers.
	// The key is a hybrid public key file until the federation supplies it.
	CommunityID      string `toml:"community_id"`
	CommunityKeyFile string `toml:"community_key_file"`
	// ReregisterCooldown is the waiting time after a self-deletion; zero takes the default of 7 days.
	ReregisterCooldown Duration           `toml:"reregister_cooldown"`
	Portal             AccessPortalConfig `toml:"portal"`
}

// AccessPortalConfig is the portal of the access master. It is off unless enabled.
type AccessPortalConfig struct {
	Enabled   bool     `toml:"enabled"`
	Listen    string   `toml:"listen"`
	PublicURL string   `toml:"public_url"`
	CertFile  string   `toml:"cert_file"`
	KeyFile   string   `toml:"key_file"`
	LinkTTL   Duration `toml:"link_ttl"`
	// TrustedProxies are the reverse proxies in front of the portal (addresses or prefixes). Their
	// X-Forwarded-For names the client; other peers are never trusted.
	TrustedProxies        []string     `toml:"trusted_proxies"`
	DisposableDomainsFile string       `toml:"disposable_domains_file"`
	DotInsensitiveDomains []string     `toml:"dot_insensitive_domains"`
	PlusInsensitive       bool         `toml:"plus_insensitive"`
	SMTP                  *AccessSMTP  `toml:"smtp"`
	OIDC                  []AccessOIDC `toml:"oidc"`
}

// AccessSMTP is the mail relay. Implicit selects TLS from the first byte (port 465), otherwise STARTTLS is mandatory.
type AccessSMTP struct {
	Host         string `toml:"host"`
	Port         int    `toml:"port"`
	From         string `toml:"from"`
	Implicit     bool   `toml:"implicit"`
	Username     string `toml:"username"`
	PasswordFile string `toml:"password_file"`
}

// AccessOIDC is one identity provider of the portal.
type AccessOIDC struct {
	Name                 string   `toml:"name"`
	IssuerURL            string   `toml:"issuer_url"`
	ClientID             string   `toml:"client_id"`
	ClientSecretFile     string   `toml:"client_secret_file"`
	AllowedEmailDomains  []string `toml:"allowed_email_domains"`
	TrustUnverifiedEmail bool     `toml:"trust_unverified_email"`
}

// Validate checks the section; a disabled section is always valid.
func (c AccessConfig) Validate() error {
	if !c.Enabled {
		return nil
	}
	host, port, err := net.SplitHostPort(c.Endpoint)
	if err != nil || host == "" || port == "" {
		return errors.New("access.endpoint must be host:port")
	}
	if host, port, err := net.SplitHostPort(c.ClientEndpoint); err != nil || host == "" || port == "" {
		return errors.New("access.client_endpoint must be host:port: members connect there")
	}
	if c.CommunityID == "" || c.CommunityKeyFile == "" {
		return errors.New("access.community_id and access.community_key_file are required")
	}
	p := c.Portal
	if !p.Enabled {
		return nil
	}
	switch {
	case p.Listen == "" || p.PublicURL == "" || p.CertFile == "" || p.KeyFile == "":
		return errors.New("access.portal needs listen, public_url, cert_file and key_file")
	case p.SMTP == nil && len(p.OIDC) == 0:
		return errors.New("access.portal needs smtp or at least one oidc provider to sign in")
	}
	return nil
}

// Access is the running access master: the service, the join handler and the portal (nil if off).
type Access struct {
	st      store.AccessStore
	Service *access.Service
	Portal  *portal.Portal
	cfg     AccessPortalConfig
	proxies []netip.Prefix // trusted proxies of the portal listener
	certs   *portal.Certs
	clients *portal.ClassicalCount
	smtp    *portal.SMTPMailer // nil without a mail relay
}

// accessIssuer puts the decisions of the access master into its zone, with an audit event each.
type accessIssuer struct {
	m    *Master
	zone string
}

// IssueDecision stores a decision unless a protection of the zone applies to its target, as for every other
// creation (see issueDecisions). The check and the write run under m.decide, so an allowlist change cannot
// slip between them. A refused decision is audited and returned as access.ErrRefused.
func (a accessIssuer) IssueDecision(ctx context.Context, d wire.Decision) error {
	a.m.decide.Lock()
	defer a.m.decide.Unlock()
	sh, err := a.m.shields(ctx, a.zone, true)
	if err != nil {
		return fmt.Errorf("access protections: %w", err)
	}
	target := netset.Normalize(d.Target)
	if reason, ok := firstShield(sh, target); ok {
		audit := a.m.audit("access", "access.decision_refused", a.zone+"/"+target.String(),
			map[string]any{"reason": reason, "decision_id": d.ID})
		if _, err := a.m.st.AppendAudit(ctx, *audit); err != nil {
			return fmt.Errorf("audit refusal: %w", err)
		}
		return fmt.Errorf("%w: %s", access.ErrRefused, reason)
	}
	now := a.m.Now()
	ev := &store.AuditEvent{AtMs: now, Actor: "access", Action: "access.decision_created", Target: d.ID,
		Details: json.RawMessage(`{}`)}
	if _, err := a.m.st.PutDecision(ctx, a.zone, d, nil, ev); err != nil {
		return fmt.Errorf("store access decision: %w", err)
	}
	a.m.countBlocks(a.zone, d)
	a.m.notify(a.zone)
	return nil
}

func (a accessIssuer) WithdrawDecision(ctx context.Context, id, reason string) error {
	ev := &store.AuditEvent{AtMs: a.m.Now(), Actor: "access", Action: "access.decision_withdrawn", Target: id,
		Details: json.RawMessage(fmt.Sprintf(`{"reason":%q}`, reason))}
	if _, err := a.m.st.RemoveDecision(ctx, a.zone, id, a.m.Now(), ev); err != nil && !errors.Is(err, store.ErrNotFound) {
		return fmt.Errorf("withdraw access decision: %w", err)
	}
	a.m.notify(a.zone)
	return nil
}

// StartAccess builds the access master on top of m and returns nil if it is disabled. ks is the key store of
// the master. Call it before the enrollment listener serves: it mounts the join path there.
func (m *Master) StartAccess(ctx context.Context, ks pki.KeyStore, cfg AccessConfig) (*Access, error) {
	if !cfg.Enabled {
		return nil, nil
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	zone := cfg.Zone
	if zone == "" {
		zone = "access"
	}
	if _, err := m.st.Zone(ctx, zone); errors.Is(err, store.ErrNotFound) {
		policy, err := json.Marshal(scoring.DefaultPolicy())
		if err != nil {
			return nil, err
		}
		if err := m.st.CreateZone(ctx, zone, policy, m.Now()); err != nil {
			return nil, fmt.Errorf("create access zone: %w", err)
		}
	} else if err != nil {
		return nil, err
	}
	keys, err := access.LoadKeys(ctx, ks)
	if err != nil {
		return nil, err
	}
	dot := cfg.Portal.DotInsensitiveDomains
	if dot == nil {
		dot = []string{"gmail.com"}
	}
	rules, err := access.NewRules(dot, cfg.Portal.PlusInsensitive)
	if err != nil {
		return nil, err
	}
	if err := access.CheckCanonicalState(ctx, m.st, rules); err != nil {
		return nil, err
	}
	raw, err := fsutil.ReadLimited(cfg.CommunityKeyFile, 4<<10, 0)
	if err != nil {
		return nil, fmt.Errorf("community key: %w", err)
	}
	community, err := sign.ParsePublicKey(raw)
	if err != nil {
		return nil, fmt.Errorf("community key: %w", err)
	}
	acfg := access.DefaultConfig()
	acfg.Zone, acfg.Endpoint, acfg.ClientEndpoint = zone, cfg.Endpoint, cfg.ClientEndpoint
	if cfg.ReregisterCooldown > 0 {
		acfg.ReregisterCooldown = time.Duration(cfg.ReregisterCooldown)
	}
	acfg.Rules = rules
	svc, err := access.New(acfg, m.st, keys, access.Identity{MasterID: m.cfg.MasterID, CA: m.ca, Signing: m.keys.Public(),
		Community: access.Community{ID: cfg.CommunityID, Key: community}}, accessIssuer{m: m, zone: zone}, access.Hooks{})
	if err != nil {
		return nil, err
	}
	m.setJoin(svc.JoinHandler())
	acc := &Access{st: m.st, Service: svc, cfg: cfg.Portal, clients: &portal.ClassicalCount{}}
	if !cfg.Portal.Enabled {
		m.access.Store(acc)
		return acc, nil
	}
	if acc.certs, err = portal.LoadCerts(cfg.Portal.CertFile, cfg.Portal.KeyFile); err != nil {
		return nil, fmt.Errorf("portal certificate: %w", err)
	}
	pcfg := portal.Config{PublicURL: cfg.Portal.PublicURL, LinkTTL: time.Duration(cfg.Portal.LinkTTL)}
	if pcfg.TrustedProxies, err = parseProxies(cfg.Portal.TrustedProxies); err != nil {
		return nil, err
	}
	acc.proxies = pcfg.TrustedProxies
	if f := cfg.Portal.DisposableDomainsFile; f != "" {
		if pcfg.Disposable, err = portal.LoadDisposable(f); err != nil {
			return nil, err
		}
	}
	if s := cfg.Portal.SMTP; s != nil {
		pass, err := readSecret(s.PasswordFile)
		if err != nil {
			return nil, err
		}
		mailer, err := portal.NewSMTPMailer(portal.SMTPConfig{Host: s.Host, Port: s.Port, From: s.From,
			Implicit: s.Implicit, Username: s.Username, Password: pass})
		if err != nil {
			return nil, err
		}
		pcfg.Mailer = mailer
		acc.smtp = mailer
	}
	for _, o := range cfg.Portal.OIDC {
		secret, err := readSecret(o.ClientSecretFile)
		if err != nil {
			return nil, err
		}
		pcfg.OIDC = append(pcfg.OIDC, portal.OIDCProvider{Name: o.Name, Issuer: o.IssuerURL, ClientID: o.ClientID,
			ClientSecret: secret, AllowedDomains: o.AllowedEmailDomains, TrustUnverifiedEmail: o.TrustUnverifiedEmail})
	}
	p, err := portal.New(pcfg, svc, m.st, keys)
	if err != nil {
		return nil, err
	}
	svc.SetHooks(p.Hooks())
	acc.Portal = p
	m.access.Store(acc)
	return acc, nil
}

// Run delivers the mail, discovers the providers of the portal, sweeps the votes every minute and prunes
// expired access data hourly, until ctx ends.
func (a *Access) Run(ctx context.Context) {
	if a.Portal != nil {
		go a.Portal.Run(ctx)
	}
	sweep := time.NewTicker(time.Minute)
	defer sweep.Stop()
	prune := time.NewTicker(time.Hour)
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-sweep.C:
			a.Service.Maintain()
		case <-prune.C:
			if _, err := a.st.PruneAccess(ctx, time.Now().UnixMilli()); err != nil {
				slog.Warn("access data not pruned", "err", err)
			}
		}
	}
}

// Access returns the running access master, nil if it is off. Safe while the listeners serve.
func (m *Master) Access() *Access { return m.access.Load() }

// RenewHandler serves wire.PathRenew. Mount it on the mutual TLS listener only.
func (a *Access) RenewHandler() http.Handler { return a.Service.RenewHandler() }

// clientRoutes is the handler of the mutual TLS listener. A client certificate of role small-master selects the
// member paths of the access master; every other request goes to ClientHandler, so client renewal keeps its own
// handler. Without an access master, the listener serves ClientHandler only.
func (m *Master) clientRoutes() http.Handler {
	next := m.ClientHandler()
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		acc := m.Access()
		if acc == nil || !isSmallMaster(r) {
			next.ServeHTTP(w, r)
			return
		}
		switch {
		case r.Method == http.MethodPost && r.URL.Path == wire.PathRenew:
			acc.RenewHandler().ServeHTTP(w, r)
		case r.Method == http.MethodPost && r.URL.Path == wire.PathPeer:
			acc.serveCounts(w, r)
		case r.Method == http.MethodGet && r.URL.Path == wire.PathPeer:
			acc.servePull(w, r)
		default:
			next.ServeHTTP(w, r)
		}
	})
}

// isSmallMaster reports whether the verified client certificate of r has the role small-master.
func isSmallMaster(r *http.Request) bool {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return false
	}
	id, err := pki.IdentityOf(r.TLS.PeerCertificates[0])
	return err == nil && id.Role == pki.RoleSmallMaster
}

// member authorizes the certificate of a member request. A revoked key is refused here at once.
func (a *Access) member(w http.ResponseWriter, r *http.Request) (access.Member, bool) {
	m, err := a.Service.AuthorizeCert(r.Context(), r.TLS.PeerCertificates[0].SerialNumber.Bytes())
	switch {
	case errors.Is(err, access.ErrDenied):
		http.Error(w, "denied", http.StatusForbidden)
		return access.Member{}, false
	case err != nil: // a store error is temporary; "denied" would read as final
		slog.Error("access member lookup failed", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return access.Member{}, false
	}
	return m, true
}

// serveCounts takes the counts and decisions of a small master (POST wire.PathPeer).
func (a *Access) serveCounts(w http.ResponseWriter, r *http.Request) {
	m, ok := a.member(w, r)
	if !ok {
		return
	}
	remote, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	var batch wire.PeerBatch
	if err := decodeLimited(w, r, wire.MaxPeerBytes, &batch); err != nil {
		http.Error(w, "invalid request", http.StatusBadRequest)
		return
	}
	out, err := a.Service.Receive(r.Context(), m, remote.Addr(), batch)
	switch {
	case errors.Is(err, access.ErrInput):
		http.Error(w, "invalid request", http.StatusBadRequest)
	case errors.Is(err, access.ErrRequestLimit):
		http.Error(w, "too many requests", http.StatusTooManyRequests)
	case err != nil:
		slog.Error("access counts not received", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		writeJSON(w, out)
	}
}

// servePull returns the community messages after the cursor ?after= (GET wire.PathPeer).
func (a *Access) servePull(w http.ResponseWriter, r *http.Request) {
	m, ok := a.member(w, r)
	if !ok {
		return
	}
	var after int64
	if s := r.URL.Query().Get("after"); s != "" {
		v, err := strconv.ParseInt(s, 10, 64)
		if err != nil || v < 0 {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		after = v
	}
	b, err := a.Service.Pull(r.Context(), m, after, wire.MaxPeerMessages)
	switch {
	case errors.Is(err, access.ErrDenied):
		http.Error(w, "denied", http.StatusForbidden)
	case err != nil:
		slog.Error("access messages not pulled", "err", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
	default:
		writeJSON(w, b)
	}
}

// refreshAccessMetrics copies the classical connection counts of the access master into the registry.
func (m *Master) refreshAccessMetrics() {
	for path, n := range m.Access().ClassicalCounts() {
		m.met.accessClassical.Set(float64(n), path)
	}
}

// ServePortal serves the portal on its listener until ctx ends. Without a portal it returns at once.
func (a *Access) ServePortal(ctx context.Context) error {
	if a.Portal == nil {
		return nil
	}
	ln, err := net.Listen("tcp", a.cfg.Listen)
	if err != nil {
		return err
	}
	return portal.Serve(ctx, ln, a.Portal.Handler(), a.certs, a.clients, a.proxies)
}

// ClassicalConnections returns the portal connections that used a classical key exchange.
func (a *Access) ClassicalConnections() int64 { return a.clients.Load() }

// ClassicalCounts returns the connections of the external paths that used a classical key exchange, by path:
// "portal", "smtp" and "oidc". Own paths have no such counter: they never use one. Nil if the access master is off.
func (a *Access) ClassicalCounts() map[string]int64 {
	if a == nil {
		return nil
	}
	out := map[string]int64{"portal": a.clients.Load()}
	if a.smtp != nil {
		out["smtp"] = a.smtp.Classical()
	}
	if a.Portal != nil {
		out["oidc"] = a.Portal.ClassicalOIDC()
	}
	return out
}

// parseProxies reads trusted proxies given as addresses or prefixes.
func parseProxies(list []string) ([]netip.Prefix, error) {
	var out []netip.Prefix
	for _, s := range list {
		if p, err := netip.ParsePrefix(s); err == nil {
			out = append(out, p.Masked())
			continue
		}
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("access.portal.trusted_proxies: %q is not an address or prefix", s)
		}
		out = append(out, netip.PrefixFrom(a, a.BitLen()))
	}
	return out, nil
}

// readSecret reads a secret file of at most 4 KiB, without trailing line breaks.
func readSecret(path string) (string, error) {
	if path == "" {
		return "", errors.New("secret file is required")
	}
	b, err := fsutil.ReadLimited(path, 4<<10, os.FileMode(0o077))
	if err != nil {
		return "", fmt.Errorf("secret file: %w", err)
	}
	return strings.TrimRight(string(b), "\r\n"), nil
}
