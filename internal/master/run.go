package master

import (
	"context"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

const (
	keySignName   = "signing"
	dbFileName    = "master.db"
	keysDirName   = "keys"
	serverTimeout = 10 * time.Second
)

// Paths of the files under the data directory.
func dbPath(cfg Config) string  { return filepath.Join(cfg.DataDir, dbFileName) }
func keysDir(cfg Config) string { return filepath.Join(cfg.DataDir, keysDirName) }

// Init creates the CA, the master signing key and the database of a new master. It refuses to run again on an
// initialised data directory, because a second CA would orphan every issued certificate. The database is opened
// and checked before any key is written, so a failed database step leaves no key files behind.
func Init(ctx context.Context, cfg Config, passphrase []byte) error {
	if err := cfg.Validate(); err != nil {
		return err
	}
	if err := fsutil.EnsurePrivateDir(cfg.DataDir); err != nil {
		return err
	}
	if err := fsutil.EnsurePrivateDir(keysDir(cfg)); err != nil {
		return err
	}
	ks, err := pki.NewFileKeyStore(keysDir(cfg), passphrase)
	if err != nil {
		return err
	}
	if _, err := pki.LoadCA(ctx, ks); err == nil {
		return errors.New("master already initialised")
	}
	st, err := openInitStore(ctx, cfg)
	if err != nil {
		return err
	}
	fail := func(err error) error {
		_ = st.Close()
		return err
	}
	ca, err := pki.NewCA(cfg.MasterID)
	if err != nil {
		return fail(err)
	}
	if err := pki.SaveCA(ctx, ks, ca); err != nil {
		return fail(err)
	}
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		return fail(err)
	}
	if err := ks.Store(ctx, keySignName, kp.Seed()); err != nil {
		return fail(err)
	}
	if cfg.Postgres.Enabled() {
		bind, ok := st.(store.StateInserter)
		if !ok {
			return fail(errors.New("the PostgreSQL store cannot bind the database"))
		}
		// An insert, not an upsert: a racing Init that got past the check above loses here and changes nothing.
		if err := bind.InsertState(ctx, keyIDState, kp.Public().KeyID()); err != nil {
			if errors.Is(err, store.ErrExists) {
				return fail(errors.New("master already initialised: the database holds a key binding"))
			}
			return fail(err)
		}
	}
	return st.Close()
}

// OpenKeys loads the CA and the signing key of an initialised data directory.
func OpenKeys(ctx context.Context, cfg Config, passphrase []byte) (*pki.CA, *sign.KeyPair, error) {
	ks, err := pki.NewFileKeyStore(keysDir(cfg), passphrase)
	if err != nil {
		return nil, nil, err
	}
	ca, err := pki.LoadCA(ctx, ks)
	if err != nil {
		return nil, nil, fmt.Errorf("load ca: %w", err)
	}
	seed, err := ks.Load(ctx, keySignName)
	if err != nil {
		return nil, nil, fmt.Errorf("load signing key: %w", err)
	}
	kp, err := sign.NewKeyPair(seed)
	if err != nil {
		return nil, nil, err
	}
	return ca, kp, nil
}

// Open opens an initialised master: store, keys, state and startup adjustment. The listeners are started by Serve
// calls and the jobs by RunJobs. With PostgreSQL, Open first waits for the leader lock and calls standby once while
// another instance holds it. It returns nil, nil if ctx ends during that wait.
func Open(ctx context.Context, cfg Config, passphrase []byte, standby func()) (*Master, error) {
	ca, kp, err := OpenKeys(ctx, cfg, passphrase)
	if err != nil {
		return nil, err
	}
	st, lead, err := runStore(ctx, cfg, kp, standby)
	if err != nil || st == nil {
		return nil, err
	}
	m, err := New(Options{Config: cfg, Store: st, Keys: kp, CA: ca})
	if err != nil {
		_ = st.Close()
		return nil, err
	}
	m.lost = lead.Lost()
	if err := m.IssueServerCert(); err != nil {
		_ = st.Close()
		return nil, err
	}
	m.readOwnAddrs()
	if _, err := m.runAdjust(ctx, "", "startup"); err != nil {
		_ = st.Close()
		return nil, err
	}
	return m, nil
}

// IssueServerCert issues a new server certificate for the listeners from the master's CA, with a new key. Clients
// trust it through the pinned CA. It runs at start and again by the renewal job.
func (m *Master) IssueServerCert() error {
	// A master identity carries the zone placeholder "-" (see pki).
	id := pki.Identity{Master: m.cfg.MasterID, Role: pki.RoleMaster, Zone: "-", ID: m.cfg.MasterID}
	dns, ips := splitServerNames(m.cfg.ServerNames)
	der, key, err := m.ca.IssueServer(id, dns, ips, pki.ServerCertValidity)
	if err != nil {
		return err
	}
	// The CA follows the leaf: enrollment clients pin it and need it in the chain.
	if err := m.server.Set(der, key, m.ca.DER()); err != nil {
		return err
	}
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return err
	}
	m.mu.Lock()
	m.serverNotAfter = c.NotAfter
	m.mu.Unlock()
	return nil
}

// splitServerNames separates the names of the server certificate: IP literals become IP addresses, which clients
// that connect by address need; everything else is a DNS name.
func splitServerNames(names []string) ([]string, []netip.Addr) {
	var dns []string
	var ips []netip.Addr
	for _, n := range names {
		if a, err := netip.ParseAddr(n); err == nil {
			ips = append(ips, a)
			continue
		}
		dns = append(dns, n)
	}
	return dns, ips
}

// caPool trusts exactly the CA of the master.
func (m *Master) caPool() (*x509.CertPool, error) {
	ca, err := x509.ParseCertificate(m.ca.DER())
	if err != nil {
		return nil, err
	}
	p := x509.NewCertPool()
	p.AddCert(ca)
	return p, nil
}

// ServeClients serves the mutual TLS listener until ctx ends. Only ML-DSA-65 client certificates from the CA are
// accepted, and only the post-quantum key exchange (see pki).
func (m *Master) ServeClients(ctx context.Context, ln net.Listener) error {
	pool, err := m.caPool()
	if err != nil {
		return err
	}
	return m.serveTLS(ctx, ln, pki.StrictServerConfig(m.server, pool), m.clientRoutes())
}

// ServeEnroll serves the enrollment listener: server TLS only, the client is authenticated by its token.
func (m *Master) ServeEnroll(ctx context.Context, ln net.Listener) error {
	return m.serveTLS(ctx, ln, pki.EnrollServerConfig(m.server), m.EnrollHandler())
}

// serveTLS runs an HTTP/2 server on ln. When ctx ends, all connections are closed; streams end with them.
func (m *Master) serveTLS(ctx context.Context, ln net.Listener, cfg *tls.Config, h http.Handler) error {
	lim := newLimitedListener(ln)
	lim.max, lim.maxPerKey = m.cfg.MaxConnections, m.cfg.MaxConnectionsPerIP
	ln = newHandshakeListener(lim, cfg, m.cfg.MaxConcurrentHandshakes)
	srv := &http.Server{
		Handler:           bodyDeadline(h),
		ReadHeaderTimeout: serverTimeout,
		IdleTimeout:       2 * time.Minute,
	}
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = srv.Close()
		case <-done:
		}
	}()
	// The handshakes already ran in the listener, so Serve only speaks HTTP/2 or HTTP/1.1 on the connections.
	err := srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// bodyReadTimeout bounds reading the body of one POST request, so that a trickled body cannot hold its handler.
const bodyReadTimeout = 30 * time.Second

// bodyDeadline sets a read deadline on each POST. It is set per request, not on the server, because the server's
// read deadline would also end the long-lived GET stream.
func bodyDeadline(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(bodyReadTimeout))
		}
		next.ServeHTTP(w, r)
	})
}

// ServeMetrics serves the metrics in Prometheus text format over plain HTTP. A listener that is not on loopback is
// refused unless it lies in admin_networks and a token file is configured; requests then need the token (as the
// reference does, metrics_listen).
func (m *Master) ServeMetrics(ctx context.Context, ln net.Listener) error {
	token, err := m.metricsToken(ln)
	if err != nil {
		return err
	}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", func(w http.ResponseWriter, r *http.Request) {
		if token != nil && subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), token) != 1 {
			w.Header().Set("WWW-Authenticate", "Bearer")
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "text/plain; version=0.0.4")
		m.refreshAccessMetrics()
		_, _ = m.met.WriteTo(w)
	})
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: serverTimeout}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err = srv.Serve(ln)
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// metricsToken checks the bind address of the metrics listener and returns the expected Authorization header, or
// nil on loopback, where no token is needed.
func (m *Master) metricsToken(ln net.Listener) ([]byte, error) {
	tcp, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("metrics listener is not TCP")
	}
	a, _ := netip.AddrFromSlice(tcp.IP)
	if a.Unmap().IsLoopback() {
		return nil, nil
	}
	if m.cfg.MetricsTokenFile == "" {
		return nil, errors.New("metrics_listen is not a loopback address: metrics_token_file is required")
	}
	inAdmin := false
	for _, p := range m.adminNet {
		if p.Contains(a.Unmap()) {
			inAdmin = true
		}
	}
	if !inAdmin {
		return nil, errors.New("metrics_listen is not a loopback address and not in admin_networks")
	}
	b, err := fsutil.ReadLimited(m.cfg.MetricsTokenFile, 4<<10, 0o077)
	if err != nil {
		return nil, fmt.Errorf("metrics token: %w", err)
	}
	return []byte("Bearer " + strings.TrimSpace(string(b))), nil
}

// Defaults of max_connections and max_connections_per_ip (IPv6: /64 per address). handshakeTimeout bounds a TLS
// handshake once its first byte arrived.
const (
	maxConnections   = 512
	maxConnsPerAddr  = 32
	handshakeTimeout = 10 * time.Second
)

// limitedListener refuses connections over the limits of the listener: max connections in total and maxPerKey per
// client address (IPv6: /64). The limits are set from the configuration by serveTLS.
type limitedListener struct {
	net.Listener
	max, maxPerKey int
	mu             sync.Mutex
	total          int
	perKey         map[netip.Prefix]int
}

func newLimitedListener(ln net.Listener) *limitedListener {
	return &limitedListener{Listener: ln, max: maxConnections, maxPerKey: maxConnsPerAddr,
		perKey: map[netip.Prefix]int{}}
}

func (l *limitedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		key, ok := remoteKey(c.RemoteAddr())
		l.mu.Lock()
		if !ok || l.total >= l.max || l.perKey[key] >= l.maxPerKey {
			l.mu.Unlock()
			_ = c.Close()
			continue
		}
		l.total++
		l.perKey[key]++
		l.mu.Unlock()
		return &countedConn{Conn: c, release: func() { l.release(key) }}, nil
	}
}

func (l *limitedListener) release(key netip.Prefix) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	l.perKey[key]--
	if l.perKey[key] == 0 {
		delete(l.perKey, key)
	}
}

// countedConn releases its slot of the listener once, when it is closed.
type countedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *countedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// remoteKey is the counting key of a peer address.
func remoteKey(a net.Addr) (netip.Prefix, bool) {
	ap, err := netip.ParseAddrPort(a.String())
	if err != nil {
		return netip.Prefix{}, false
	}
	return netset.Key(ap.Addr()), true
}
