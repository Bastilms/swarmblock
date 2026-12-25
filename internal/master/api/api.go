// Package api is the admin API and the web panel of a master (ADR-0015, ADR-0018, ADR-0024).
//
// Every route is listed once in the table of routes.go; the mux is registered from that table. Each
// request passes the source filter, then authentication, write checks, zone and role checks (routes.go),
// then the handler. Errors leave as JSON {"error": code, "message": hint}.
package api

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Options are the settings of the admin listener, checked by New.
type Options struct {
	Store    store.Store
	Master   *master.Master // the administration functions of the master
	Keys     pki.KeyStore   // holds the key that seals TOTP secrets
	MasterID string
	Listen   netip.AddrPort
	// CertFile and KeyFile enable HTTPS with Go's TLS defaults. Without them the listener is plain HTTP and
	// must be on a loopback address.
	CertFile, KeyFile string
	// AllowedNetworks may contain the non-loopback Listen address (admin_allowed_networks).
	AllowedNetworks []netip.Prefix
	// AllowedOrigins are the origins that may log in and write (admin_allowed_origins).
	AllowedOrigins []string
	// TrustedProxies are the peers whose X-Forwarded-For header counts (admin_trusted_proxies).
	TrustedProxies []netip.Prefix
	// AllowedSources are the client addresses that may connect; empty means loopback and AllowedNetworks.
	AllowedSources []netip.Prefix
	// PanelDir is the built web panel (admin_panel_dir); empty serves no panel.
	PanelDir string
	Limits   Limits
}

// Limits are the budgets of failed logins and of writes, per minute with a burst.
type Limits struct {
	AuthFailPerMinute, AuthFailBurst int // per source address
	NameFailPerMinute, NameFailBurst int // per user name and network, and per name for unknown addresses
	WritePerMinute, WriteBurst       int // per source address and per principal
}

// Server is the admin API. It is an http.Handler; Serve runs it on Options.Listen.
type Server struct {
	st        store.Store
	m         *master.Master
	seal      *sealer
	masterID  string
	listen    netip.AddrPort
	tlsConfig *tls.Config // nil for plain HTTP
	origins   map[string]bool
	trusted   []netip.Prefix
	sources   []netip.Prefix
	panel     *os.Root // nil if no panel is configured
	mux       *http.ServeMux
	guard     *guard
	hashSlots chan struct{}
	dummyHash string // compared against for unknown users, so that timing does not tell them apart
	now       func() time.Time

	classical atomic.Int64
}

const (
	hashConcurrency = 4
	hashWait        = 2 * time.Second
	housekeeping    = 5 * time.Minute
	shutdownWait    = 10 * time.Second
	maxConfigFile   = 1 << 20
	csp             = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)

// New checks the options and prepares the server. It creates the TOTP sealing key in Keys on first use.
func New(ctx context.Context, opt Options) (*Server, error) {
	if opt.Store == nil || opt.Keys == nil || opt.Master == nil {
		return nil, errors.New("admin api: store, master and key store are required")
	}
	addr := opt.Listen.Addr().Unmap()
	if !addr.IsLoopback() && !containsAddr(opt.AllowedNetworks, addr) {
		return nil, fmt.Errorf("admin listen %s is not loopback and not inside admin_allowed_networks", opt.Listen)
	}
	if (opt.CertFile == "") != (opt.KeyFile == "") {
		return nil, errors.New("admin api: certificate and key file must be set together")
	}
	if opt.CertFile == "" && !addr.IsLoopback() {
		return nil, fmt.Errorf("admin listen %s without certificate: plain HTTP is allowed on loopback only", opt.Listen)
	}
	l := opt.Limits
	if l.AuthFailPerMinute <= 0 || l.AuthFailBurst <= 0 || l.NameFailPerMinute <= 0 || l.NameFailBurst <= 0 ||
		l.WritePerMinute <= 0 || l.WriteBurst <= 0 {
		return nil, errors.New("admin api: limits must be > 0")
	}
	tlsCfg, err := loadTLS(opt.CertFile, opt.KeyFile)
	if err != nil {
		return nil, err
	}
	origins, err := parseOrigins(opt.AllowedOrigins)
	if err != nil {
		return nil, err
	}
	panel, err := openPanel(opt.PanelDir)
	if err != nil {
		return nil, err
	}
	key, err := totpKey(ctx, opt.Keys)
	if err != nil {
		return nil, err
	}
	seal, err := newSealer(key)
	if err != nil {
		return nil, err
	}
	dummy, err := hashPassword("placeholder for unknown users")
	if err != nil {
		return nil, err
	}
	sources := opt.AllowedSources
	if len(sources) == 0 {
		sources = append([]netip.Prefix{netip.MustParsePrefix("127.0.0.0/8"), netip.MustParsePrefix("::1/128")},
			opt.AllowedNetworks...)
	}
	s := &Server{
		st:        opt.Store,
		m:         opt.Master,
		seal:      seal,
		masterID:  opt.MasterID,
		listen:    opt.Listen,
		tlsConfig: tlsCfg,
		origins:   origins,
		trusted:   opt.TrustedProxies,
		sources:   sources,
		panel:     panel,
		guard:     newGuard(l),
		hashSlots: make(chan struct{}, hashConcurrency),
		dummyHash: dummy,
		now:       time.Now,
	}
	if tlsCfg != nil {
		tlsCfg.VerifyConnection = s.checkKeyExchange
	}
	mux, err := s.buildMux()
	if err != nil {
		return nil, err
	}
	s.mux = mux
	return s, nil
}

// Serve listens on Options.Listen and serves until ctx ends.
func (s *Server) Serve(ctx context.Context) error {
	ln, err := net.Listen("tcp", s.listen.String())
	if err != nil {
		return fmt.Errorf("admin listen: %w", err)
	}
	srv := &http.Server{
		Handler:           s,
		TLSConfig:         s.tlsConfig,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go s.housekeep(ctx)
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), shutdownWait)
		defer cancel()
		if err := srv.Shutdown(sctx); err != nil {
			slog.Warn("admin api shutdown", "error", err)
		}
	}()
	if s.tlsConfig != nil {
		err = srv.ServeTLS(ln, "", "")
	} else {
		err = srv.Serve(ln)
	}
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// ServeHTTP runs the source filter, logs the request and dispatches it.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	sw := &statusWriter{ResponseWriter: w, status: http.StatusOK}
	setSecurityHeaders(sw.Header())
	ip, invalid := clientIP(r.RemoteAddr, r.Header, s.trusted)
	switch {
	case invalid:
		// Not counted: an attacker must not get the proxy address blocked.
		slog.Warn("admin api: invalid X-Forwarded-For from trusted proxy")
		writeError(sw, errBadRequest("invalid X-Forwarded-For header"))
	case !containsAddr(s.sources, ip):
		slog.Warn("admin api: source address not allowed", "client", ip)
		writeError(sw, errForbidden())
	default:
		s.mux.ServeHTTP(sw, r.WithContext(withIP(r.Context(), ip)))
	}
	slog.Info("admin request", "method", r.Method, "path", r.URL.Path, "status", sw.status,
		"ms", time.Since(start).Milliseconds(), "client", ip)
}

// housekeep prunes expired sessions and failure budgets until ctx ends.
func (s *Server) housekeep(ctx context.Context) {
	t := time.NewTicker(housekeeping)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			now := s.now()
			if _, err := s.st.PruneSessions(ctx, now.UnixMilli(), now.Add(-sessionIdle).UnixMilli()); err != nil {
				slog.Warn("admin api: cannot prune sessions", "error", err)
			}
			s.guard.prune(now)
		}
	}
}

// checkKeyExchange counts TLS connections without the post-quantum key exchange and logs the first one.
// The browser path prefers post-quantum key exchange but does not require it.
func (s *Server) checkKeyExchange(cs tls.ConnectionState) error {
	if cs.CurveID == tls.X25519MLKEM768 {
		return nil
	}
	s.m.Metrics().CountClassical("admin")
	if s.classical.Add(1) == 1 {
		slog.Warn("admin api: TLS connection without post-quantum key exchange", "curve", cs.CurveID.String())
	}
	return nil
}

// ClassicalTLSConnections is the number of TLS handshakes without the post-quantum key exchange.
func (s *Server) ClassicalTLSConnections() int64 { return s.classical.Load() }

func (s *Server) buildMux() (*http.ServeMux, error) {
	rts := routes(s)
	if err := checkRoutes(rts); err != nil {
		return nil, err
	}
	mux := http.NewServeMux()
	for _, rt := range rts {
		mux.HandleFunc(rt.method+" "+rt.path, s.wrap(rt))
	}
	mux.HandleFunc("/api/", s.apiMiss)
	mux.HandleFunc("/", s.servePanel)
	return mux, nil
}

// apiMiss answers unknown API paths with 404, and known paths with another method with 405.
func (s *Server) apiMiss(w http.ResponseWriter, r *http.Request) {
	var allow []string
	for _, m := range []string{http.MethodGet, http.MethodPost, http.MethodPut, http.MethodDelete} {
		if m == r.Method {
			continue
		}
		probe := r.Clone(r.Context())
		probe.Method = m
		if _, pattern := s.mux.Handler(probe); pattern != "" && pattern != "/api/" && pattern != "/" {
			allow = append(allow, m)
		}
	}
	if len(allow) > 0 {
		w.Header().Set("Allow", strings.Join(allow, ", "))
		writeError(w, errMethodNotAllowed())
		return
	}
	writeError(w, errNotFound())
}

func setSecurityHeaders(h http.Header) {
	h.Set("Content-Security-Policy", csp)
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Strict-Transport-Security", "max-age=31536000")
	h.Set("Cross-Origin-Opener-Policy", "same-origin")
	h.Set("Cache-Control", "no-store")
}

type statusWriter struct {
	http.ResponseWriter
	status int
}

func (w *statusWriter) WriteHeader(code int) {
	w.status = code
	w.ResponseWriter.WriteHeader(code)
}

// writeJSON writes v as the response body with status code.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decodeJSON reads one JSON value of at most the route's body limit. Unknown fields are rejected.
func decodeJSON(r *http.Request, v any) error {
	return decodeBody(r.Body, v)
}

// decodeOptionalJSON is decodeJSON for bodies that may be empty; an empty body leaves v unchanged.
func decodeOptionalJSON(r *http.Request, v any) error {
	raw, err := readBody(r)
	if err != nil || len(bytes.TrimSpace(raw)) == 0 {
		return err
	}
	return decodeBody(bytes.NewReader(raw), v)
}

// readBody reads the whole body, which the route already limits.
func readBody(r *http.Request) ([]byte, error) {
	raw, err := io.ReadAll(r.Body)
	if err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return nil, errPayloadTooLarge()
		}
		return nil, errBadRequest("invalid JSON body")
	}
	return raw, nil
}

func decodeBody(body io.Reader, v any) error {
	dec := json.NewDecoder(body)
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		var tooLarge *http.MaxBytesError
		if errors.As(err, &tooLarge) {
			return errPayloadTooLarge()
		}
		return errBadRequest("invalid JSON body")
	}
	if err := dec.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return errBadRequest("invalid JSON body")
	}
	return nil
}

// health is the handler of /api/v1/health.
func (s *Server) health(c *call) error {
	return c.json(http.StatusOK, map[string]string{"status": "ok", "master_id": s.masterID})
}

// openPanel opens the panel directory; symlinks leaving it are refused by os.Root.
func openPanel(dir string) (*os.Root, error) {
	if dir == "" {
		return nil, nil
	}
	fi, err := os.Stat(dir)
	if err != nil || !fi.IsDir() {
		return nil, fmt.Errorf("admin_panel_dir %q is not an existing directory", dir)
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("admin_panel_dir: %w", err)
	}
	return root, nil
}

func loadTLS(certFile, keyFile string) (*tls.Config, error) {
	if certFile == "" {
		return nil, nil
	}
	certPEM, err := fsutil.ReadLimited(certFile, maxConfigFile, fsutil.ForbidTrust)
	if err != nil {
		return nil, fmt.Errorf("admin certificate: %w", err)
	}
	keyPEM, err := fsutil.ReadLimited(keyFile, maxConfigFile, fsutil.ForbidSecret)
	if err != nil {
		return nil, fmt.Errorf("admin key: %w", err)
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, fmt.Errorf("admin certificate and key: %w", err)
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{pair},
		NextProtos:   []string{"h2", "http/1.1"},
	}, nil
}

// parseOrigins normalises the configured origins to scheme://host[:port] in lower case.
func parseOrigins(list []string) (map[string]bool, error) {
	out := make(map[string]bool, len(list))
	for _, o := range list {
		u, err := url.Parse(o)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" ||
			(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.User != nil {
			return nil, fmt.Errorf("admin_allowed_origins: %q is not an origin", o)
		}
		out[strings.ToLower(u.Scheme+"://"+u.Host)] = true
	}
	return out, nil
}

// totpKey returns the key that seals TOTP secrets, creating it in the key store on first start.
func totpKey(ctx context.Context, ks pki.KeyStore) ([]byte, error) {
	key, err := ks.Load(ctx, totpKeyName)
	if errors.Is(err, os.ErrNotExist) {
		key, err = randomBytes(32)
		if err != nil {
			return nil, err
		}
		if err := ks.Store(ctx, totpKeyName, key); err != nil {
			return nil, fmt.Errorf("create totp key: %w", err)
		}
		slog.Warn("key entry created; if this master had one before, the two-factor secrets of the users no longer work",
			"entry", totpKeyName)
	} else if err != nil {
		return nil, fmt.Errorf("load totp key: %w", err)
	}
	if len(key) != 32 {
		return nil, errors.New("totp key must be 32 bytes")
	}
	return key, nil
}

const totpKeyName = "admin-totp"

func containsAddr(nets []netip.Prefix, ip netip.Addr) bool {
	for _, n := range nets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

type ipKey struct{}

func withIP(ctx context.Context, ip netip.Addr) context.Context {
	return context.WithValue(ctx, ipKey{}, ip)
}

// ipOf is the client address resolved by ServeHTTP.
func ipOf(r *http.Request) netip.Addr {
	ip, _ := r.Context().Value(ipKey{}).(netip.Addr)
	return ip
}
