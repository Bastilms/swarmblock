package bouncer

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"golang.org/x/time/rate"
)

// Timeouts of the own HTTP listeners.
const (
	headerTimeout = 10 * time.Second
	idleTimeout   = 60 * time.Second
	maxHeaderSize = 16 << 10
	// rateKeysMax bounds the limiter map; when it is full the limiters restart. Shortcut: a flood of distinct
	// sources can reset the limits, which the per-source connection limit still bounds.
	rateKeysMax = 10_000
	// maxConnsTotal bounds the open connections of one listener over all sources.
	maxConnsTotal = 512
)

// limitKey is the key of connection and request limits: an IPv4 address, or the /64 of an IPv6 address.
func limitKey(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 32)
	}
	return netip.PrefixFrom(a, 64).Masked()
}

// connLimiter refuses connections from outside allowed (when set) and beyond max per limit key. Both happen
// before the handshake.
type connLimiter struct {
	net.Listener
	max     int
	allowed []netip.Prefix
	mu      sync.Mutex
	n       map[netip.Prefix]int
	total   int
}

func newConnLimiter(l net.Listener, max int, allowed []netip.Prefix) *connLimiter {
	return &connLimiter{Listener: l, max: max, allowed: allowed, n: make(map[netip.Prefix]int)}
}

func (c *connLimiter) Accept() (net.Conn, error) {
	for {
		conn, err := c.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ap, ok := conn.RemoteAddr().(*net.TCPAddr)
		if !ok {
			_ = conn.Close()
			continue
		}
		if len(c.allowed) > 0 && !containsAddr(c.allowed, ap.AddrPort().Addr().Unmap()) {
			_ = conn.Close()
			continue
		}
		key := limitKey(ap.AddrPort().Addr())
		if !c.take(key) {
			_ = conn.Close()
			continue
		}
		return &trackedConn{Conn: conn, release: func() { c.give(key) }}, nil
	}
}

func (c *connLimiter) take(key netip.Prefix) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.n[key] >= c.max || c.total >= maxConnsTotal {
		return false
	}
	c.n[key]++
	c.total++
	return true
}

func (c *connLimiter) give(key netip.Prefix) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.total--
	if c.n[key] <= 1 {
		delete(c.n, key)
		return
	}
	c.n[key]--
}

type trackedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (t *trackedConn) Close() error {
	t.once.Do(t.release)
	return t.Conn.Close()
}

// rateLimiter allows perMin requests per key, with a burst of perMin.
type rateLimiter struct {
	mu     sync.Mutex
	perMin int
	m      map[string]*rate.Limiter
}

func newRateLimiter(perMin int) *rateLimiter {
	return &rateLimiter{perMin: perMin, m: make(map[string]*rate.Limiter)}
}

// allow spends one request of key. A limit of 0 or less disables the limit.
func (r *rateLimiter) allow(key string) bool {
	if r.perMin <= 0 {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	l, ok := r.m[key]
	if !ok {
		if len(r.m) >= rateKeysMax {
			r.m = make(map[string]*rate.Limiter)
		}
		l = rate.NewLimiter(rate.Limit(float64(r.perMin)/60), r.perMin)
		r.m[key] = l
	}
	return l.Allow()
}

// serveTLS serves handler on addr until ctx ends. cfg must carry the certificate (GetCertificate) and the
// client-certificate policy. Connections from outside allowed (if any) and beyond maxConns per source key are
// closed before the handshake.
func serveTLS(ctx context.Context, addr string, cfg *tls.Config, maxConns int, allowed []netip.Prefix, h http.Handler) error {
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	srv := &http.Server{Handler: h, TLSConfig: cfg, ReadHeaderTimeout: headerTimeout,
		IdleTimeout: idleTimeout, MaxHeaderBytes: maxHeaderSize}
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	err = srv.ServeTLS(newConnLimiter(l, maxConns, allowed), "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}

// sourceOf returns the address of the peer of a request.
func sourceOf(r *http.Request) (netip.Addr, error) {
	ap, err := netip.ParseAddrPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	return ap.Addr().Unmap(), nil
}
