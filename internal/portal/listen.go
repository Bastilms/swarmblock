package portal

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// ClassicalCount is the number of portal connections that used a classical key exchange. The browser path is
// an external path: such connections are allowed and counted, not refused (ADR-0026 to ADR-0029).
type ClassicalCount struct {
	n atomic.Int64
}

// Load returns the count.
func (c *ClassicalCount) Load() int64 { return c.n.Load() }

const (
	// maxConnsPerIP bounds the open connections of one client (address, or /64 of an IPv6 address).
	maxConnsPerIP = 32
	// maxConns bounds all open connections of the portal listener.
	maxConns = 512
	// certCheckEvery is how often the files of the server certificate are looked at.
	certCheckEvery = time.Minute
	// maxPEMBytes bounds one PEM file of the portal certificate.
	maxPEMBytes = 64 << 10
)

// Certs is the server certificate of the portal, read from files. A reload replaces it without a restart.
// Handshakes read the current certificate atomically: a reload that hangs or fails never blocks them.
type Certs struct {
	certFile, keyFile string
	cur               atomic.Pointer[tls.Certificate]
	mu                sync.Mutex // serializes reloads only
	stamp             [sha256.Size]byte
}

// readPair reads both files and returns the pair and a digest of their contents. Changes are detected by content,
// so a replacement within the same second of the same size is seen too.
func readPair(certFile, keyFile string) (tls.Certificate, [sha256.Size]byte, error) {
	var none [sha256.Size]byte
	certPEM, err := fsutil.ReadLimited(certFile, maxPEMBytes, 0)
	if err != nil {
		return tls.Certificate{}, none, err
	}
	keyPEM, err := fsutil.ReadLimited(keyFile, maxPEMBytes, 0)
	if err != nil {
		return tls.Certificate{}, none, err
	}
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, none, err
	}
	return pair, sha256.Sum256(append(certPEM, keyPEM...)), nil
}

// LoadCerts reads the certificate and key files.
func LoadCerts(certFile, keyFile string) (*Certs, error) {
	pair, stamp, err := readPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	c := &Certs{certFile: certFile, keyFile: keyFile, stamp: stamp}
	c.cur.Store(&pair)
	return c, nil
}

// GetCertificate returns the current certificate; it is the tls.Config hook of the portal.
func (c *Certs) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	return c.cur.Load(), nil
}

// Reload reads the files and replaces the certificate if their contents changed. A failed or hanging read keeps
// the current certificate; it reports whether the certificate was replaced.
func (c *Certs) Reload() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	pair, stamp, err := readPair(c.certFile, c.keyFile)
	if err != nil {
		slog.Warn("portal certificate not reloaded", "err", err)
		return false
	}
	if stamp == c.stamp {
		return false
	}
	c.cur.Store(&pair)
	c.stamp = stamp
	slog.Info("portal certificate reloaded")
	return true
}

// ipLimit bounds the open connections of the listener: per client (an IPv4 address or the /64 of an IPv6 address)
// and in total. A connection from a trusted proxy counts in the total only, since all its clients share the proxy's
// address. Connections beyond a bound are closed at once.
type ipLimit struct {
	net.Listener
	proxies []netip.Prefix
	mu      sync.Mutex
	open    map[string]int // by client key; not used for trusted proxies
	total   int
}

func (l *ipLimit) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		ip := netip.IPv4Unspecified()
		if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
			ip = ap.Addr().Unmap()
		}
		release, ok := l.take(ip)
		if !ok {
			_ = c.Close()
			continue
		}
		return &trackedConn{Conn: c, release: release}, nil
	}
}

// take admits a connection from ip and returns the function that releases its slot.
func (l *ipLimit) take(ip netip.Addr) (func(), bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= maxConns {
		return nil, false
	}
	perClient := !trusted(l.proxies, ip)
	key := ""
	if perClient {
		key = ipKey(ip)
		if l.open[key] >= maxConnsPerIP {
			return nil, false
		}
		l.open[key]++
	}
	l.total++
	return func() { l.drop(key, perClient) }, true
}

func (l *ipLimit) drop(key string, perClient bool) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if perClient {
		if l.open[key]--; l.open[key] <= 0 {
			delete(l.open, key)
		}
	}
}

// trackedConn releases its slot once, when it is closed.
type trackedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *trackedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}

// Serve runs the portal on ln with TLS 1.2 or 1.3 and Go's defaults. The certificate is reloaded when its files
// change. It returns when ctx ends.
// proxies are the trusted proxies of the portal (see Config.TrustedProxies).
func Serve(ctx context.Context, ln net.Listener, h http.Handler, certs *Certs, count *ClassicalCount, proxies []netip.Prefix) error {
	tlsCfg := &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: certs.GetCertificate,
		VerifyConnection: func(cs tls.ConnectionState) error {
			if !pki.IsPostQuantum(cs) {
				if count != nil {
					count.n.Add(1)
				}
				slog.Warn("portal connection used a classical key exchange")
			}
			return nil
		},
	}
	srv := &http.Server{
		Handler:           h,
		TLSConfig:         tlsCfg,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	go func() {
		t := time.NewTicker(certCheckEvery)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				_ = srv.Close()
				return
			case <-t.C:
				certs.Reload()
			}
		}
	}()
	err := srv.ServeTLS(&ipLimit{Listener: ln, proxies: proxies, open: map[string]int{}}, "", "")
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
