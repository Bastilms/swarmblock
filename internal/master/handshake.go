package master

import (
	"crypto/tls"
	"net"
	"net/netip"
	"sync"
	"time"
)

// maxHandshakesPerSource bounds the handshakes in progress from one source (IPv6: /64). Surplus connections are
// closed at once, so that a source with silent connections cannot hold the slots of the others.
const maxHandshakesPerSource = 4

// firstByteTimeout is how long a connection may stay silent before its first byte; the full handshake then gets
// handshakeTimeout.
const firstByteTimeout = 3 * time.Second

// handshakeListener runs the TLS handshakes of accepted connections, at most limit at a time. The accept loop never
// waits for a slot: a connection beyond a limit is closed at once. Accept returns only completed handshakes.
type handshakeListener struct {
	net.Listener
	cfg    *tls.Config
	limit  int
	mu     sync.Mutex
	total  int
	perKey map[netip.Prefix]int
	ready  chan *tls.Conn
	done   chan struct{}
	once   sync.Once
	err    error // set before done is closed, if the inner listener failed
}

func newHandshakeListener(ln net.Listener, cfg *tls.Config, limit int) *handshakeListener {
	h := &handshakeListener{Listener: ln, cfg: cfg, limit: limit, perKey: map[netip.Prefix]int{},
		ready: make(chan *tls.Conn), done: make(chan struct{})}
	go h.acceptLoop()
	return h
}

// acceptLoop takes raw connections and starts a handshake for each one that gets a slot.
func (h *handshakeListener) acceptLoop() {
	for {
		raw, err := h.Listener.Accept()
		if err != nil {
			h.stop(err)
			return
		}
		key, ok := remoteKey(raw.RemoteAddr())
		if !ok || !h.take(key) {
			_ = raw.Close()
			continue
		}
		go h.handshake(raw, key)
	}
}

// take reserves a handshake slot for key without waiting.
func (h *handshakeListener) take(key netip.Prefix) bool {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.total >= h.limit || h.perKey[key] >= maxHandshakesPerSource {
		return false
	}
	h.total++
	h.perKey[key]++
	return true
}

func (h *handshakeListener) release(key netip.Prefix) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.total--
	if h.perKey[key]--; h.perKey[key] == 0 {
		delete(h.perKey, key)
	}
}

func (h *handshakeListener) handshake(raw net.Conn, key netip.Prefix) {
	defer h.release(key)
	_ = raw.SetDeadline(time.Now().Add(firstByteTimeout))
	tc := tls.Server(&firstByteConn{Conn: raw}, h.cfg)
	if err := tc.Handshake(); err != nil {
		_ = raw.Close()
		return
	}
	_ = raw.SetDeadline(time.Time{})
	select {
	case h.ready <- tc:
	case <-h.done:
		_ = tc.Close()
	}
}

// firstByteConn extends the deadline from the short first-byte wait to the full handshake timeout.
type firstByteConn struct {
	net.Conn
	once sync.Once
}

func (c *firstByteConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.once.Do(func() { _ = c.Conn.SetDeadline(time.Now().Add(handshakeTimeout)) })
	}
	return n, err
}

// Accept returns the next connection whose handshake completed.
func (h *handshakeListener) Accept() (net.Conn, error) {
	select {
	case c := <-h.ready:
		return c, nil
	case <-h.done:
		if h.err != nil {
			return nil, h.err
		}
		return nil, net.ErrClosed
	}
}

// Close stops accepting and closes the inner listener. It is safe to call more than once.
func (h *handshakeListener) Close() error { return h.stop(nil) }

// stop records cause, if any, before done is closed, so that Accept reads it after the close (happens-before).
func (h *handshakeListener) stop(cause error) error {
	var err error
	h.once.Do(func() {
		h.err = cause
		close(h.done)
		err = h.Listener.Close()
	})
	return err
}
