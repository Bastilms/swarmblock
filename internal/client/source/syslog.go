package source

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"

	"golang.org/x/time/rate"
)

// SyslogConfig configures the syslog receiver. Only TCP is supported: UDP senders can forge their address.
type SyslogConfig struct {
	Allowed          []netip.Addr // permitted senders; others are disconnected
	TLS              *tls.Config  // nil: plaintext. With ClientAuth RequireAndVerifyClientCert and ClientCAs: SyslogTLS trust
	PQOnly           bool         // TLS only: accept only X25519MLKEM768 as key exchange
	MaxMessage       int          // bytes per message; default 8 KiB
	RatePerSec       int          // messages per second and sender; default 500
	MaxConns         int          // simultaneous connections; default 64
	IdleTimeout      time.Duration
	HandshakeTimeout time.Duration
}

// Syslog receives syslog messages over TCP.
type Syslog struct {
	cfg      SyslogConfig
	tlsCfg   *tls.Config
	trust    Trust
	limiters map[netip.Addr]*rate.Limiter
	// Classical counts accepted TLS connections that used a classical key exchange.
	Classical atomic.Uint64
	warned    sync.Map // sender -> struct{}; each sender is logged once
}

// Frame kinds of RFC 6587 framing.
type frameKind int

const (
	frameMessage frameKind = iota
	frameSkipped           // empty or overlong line
	frameEOF
	frameViolation // invalid octet count: the connection is closed
)

// NewSyslog validates the configuration and prepares the TLS settings: TLS 1.3 only, X25519MLKEM768 first
// with X25519 as fallback, or X25519MLKEM768 alone with PQOnly.
func NewSyslog(cfg SyslogConfig) (*Syslog, error) {
	if len(cfg.Allowed) == 0 {
		return nil, errors.New("syslog: allowed senders must not be empty")
	}
	if cfg.MaxMessage == 0 {
		cfg.MaxMessage = 8 << 10
	}
	if cfg.RatePerSec == 0 {
		cfg.RatePerSec = 500
	}
	if cfg.MaxConns == 0 {
		cfg.MaxConns = 64
	}
	if cfg.IdleTimeout == 0 {
		cfg.IdleTimeout = 5 * time.Minute
	}
	if cfg.HandshakeTimeout == 0 {
		cfg.HandshakeTimeout = 10 * time.Second
	}
	s := &Syslog{cfg: cfg, trust: SyslogPlain, limiters: make(map[netip.Addr]*rate.Limiter)}
	for _, ip := range cfg.Allowed {
		s.limiters[ip.Unmap()] = rate.NewLimiter(rate.Limit(cfg.RatePerSec), cfg.RatePerSec)
	}
	if cfg.TLS != nil {
		tc := cfg.TLS.Clone()
		tc.MinVersion = tls.VersionTLS13
		tc.MaxVersion = tls.VersionTLS13
		tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768, tls.X25519}
		if cfg.PQOnly {
			tc.CurvePreferences = []tls.CurveID{tls.X25519MLKEM768}
		}
		if len(tc.Certificates) == 0 {
			return nil, errors.New("syslog: TLS without certificate")
		}
		if tc.ClientAuth == tls.RequireAndVerifyClientCert {
			if tc.ClientCAs == nil {
				return nil, errors.New("syslog: client certificates without client CA")
			}
			s.trust = SyslogTLS
		}
		s.tlsCfg = tc
	}
	return s, nil
}

// Run accepts connections on ln until ctx ends.
func (s *Syslog) Run(ctx context.Context, ln net.Listener, out chan<- Line) error {
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()
	sem := make(chan struct{}, s.cfg.MaxConns)
	var wg sync.WaitGroup
	defer wg.Wait()
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			slog.Warn("syslog accept failed", "error", err)
			select {
			case <-ctx.Done():
				return nil
			case <-time.After(100 * time.Millisecond):
			}
			continue
		}
		ip, ok := remoteIP(conn)
		if !ok || s.limiters[ip] == nil {
			slog.Debug("syslog sender not allowed", "sender", ip)
			_ = conn.Close()
			continue
		}
		select {
		case sem <- struct{}{}:
		default:
			slog.Warn("syslog connection limit reached", "sender", ip)
			_ = conn.Close()
			continue
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer func() { <-sem }()
			s.handle(ctx, conn, ip, out)
		}()
	}
}

func remoteIP(conn net.Conn) (netip.Addr, bool) {
	tcp, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		return netip.Addr{}, false
	}
	ip, ok := netip.AddrFromSlice(tcp.IP)
	return ip.Unmap(), ok
}

func (s *Syslog) handle(ctx context.Context, conn net.Conn, ip netip.Addr, out chan<- Line) {
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	c := conn
	if s.tlsCfg != nil {
		tc := tls.Server(conn, s.tlsCfg)
		_ = tc.SetDeadline(time.Now().Add(s.cfg.HandshakeTimeout))
		if err := tc.HandshakeContext(ctx); err != nil {
			slog.Debug("syslog TLS handshake failed", "sender", ip, "error", err)
			return
		}
		_ = tc.SetDeadline(time.Time{})
		if tc.ConnectionState().CurveID != tls.X25519MLKEM768 {
			s.Classical.Add(1)
			if _, seen := s.warned.LoadOrStore(ip, struct{}{}); !seen {
				slog.Warn("syslog sender uses classical key exchange", "sender", ip)
			}
		}
		c = tc
	}
	s.serve(ctx, c, ip, out)
}

func (s *Syslog) serve(ctx context.Context, c net.Conn, ip netip.Addr, out chan<- Line) {
	br := bufio.NewReaderSize(c, 16<<10)
	limiter := s.limiters[ip]
	for {
		_ = c.SetReadDeadline(time.Now().Add(s.cfg.IdleTimeout))
		kind, raw, err := readSyslogFrame(br, s.cfg.MaxMessage)
		if err != nil {
			slog.Debug("syslog read ended", "sender", ip, "error", err)
			return
		}
		switch kind {
		case frameEOF:
			return
		case frameViolation:
			slog.Warn("syslog framing violation, closing", "sender", ip)
			return
		case frameSkipped:
			continue
		}
		if !limiter.Allow() {
			continue // rate limit: the message is dropped, the connection stays open
		}
		app, msg, ok := parseSyslog(raw)
		if !ok {
			continue
		}
		if app == "" {
			app = "unknown"
		}
		l := Line{
			SourceID:   "syslog:" + app,
			Text:       msg,
			Fields:     map[string]string{"sender": ip.String()},
			ReceivedAt: time.Now(),
			Trust:      s.trust,
		}
		if err := send(ctx, out, l); err != nil {
			return
		}
	}
}

// readSyslogFrame reads one message with octet counting ("<len> <msg>") or LF framing, detected from the first
// byte. A nil error with frameEOF is a clean end of the stream.
func readSyslogFrame(br *bufio.Reader, maxLen int) (frameKind, []byte, error) {
	first, err := br.Peek(1)
	if err != nil {
		return frameEOF, nil, eofOr(err)
	}
	if first[0] >= '0' && first[0] <= '9' {
		n, digits := 0, 0
		for {
			b, err := br.ReadByte()
			if err != nil {
				return frameEOF, nil, eofOr(err)
			}
			if b >= '0' && b <= '9' {
				digits++
				if digits > 7 {
					return frameViolation, nil, nil
				}
				n = n*10 + int(b-'0')
				continue
			}
			if b == ' ' && digits > 0 {
				break
			}
			return frameViolation, nil, nil
		}
		if n == 0 || n > maxLen {
			return frameViolation, nil, nil
		}
		msg := make([]byte, n)
		if _, err := io.ReadFull(br, msg); err != nil {
			return frameEOF, nil, eofOr(err)
		}
		return frameMessage, msg, nil
	}
	line, tooLong, err := readLine(br, maxLen)
	if err != nil {
		return frameEOF, nil, eofOr(err)
	}
	line = bytes.TrimSuffix(line, []byte{'\r'})
	if tooLong || len(line) == 0 {
		return frameSkipped, nil, nil
	}
	return frameMessage, line, nil
}

func eofOr(err error) error {
	if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
		return nil
	}
	return err
}

// parseSyslog extracts the program name (empty if absent or invalid) and the message of an RFC 5424 or
// RFC 3164 line. The PRI is optional and not used.
func parseSyslog(raw []byte) (app, msg string, ok bool) {
	if !utf8.Valid(raw) {
		return "", "", false
	}
	s := string(raw)
	if strings.HasPrefix(s, "<") {
		if end := strings.IndexByte(s, '>'); end >= 2 && end <= 4 && isDigits(s[1:end]) {
			s = s[end+1:]
		}
	}
	if app, msg, ok := parseRFC5424(s); ok {
		return app, msg, true
	}
	app, msg = parseRFC3164(s)
	return app, msg, true
}

// parseRFC5424 handles "1 TIMESTAMP HOST APP PROCID MSGID SD [SP MSG]".
func parseRFC5424(s string) (app, msg string, ok bool) {
	rest, ok := strings.CutPrefix(s, "1 ")
	if !ok {
		return "", "", false
	}
	var ts, host string
	if ts, rest, ok = token(rest); !ok {
		return "", "", false
	}
	if ts != "-" {
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			return "", "", false
		}
	}
	if host, rest, ok = token(rest); !ok || host == "" {
		return "", "", false
	}
	if app, rest, ok = token(rest); !ok {
		return "", "", false
	}
	for range 2 { // PROCID, MSGID
		if _, rest, ok = token(rest); !ok {
			return "", "", false
		}
	}
	if rest, ok = skipStructuredData(rest); !ok {
		return "", "", false
	}
	switch {
	case rest == "":
	case strings.HasPrefix(rest, " "):
		rest = strings.TrimPrefix(rest[1:], "\uFEFF")
	default:
		return "", "", false
	}
	if app == "-" || !scenario.ValidAppName(app) {
		app = ""
	}
	return app, rest, true
}

// token splits off the text up to the next space.
func token(s string) (tok, rest string, ok bool) {
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

// skipStructuredData consumes "-" or one or more [SD-ELEMENT] (values may contain \" \\ \] escapes).
func skipStructuredData(s string) (string, bool) {
	if s == "-" {
		return "", true
	}
	if rest, ok := strings.CutPrefix(s, "- "); ok {
		return " " + rest, true
	}
	if !strings.HasPrefix(s, "[") {
		return "", false
	}
	for strings.HasPrefix(s, "[") {
		i := 1
		for i < len(s) && s[i] != ' ' && s[i] != ']' {
			i++ // SD-ID
		}
		for i < len(s) && s[i] != ']' {
			if s[i] != ' ' {
				return "", false
			}
			i++
			for i < len(s) && s[i] != '=' {
				i++ // PARAM-NAME
			}
			if i+1 >= len(s) || s[i] != '=' || s[i+1] != '"' {
				return "", false
			}
			i += 2
			for {
				if i >= len(s) {
					return "", false
				}
				if s[i] == '\\' {
					i += 2
					continue
				}
				i++
				if s[i-1] == '"' {
					break
				}
			}
		}
		if i >= len(s) {
			return "", false
		}
		s = s[i+1:]
	}
	return s, true
}

// parseRFC3164 handles "[Mmm dd hh:mm:ss ]HOST TAG[pid]: MSG" and the bare "TAG: MSG" form.
func parseRFC3164(s string) (app, msg string) {
	if len(s) >= 16 && s[15] == ' ' {
		if _, err := time.Parse(time.Stamp, s[:15]); err == nil {
			s = s[16:]
			if _, rest, ok := token(s); ok {
				s = rest
			}
		}
	}
	i := strings.IndexAny(s, ": ")
	if i < 0 || s[i] != ':' {
		return "", s
	}
	tag := s[:i]
	if j := strings.IndexByte(tag, '['); j >= 0 {
		tag = tag[:j]
	}
	if !scenario.ValidAppName(tag) {
		tag = ""
	}
	return tag, strings.TrimPrefix(s[i+1:], " ")
}

func isDigits(s string) bool {
	if s == "" {
		return false
	}
	for i := range len(s) {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}
