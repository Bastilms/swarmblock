// Package portal is the public web side of the access master: sign-in by one-time link or OIDC, the
// account page with tokens and keys, and the change notifications by e-mail. It renders server-side pages
// without JavaScript under a strict Content-Security-Policy.
package portal

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"log/slog"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/time/rate"
)

// Mailer sends one mail. Implementations must respect ctx.
type Mailer interface {
	Send(ctx context.Context, to, subject, body string) error
}

// SMTPConfig is the relay. Implicit selects TLS from the first byte (port 465); otherwise STARTTLS is
// mandatory: a relay that does not offer it is refused.
type SMTPConfig struct {
	Host     string
	Port     int
	From     string
	Implicit bool
	Username string
	Password string
	Timeout  time.Duration
	RootCAs  *x509.CertPool // nil: system roots
}

// SMTPMailer sends mail over net/smtp with TLS 1.2 or 1.3 and Go's default key exchange, which prefers the
// post-quantum hybrid. A classical connection is counted and logged once per relay.
type SMTPMailer struct {
	cfg       SMTPConfig
	classical atomic.Int64
	warned    sync.Once
}

// NewSMTPMailer checks the configuration.
func NewSMTPMailer(cfg SMTPConfig) (*SMTPMailer, error) {
	if cfg.Host == "" || cfg.Port < 1 || cfg.Port > 65535 || cfg.From == "" {
		return nil, errors.New("smtp: host, port and from are required")
	}
	if cfg.Timeout <= 0 {
		cfg.Timeout = 30 * time.Second
	}
	return &SMTPMailer{cfg: cfg}, nil
}

// Classical returns the number of connections that did not use a post-quantum key exchange.
func (m *SMTPMailer) Classical() int64 { return m.classical.Load() }

// Send delivers one text mail. The whole delivery has one deadline, so a relay that stops answering cannot block
// the queue; the timeout of the configuration bounds the dial too.
func (m *SMTPMailer) Send(ctx context.Context, to, subject, body string) error {
	addr := net.JoinHostPort(m.cfg.Host, strconv.Itoa(m.cfg.Port))
	dialer := &net.Dialer{Timeout: m.cfg.Timeout}
	tlsCfg := &tls.Config{ServerName: m.cfg.Host, MinVersion: tls.VersionTLS12, RootCAs: m.cfg.RootCAs}

	raw, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return fmt.Errorf("smtp dial: %w", err)
	}
	if err := raw.SetDeadline(time.Now().Add(m.cfg.Timeout)); err != nil {
		_ = raw.Close()
		return fmt.Errorf("smtp deadline: %w", err)
	}
	var c *smtp.Client
	if m.cfg.Implicit {
		tc := tls.Client(raw, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return fmt.Errorf("smtp tls: %w", err)
		}
		if c, err = smtp.NewClient(tc, m.cfg.Host); err != nil {
			_ = tc.Close()
			return fmt.Errorf("smtp greeting: %w", err)
		}
	} else {
		if c, err = smtp.NewClient(raw, m.cfg.Host); err != nil {
			_ = raw.Close()
			return fmt.Errorf("smtp greeting: %w", err)
		}
		if err := c.Hello("localhost"); err != nil {
			_ = c.Close()
			return fmt.Errorf("smtp ehlo: %w", err)
		}
		if ok, _ := c.Extension("STARTTLS"); !ok {
			_ = c.Close()
			return errors.New("smtp: relay does not offer STARTTLS")
		}
		if err := c.StartTLS(tlsCfg); err != nil {
			_ = c.Close()
			return fmt.Errorf("smtp starttls: %w", err)
		}
	}
	defer c.Close()
	m.countKeyExchange(c)
	if m.cfg.Implicit {
		// After STARTTLS the client has already said EHLO again; on implicit TLS it has not.
		if err := c.Hello("localhost"); err != nil {
			return fmt.Errorf("smtp ehlo: %w", err)
		}
	}
	if m.cfg.Username != "" {
		if err := c.Auth(smtp.PlainAuth("", m.cfg.Username, m.cfg.Password, m.cfg.Host)); err != nil {
			return fmt.Errorf("smtp auth: %w", err)
		}
	}
	if err := c.Mail(m.cfg.From); err != nil {
		return fmt.Errorf("smtp from: %w", err)
	}
	if err := c.Rcpt(to); err != nil {
		return fmt.Errorf("smtp rcpt: %w", err)
	}
	w, err := c.Data()
	if err != nil {
		return fmt.Errorf("smtp data: %w", err)
	}
	if _, err := w.Write(message(m.cfg.From, to, subject, body)); err != nil {
		_ = w.Close()
		return fmt.Errorf("smtp write: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("smtp end: %w", err)
	}
	return c.Quit()
}

// countKeyExchange counts a connection that did not use the post-quantum hybrid (external path, ADR-0026).
func (m *SMTPMailer) countKeyExchange(c *smtp.Client) {
	st, ok := c.TLSConnectionState()
	if !ok {
		return
	}
	switch st.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return
	}
	m.classical.Add(1)
	m.warned.Do(func() {
		slog.Warn("smtp relay used a classical key exchange", "host", m.cfg.Host)
	})
}

// message builds an RFC 5322 text mail with quoted-printable UTF-8 body and an encoded subject.
func message(from, to, subject, body string) []byte {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\nTo: %s\r\nSubject: %s\r\n", from, to, mime.QEncoding.Encode("utf-8", subject))
	b.WriteString("MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\r\n\r\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(body))
	_ = qp.Close()
	return []byte(b.String())
}

// mailJob is one queued mail.
type mailJob struct {
	to, subject, body string
}

// Queue sends mail in the background. Notifications wait in their own lane, which goes first; a waiting
// sign-in mail gives way to a notification when the queue is full. Sign-in mails have an hourly limit, and new
// registrations get half of it, so they cannot starve the sign-ins of known accounts. A refused mail is dropped
// at once: a request never waits for the relay.
type Queue struct {
	mu       sync.Mutex
	priority []mailJob // notifications
	links    []mailJob // sign-in mails
	capacity int
	mailer   Mailer
	// timeout bounds one delivery.
	timeout time.Duration
	// hourly and hourlyNew limit the sign-in mails (nil: no limit); set by the portal from its config.
	hourly    *rate.Limiter
	hourlyNew *rate.Limiter
	wake      chan struct{}
	lastDrop  time.Time
}

// NewQueue creates a queue with the given capacity.
func NewQueue(mailer Mailer, capacity int) *Queue {
	return &Queue{capacity: capacity, mailer: mailer, timeout: 60 * time.Second, wake: make(chan struct{}, 1)}
}

// setHourly limits the sign-in mails to perHour in total and half of that for new registrations (at least one).
func (q *Queue) setHourly(perHour int) {
	if perHour <= 0 {
		return
	}
	share := max(perHour/2, 1)
	q.hourly = rate.NewLimiter(rate.Every(time.Hour/time.Duration(perHour)), perHour)
	q.hourlyNew = rate.NewLimiter(rate.Every(time.Hour/time.Duration(share)), share)
}

// Refuses reports whether a mail of the given kind would be refused now. Nothing is reserved.
func (q *Queue) Refuses(registration bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.full() {
		return true
	}
	if q.hourly != nil && q.hourly.Tokens() < 1 {
		return true
	}
	return registration && q.hourlyNew != nil && q.hourlyNew.Tokens() < 1
}

func (q *Queue) full() bool { return len(q.priority)+len(q.links) >= q.capacity }

// Enqueue adds a sign-in mail; false if the hourly budget of its kind is used up or the queue is full.
func (q *Queue) Enqueue(to, subject, body string, registration bool) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if registration && q.hourlyNew != nil && !q.hourlyNew.Allow() {
		q.drop("sign-in mail dropped: hourly share for new registrations reached")
		return false
	}
	if q.hourly != nil && !q.hourly.Allow() {
		q.drop("sign-in mail dropped: hourly limit reached")
		return false
	}
	if q.full() {
		q.drop("sign-in mail dropped: queue full")
		return false
	}
	q.links = append(q.links, mailJob{to: to, subject: subject, body: body})
	q.signal()
	return true
}

// EnqueuePriority adds a notification. If the queue is full, the oldest waiting sign-in mail gives way; false
// only if the queue holds nothing but notifications.
func (q *Queue) EnqueuePriority(to, subject, body string) bool {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.full() {
		if len(q.links) == 0 {
			q.drop("notification dropped: queue full of notifications")
			return false
		}
		q.links = q.links[1:]
		q.drop("sign-in mail evicted for a notification")
	}
	q.priority = append(q.priority, mailJob{to: to, subject: subject, body: body})
	q.signal()
	return true
}

func (q *Queue) signal() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

// drop logs a dropped mail at most once a minute. The log holds no address.
func (q *Queue) drop(what string) {
	if now := time.Now(); q.lastDrop.IsZero() || now.Sub(q.lastDrop) >= time.Minute {
		q.lastDrop = now
		slog.Warn("mail queue", "event", what)
	}
}

// next takes the next mail: notifications first.
func (q *Queue) next() (mailJob, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, lane := range []*[]mailJob{&q.priority, &q.links} {
		if len(*lane) > 0 {
			j := (*lane)[0]
			*lane = (*lane)[1:]
			return j, true
		}
	}
	return mailJob{}, false
}

// Run delivers the queued mails until ctx ends.
func (q *Queue) Run(ctx context.Context) {
	for ctx.Err() == nil {
		j, ok := q.next()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-q.wake:
			}
			continue
		}
		sctx, cancel := context.WithTimeout(ctx, q.timeout)
		if err := q.mailer.Send(sctx, j.to, j.subject, j.body); err != nil {
			slog.Warn("mail not delivered", "err", err)
		}
		cancel()
	}
}
