package ctl

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

const (
	maxResponseBytes = 4 << 20
	apiTimeout       = 60 * time.Second
)

// errNoPostQuantum is the refusal of a server that does not negotiate X25519MLKEM768. No request is sent to it.
var errNoPostQuantum = errors.New("the admin API must offer TLS 1.3 with X25519MLKEM768 key exchange; " +
	"a server or reverse proxy without it is refused")

// apiClient talks to the admin API. The connection is TLS 1.3 with the post-quantum key exchange only, with no
// fallback. The certificate is an ordinary one, checked against the system roots or against the CA of --ca.
// Plain http is allowed only to loopback, where the master's admin API runs without certificate files.
type apiClient struct {
	base  string
	token string
	http  *http.Client
}

// newAPIClient checks the URL and builds the client. roots nil means the system roots.
func newAPIClient(rawURL string, roots *x509.CertPool, token string) (*apiClient, error) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" ||
		(u.Path != "" && u.Path != "/") {
		return nil, errors.New("invalid url of the admin API: use https://host:port")
	}
	var tr *http.Transport
	switch u.Scheme {
	case "https":
		tr = &http.Transport{ForceAttemptHTTP2: true, DialTLSContext: dialAdmin(roots)}
	case "http":
		if !loopbackName(u.Hostname()) {
			return nil, errors.New("plain http is allowed only to 127.0.0.0/8, ::1 or localhost: use https://host:port")
		}
		tr = &http.Transport{DialContext: dialLoopback(net.DefaultResolver.LookupIPAddr)}
	default:
		return nil, errors.New("invalid url of the admin API: use https://host:port")
	}
	return &apiClient{
		base:  strings.TrimSuffix(u.String(), "/"),
		token: token,
		http: &http.Client{
			Transport: tr,
			Timeout:   apiTimeout,
			// A redirect would send the token somewhere else.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
	}, nil
}

// dialAdmin dials the admin API. The handshake runs here, before any request is written, so a refused server
// never receives the token.
func dialAdmin(roots *x509.CertPool) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, _, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		raw, err := (&net.Dialer{}).DialContext(ctx, network, addr)
		if err != nil {
			return nil, err
		}
		conn := tls.Client(raw, &tls.Config{
			ServerName:       host,
			MinVersion:       tls.VersionTLS13,
			MaxVersion:       tls.VersionTLS13,
			CurvePreferences: []tls.CurveID{tls.X25519MLKEM768},
			RootCAs:          roots,
			NextProtos:       []string{"h2", "http/1.1"},
		})
		if err := conn.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			var cv *tls.CertificateVerificationError
			if errors.As(err, &cv) {
				return nil, fmt.Errorf("admin certificate: %w", err)
			}
			return nil, fmt.Errorf("%w: %w", errNoPostQuantum, err)
		}
		return conn, nil
	}
}

// loopbackName reports whether a host name or IP literal names the loopback interface. A name other than
// localhost is never loopback, even if it resolves there.
func loopbackName(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

// dialLoopback dials the plain http admin API. Every address the name resolves to must be loopback, and only
// those addresses are dialled, so the check and the connection use the same answer.
func dialLoopback(lookup func(ctx context.Context, host string) ([]net.IPAddr, error)) func(ctx context.Context, network, addr string) (net.Conn, error) {
	return func(ctx context.Context, network, addr string) (net.Conn, error) {
		host, port, err := net.SplitHostPort(addr)
		if err != nil {
			return nil, err
		}
		ips, err := lookup(ctx, host)
		if err != nil {
			return nil, err
		}
		if len(ips) == 0 {
			return nil, fmt.Errorf("%s has no address", host)
		}
		for _, ip := range ips {
			if !ip.IP.IsLoopback() {
				return nil, fmt.Errorf("%s resolves to %s: plain http is allowed only to loopback", host, ip.IP)
			}
		}
		var d net.Dialer
		var lastErr error
		for _, ip := range ips {
			conn, err := d.DialContext(ctx, network, net.JoinHostPort(ip.IP.String(), port))
			if err == nil {
				return conn, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}
}

// do performs one call. body is encoded as JSON when not nil. A 2xx answer returns its body (possibly empty).
func (c *apiClient) do(ctx context.Context, method, path string, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, err := json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("cannot encode the request: %w", err)
		}
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.base+"/api/v1"+path, rd)
	if err != nil {
		return nil, fmt.Errorf("cannot build the request: %w", err)
	}
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "swarmblockctl")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("request failed: %w", err)
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, fmt.Errorf("cannot read the answer: %w", err)
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("the answer is too large")
	}
	if resp.StatusCode/100 == 2 {
		return data, nil
	}
	return nil, apiError(resp.StatusCode, data)
}

// apiError turns an error answer {"error","message","protected"} into an error. The token is never part of it.
func apiError(status int, data []byte) error {
	if status == http.StatusUnauthorized {
		return errors.New("authentication failed (401)")
	}
	var e struct {
		Error     string   `json:"error"`
		Message   string   `json:"message"`
		Protected []string `json:"protected"`
	}
	_ = json.Unmarshal(data, &e)
	code := e.Error
	if code == "" {
		code = http.StatusText(status)
	}
	msg := ""
	if e.Message != "" {
		msg = ": " + safe(e.Message)
	}
	prot := ""
	if len(e.Protected) > 0 {
		prot = " (protected: " + safe(strings.Join(e.Protected, ", ")) + ")"
	}
	return fmt.Errorf("%d %s%s%s", status, safe(code), msg, prot)
}
