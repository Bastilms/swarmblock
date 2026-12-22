package bouncer

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// Limits of the calls to third-party APIs: attempts per call, the first backoff, the response size, and the
// request rate per target.
const (
	apiAttempts    = 4
	apiBackoff     = 500 * time.Millisecond
	apiMaxResponse = 32 << 20
	apiRate        = 5 // requests per second
	apiBurst       = 10
)

// apiClient calls one target's API. Transport errors, 429 and 5xx are retried with jittered backoff; the
// request body is rebuilt for every attempt. Third-party targets are not bound to post-quantum key exchange
// (ADR-0028); the connections that are classical are counted and logged once per target.
type apiClient struct {
	name    string
	hc      *http.Client
	limiter *rate.Limiter
	metrics *Metrics
	pqOnce  sync.Once
}

// newAPIClient returns a client for target name. caFile, if set, replaces the system roots.
func newAPIClient(name, caFile string, m *Metrics) (*apiClient, error) {
	tr := &http.Transport{
		TLSClientConfig:     &tls.Config{MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
	}
	if caFile != "" {
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("target %s: CA file: %w", name, err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("target %s: CA file holds no certificate", name)
		}
		tr.TLSClientConfig.RootCAs = pool
	}
	return &apiClient{
		name:    name,
		hc:      &http.Client{Transport: tr, Timeout: 30 * time.Second, CheckRedirect: noRedirect},
		limiter: rate.NewLimiter(apiRate, apiBurst),
		metrics: m,
	}, nil
}

func noRedirect(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

// do sends the request built by build and returns the status and the body (at most apiMaxResponse bytes).
func (c *apiClient) do(ctx context.Context, build func() (*http.Request, error)) (int, []byte, error) {
	var lastErr error
	for attempt := range apiAttempts {
		if attempt > 0 {
			wait := jittered(apiBackoff << (attempt - 1))
			select {
			case <-ctx.Done():
				return 0, nil, ctx.Err()
			case <-time.After(wait):
			}
		}
		if err := c.limiter.Wait(ctx); err != nil {
			return 0, nil, err
		}
		req, err := build()
		if err != nil {
			return 0, nil, err
		}
		req = req.WithContext(ctx)
		resp, err := c.hc.Do(req)
		if err != nil {
			lastErr = fmt.Errorf("request: %w", err)
			continue
		}
		c.observeTLS(resp)
		body, err := io.ReadAll(io.LimitReader(resp.Body, apiMaxResponse+1))
		_ = resp.Body.Close()
		if err != nil {
			lastErr = fmt.Errorf("read response: %w", err)
			continue
		}
		if len(body) > apiMaxResponse {
			return resp.StatusCode, nil, errors.New("response too large")
		}
		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			lastErr = fmt.Errorf("HTTP %d", resp.StatusCode)
			continue
		}
		return resp.StatusCode, body, nil
	}
	return 0, nil, fmt.Errorf("giving up after %d attempts: %w", apiAttempts, lastErr)
}

// observeTLS counts a classical key exchange on an external connection and logs it once per target.
func (c *apiClient) observeTLS(resp *http.Response) {
	if resp.TLS == nil || pki.IsPostQuantum(*resp.TLS) {
		return
	}
	c.metrics.Add(fmt.Sprintf(`swarmblock_bouncer_classical_tls_total{target=%q}`, c.name), 1)
	c.pqOnce.Do(func() {
		slog.Warn("target connection uses a classical key exchange", "target", c.name, "curve", resp.TLS.CurveID.String())
	})
}

func jittered(d time.Duration) time.Duration {
	return time.Duration(float64(d) * (0.5 + 0.5*rand.Float64()))
}
