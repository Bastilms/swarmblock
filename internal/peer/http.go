package peer

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// PollWait is how long GET /v1/messages waits for new messages before it answers with an empty batch.
const PollWait = 20 * time.Second

// pollEvery is how often a waiting GET looks at the outbox again.
const pollEvery = 500 * time.Millisecond

// ErrRetry means the batch was not processed and must be sent again later: a store error, a spent budget or
// a cooldown. The cursor does not move.
var ErrRetry = errors.New("retry later")

// Endpoint is what the listener needs from its master. Peer authenticates the caller, Outbox returns the
// messages for the peer after the cursor, Receive processes a batch sent to us.
type Endpoint struct {
	Peer func(r *http.Request) (string, error)
	// Outbox answers a poll. resync is the raw query value: empty, "start" or the JSON state of a run in progress.
	Outbox  func(ctx context.Context, peer string, after int64, resync string) (wire.PeerBatch, error)
	Receive func(ctx context.Context, peer string, b wire.PeerBatch) error
}

// Handler serves the peer paths of the federation: GET /v1/messages?after=<id> long-polls for the messages of
// the caller, POST /v1/messages delivers the messages of the caller.
func Handler(ep Endpoint) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+wire.PathPeer, func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		after, err := strconv.ParseInt(q.Get("after"), 10, 64)
		if err != nil || after < 0 {
			http.Error(w, "after must be a cursor", http.StatusBadRequest)
			return
		}
		peer, err := ep.Peer(r)
		if err != nil {
			http.Error(w, "not a peer", http.StatusForbidden)
			return
		}
		deadline := time.NewTimer(PollWait)
		defer deadline.Stop()
		tick := time.NewTicker(pollEvery)
		defer tick.Stop()
		for {
			b, err := ep.Outbox(r.Context(), peer, after, q.Get("resync"))
			if err != nil {
				http.Error(w, "outbox unavailable", http.StatusServiceUnavailable)
				return
			}
			// Filtered entries move the cursor too, and a resync page is an answer even when empty.
			if len(b.Messages) > 0 || b.Next > after || b.Resync != nil {
				writeJSON(w, b)
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-deadline.C:
				writeJSON(w, b)
				return
			case <-tick.C:
			}
		}
	})
	mux.HandleFunc("POST "+wire.PathPeer, func(w http.ResponseWriter, r *http.Request) {
		peer, err := ep.Peer(r)
		if err != nil {
			http.Error(w, "not a peer", http.StatusForbidden)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, wire.MaxPeerBytes)
		var b wire.PeerBatch
		if err := json.NewDecoder(r.Body).Decode(&b); err != nil {
			http.Error(w, "batch too large or malformed", http.StatusBadRequest)
			return
		}
		switch err := ep.Receive(r.Context(), peer, b); {
		case errors.Is(err, ErrRetry):
			http.Error(w, "retry later", http.StatusServiceUnavailable)
		case err != nil:
			http.Error(w, "processing failed", http.StatusInternalServerError)
		default:
			w.WriteHeader(http.StatusNoContent)
		}
	})
	return mux
}

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(v)
}

// AuthenticatePeer returns the master ID of the verified client certificate of r, and the certificate. The
// certificate must be a master identity issued by the CA that caOf returns for that master.
func AuthenticatePeer(r *http.Request, caOf func(master string) ([]byte, bool)) (string, *x509.Certificate, error) {
	if r.TLS == nil || len(r.TLS.PeerCertificates) == 0 {
		return "", nil, errors.New("no client certificate")
	}
	cert := r.TLS.PeerCertificates[0]
	id, err := pki.IdentityOf(cert)
	if err != nil {
		return "", nil, err
	}
	if id.Role != pki.RoleMaster {
		return "", nil, fmt.Errorf("role %s is not a master", id.Role)
	}
	der, ok := caOf(id.Master)
	if !ok {
		return "", nil, fmt.Errorf("master %s is not a peer", id.Master)
	}
	ca, err := x509.ParseCertificate(der)
	if err != nil {
		return "", nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}); err != nil {
		return "", nil, fmt.Errorf("certificate not issued by the pinned ca of %s: %w", id.Master, err)
	}
	return id.Master, cert, nil
}

// Client returns an HTTP client for one peer: mutual TLS with our certificate, the peer's CA as the only root,
// post-quantum key exchange only (pki). serverName is the TLS name of the peer's listener.
func Client(peerCA []byte, cert *tls.Certificate, serverName string) (*http.Client, error) {
	ca, err := x509.ParseCertificate(peerCA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	cfg := pki.ClientConfig(roots, cert)
	cfg.ServerName = serverName
	return &http.Client{Transport: &http.Transport{TLSClientConfig: cfg, ForceAttemptHTTP2: true,
		IdleConnTimeout: 30 * time.Second}, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, nil
}

// Poll asks the peer at endpoint for its messages after the cursor. resync is empty, "start" or the state of a
// resync run in progress (see Endpoint.Outbox). It waits up to PollWait at the peer.
func Poll(ctx context.Context, c *http.Client, endpoint string, after int64, resync string) (wire.PeerBatch, error) {
	q := url.Values{"after": {strconv.FormatInt(after, 10)}}
	if resync != "" {
		q.Set("resync", resync)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+endpoint+wire.PathPeer+"?"+q.Encode(), nil)
	if err != nil {
		return wire.PeerBatch{}, err
	}
	resp, err := c.Do(req)
	if err != nil {
		return wire.PeerBatch{}, err
	}
	defer resp.Body.Close()
	if err := statusErr(resp); err != nil {
		return wire.PeerBatch{}, err
	}
	var b wire.PeerBatch
	if err := json.NewDecoder(io.LimitReader(resp.Body, wire.MaxPeerBytes)).Decode(&b); err != nil {
		return wire.PeerBatch{}, fmt.Errorf("peer batch: %w", err)
	}
	return b, nil
}

// Post delivers a batch to the peer at endpoint. A 204 answer means it is processed; the access master answers 200
// with the counts of the batch, which is processed too.
func Post(ctx context.Context, c *http.Client, endpoint string, b wire.PeerBatch) error {
	body, err := json.Marshal(b)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+endpoint+wire.PathPeer,
		bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4<<10))
	if resp.StatusCode != http.StatusNoContent && resp.StatusCode != http.StatusOK {
		return statusErr(resp)
	}
	return nil
}

// ErrRefused means the peer does not accept us as its peer any more (disabled or removed there), so it must be
// resynced once it accepts us again.
var ErrRefused = errors.New("peer refuses this master")

// statusErr turns a refused answer into an error; 503 is transient.
func statusErr(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusServiceUnavailable:
		return ErrRetry
	case http.StatusForbidden:
		return fmt.Errorf("%w: %s", ErrRefused, resp.Status)
	}
	return fmt.Errorf("peer answered %s", resp.Status)
}
