package master

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Timing of the peer exchange. The sender looks at the outbox every sendEvery; the receiver long-polls.
const (
	sendEvery      = 500 * time.Millisecond
	reconcileEvery = 5 * time.Second
	pruneEvery     = time.Minute
)

// ServePeers serves the peer listener until ctx ends. Mutual TLS with post-quantum key exchange only; the client
// CAs are those of the enabled peers, read per handshake, and AuthenticatePeer checks the identity.
func (m *Master) ServePeers(ctx context.Context, ln net.Listener) error {
	cfg := pki.StrictServerConfig(m.server, nil)
	cfg.GetConfigForClient = func(*tls.ClientHelloInfo) (*tls.Config, error) {
		pool, err := m.peerPool(context.Background())
		if err != nil {
			return nil, err
		}
		return pki.StrictServerConfig(m.server, pool), nil
	}
	if err := m.loadRates(ctx); err != nil {
		return err
	}
	return m.serveTLS(ctx, ln, cfg, peer.Handler(peer.Endpoint{
		Peer: m.authPeer,
		Outbox: func(ctx context.Context, id string, after int64, resync string) (wire.PeerBatch, error) {
			req, err := parseResyncQuery(resync)
			if err != nil {
				return wire.PeerBatch{}, err
			}
			p, err := m.st.Peer(ctx, id)
			if err != nil {
				return wire.PeerBatch{}, err
			}
			m.fed.touch(id, m.Now())
			return m.peerBatch(ctx, p, after, req)
		},
		Receive: func(ctx context.Context, id string, b wire.PeerBatch) error {
			if err := m.receiveBatch(ctx, id, b); err != nil {
				return err
			}
			m.fed.touch(id, m.Now())
			return nil
		},
	}))
}

func (m *Master) peerPool(ctx context.Context) (*x509.CertPool, error) {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, p := range ps {
		if !p.Enabled {
			continue
		}
		ca, err := x509.ParseCertificate(p.CA)
		if err != nil {
			return nil, err
		}
		pool.AddCert(ca)
	}
	return pool, nil
}

// authPeer returns the master ID of the caller, if it is an enabled peer with a certificate that its pinned CA
// issued and that is not revoked.
func (m *Master) authPeer(r *http.Request) (string, error) {
	ctx := r.Context()
	caOf := func(id string) ([]byte, bool) {
		p, err := m.st.Peer(ctx, id)
		if err != nil || !p.Enabled {
			return nil, false
		}
		return p.CA, true
	}
	id, cert, err := peer.AuthenticatePeer(r, caOf)
	if err != nil {
		return "", err
	}
	serial, err := certSerial(cert.Raw)
	if err != nil {
		return "", err
	}
	revoked, err := m.st.IsRevoked(ctx, store.RevokeCertSerial, serial)
	if err != nil {
		return "", err
	}
	if revoked {
		return "", errCertRevoked
	}
	return id, nil
}

// RunPeers keeps an exchange running with each peer this master dials, refreshes the protected peer addresses
// and prunes the federation tables. It returns when ctx ends.
//
// Who dials: a master with an endpoint and a peer without one is dialled by nobody but the peer dials it; if
// both have endpoints, the smaller master ID dials. The dialling side receives the peer's outbox with its poll
// and sends its own with POST, so one connection carries both directions.
func (m *Master) RunPeers(ctx context.Context) {
	reconcile := time.NewTicker(reconcileEvery)
	defer reconcile.Stop()
	prune := time.NewTicker(pruneEvery)
	defer prune.Stop()
	for {
		m.reconcilePeers(ctx)
		select {
		case <-ctx.Done():
			m.stopDialers()
			return
		case <-reconcile.C:
		case <-prune.C:
			m.pruneFederation(ctx)
		}
	}
}

// dials reports whether this master dials the peer (see RunPeers).
func (m *Master) dials(p store.Peer) bool {
	return p.Enabled && p.Endpoint != "" && (m.cfg.PeerEndpoint == "" || m.cfg.MasterID < p.MasterID)
}

func (m *Master) reconcilePeers(ctx context.Context) {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		m.log.Error("peers: list", "error", err)
		return
	}
	want := map[string]bool{}
	for _, p := range ps {
		if m.dials(p) {
			want[p.MasterID] = true
		}
	}
	if err := m.loadRates(ctx); err != nil {
		m.log.Error("peers: rate limits", "error", err)
	}
	f := m.fed
	f.mu.Lock()
	for id, cancel := range f.dialing {
		if !want[id] {
			cancel()
			delete(f.dialing, id)
		}
	}
	for id := range want {
		if _, ok := f.dialing[id]; !ok {
			dctx, cancel := context.WithCancel(ctx)
			f.dialing[id] = cancel
			go m.dialLoop(dctx, id)
		}
	}
	f.mu.Unlock()
	if err := m.refreshPeerAddrs(ctx); err != nil {
		m.log.Error("peers: addresses", "error", err)
	}
}

func (m *Master) stopDialers() {
	f := m.fed
	f.mu.Lock()
	defer f.mu.Unlock()
	for id, cancel := range f.dialing {
		cancel()
		delete(f.dialing, id)
	}
}

// dialLoop runs the sending and the receiving side of one peer until ctx ends.
func (m *Master) dialLoop(ctx context.Context, id string) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		m.loop(ctx, id, "send", m.sendOnce, sendEvery)
	}()
	go func() {
		defer wg.Done()
		m.loop(ctx, id, "receive", m.receiveOnce, 0)
	}()
	wg.Wait()
}

// loop runs step until ctx ends. A failure waits with backoff; a success waits pause before the next step.
func (m *Master) loop(ctx context.Context, id, what string, step func(context.Context, string) error, pause time.Duration) {
	failures := 0
	for {
		err := step(ctx, id)
		wait := pause
		if err != nil {
			failures++
			wait = m.retryDelay(failures)
			m.log.Warn("peer exchange", "peer", id, "side", what, "error", err, "retry_in", wait)
		} else {
			failures = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// retryDelay is the wait after the n-th failure in a row: 1 s, doubling, at most retryMax, with jitter.
func (m *Master) retryDelay(n int) time.Duration {
	d := min(time.Second<<min(n-1, 6), m.fed.retryMax)
	return d/2 + time.Duration(rand.Int64N(int64(d/2)+1))
}

// sendOnce sends the outbox entries the peer has not had yet, or the next page of a resync run. The cursor and the
// run state move only after a successful send. A run that fails is dropped, so the next attempt starts it again.
func (m *Master) sendOnce(ctx context.Context, id string) error {
	p, err := m.st.Peer(ctx, id)
	if err != nil {
		return err
	}
	if !m.dials(p) || !p.SendEnabled {
		return nil
	}
	err = m.sendStep(ctx, p)
	refused := errors.Is(err, peer.ErrRefused)
	if err != nil && (p.OutResync != nil || refused) {
		// A refused peer has dropped what it held from us: a full resync must follow.
		if serr := m.st.SetPeerOutResync(ctx, id, nil, p.OutDue || refused); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err
}

func (m *Master) sendStep(ctx context.Context, p store.Peer) error {
	client, err := m.peerClient(p)
	if err != nil {
		return err
	}
	var req *wire.Resync
	switch {
	case p.OutResync != nil:
		req = &wire.Resync{}
		if err := json.Unmarshal(p.OutResync, req); err != nil {
			return err
		}
	case p.OutDue:
		req = &wire.Resync{}
	}
	b, err := m.peerBatch(ctx, p, p.OutCursor, req)
	if err != nil {
		return err
	}
	if len(b.Messages) > 0 || b.Resync != nil {
		if err := peer.Post(ctx, client, p.Endpoint, b); err != nil {
			return err
		}
	}
	m.fed.touch(p.MasterID, m.Now())
	switch {
	case b.Resync != nil && b.Resync.End:
		if err := m.st.SetPeerOutCursor(ctx, p.MasterID, b.Next); err != nil {
			return err
		}
		return m.st.SetPeerOutResync(ctx, p.MasterID, nil, false)
	case b.Resync != nil:
		raw, err := json.Marshal(b.Resync)
		if err != nil {
			return err
		}
		return m.st.SetPeerOutResync(ctx, p.MasterID, raw, p.OutDue)
	case b.Next == p.OutCursor:
		return nil
	}
	return m.st.SetPeerOutCursor(ctx, p.MasterID, b.Next)
}

// receiveOnce long-polls the peer for its outbox or the next page of a resync run. The cursor and the run state
// move only after the batch was processed; a run that fails is dropped, so the next attempt starts it again.
func (m *Master) receiveOnce(ctx context.Context, id string) error {
	p, err := m.st.Peer(ctx, id)
	if err != nil {
		return err
	}
	if !m.dials(p) {
		return nil
	}
	err = m.pollStep(ctx, p)
	refused := errors.Is(err, peer.ErrRefused)
	if err != nil && (p.InResync != nil || refused) {
		if serr := m.st.SetPeerInResync(ctx, id, nil, p.InDue || refused); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err
}

func (m *Master) pollStep(ctx context.Context, p store.Peer) error {
	client, err := m.peerClient(p)
	if err != nil {
		return err
	}
	req := ""
	switch {
	case p.InResync != nil:
		req = string(p.InResync)
	case p.InDue:
		req = "start"
	}
	b, err := peer.Poll(ctx, client, p.Endpoint, p.InCursor, req)
	if err != nil {
		return err
	}
	if err := m.receiveBatch(ctx, p.MasterID, b); err != nil {
		return err
	}
	m.fed.touch(p.MasterID, m.Now())
	switch {
	case b.Resync != nil && b.Resync.End:
		if err := m.st.SetPeerInCursor(ctx, p.MasterID, b.Next); err != nil {
			return err
		}
		return m.st.SetPeerInResync(ctx, p.MasterID, nil, false)
	case b.Resync != nil:
		raw, err := json.Marshal(b.Resync)
		if err != nil {
			return err
		}
		return m.st.SetPeerInResync(ctx, p.MasterID, raw, p.InDue)
	case b.Next == p.InCursor:
		return nil
	}
	return m.st.SetPeerInCursor(ctx, p.MasterID, b.Next)
}

// receiveBatch processes a batch of the peer and then its resync page. The caller stores its cursor only after nil.
func (m *Master) receiveBatch(ctx context.Context, id string, b wire.PeerBatch) error {
	if err := m.ReceivePeerBatch(ctx, id, b); err != nil {
		return err
	}
	return m.applyResync(ctx, id, b)
}

// peerClient returns the client for a peer: our server certificate, the peer's CA pinned.
func (m *Master) peerClient(p store.Peer) (*http.Client, error) {
	cert, err := m.server.GetCertificate(nil)
	if err != nil {
		return nil, err
	}
	return peer.Client(p.CA, cert, p.ServerName)
}

// refreshPeerAddrs protects the addresses of the enabled peers from blocks. A literal address counts at once; a
// host name counts after two consecutive resolutions agree (ADR-0016). The protection changes only when the set
// changes, since every change adjusts the existing blocks.
func (m *Master) refreshPeerAddrs(ctx context.Context) error {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return err
	}
	f := m.fed
	var addrs []netip.Prefix
	for _, p := range ps {
		if !p.Enabled || p.Endpoint == "" {
			continue
		}
		host, _, err := net.SplitHostPort(p.Endpoint)
		if err != nil {
			continue
		}
		if a, err := netip.ParseAddr(host); err == nil {
			addrs = append(addrs, netset.Key(a))
			continue
		}
		ips, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
		if err != nil || len(ips) == 0 {
			continue
		}
		for _, ip := range f.confirmResolution(host, ips) {
			addrs = append(addrs, netset.Key(ip))
		}
	}
	addrs = netset.Merge(addrs)
	slices.SortFunc(addrs, func(a, b netip.Prefix) int { return strings.Compare(a.String(), b.String()) })
	f.mu.Lock()
	same := slices.Equal(addrs, f.protected)
	if !same {
		f.protected = slices.Clone(addrs)
	}
	f.mu.Unlock()
	if same {
		return nil
	}
	return m.SetPeerAddrs(ctx, addrs)
}

// confirmResolution records a resolution of a peer host name and returns the addresses confirmed so far: the
// full set of a name counts once two consecutive resolutions agree, so every address of the name is protected.
func (f *federation) confirmResolution(host string, ips []netip.Addr) []netip.Addr {
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	f.mu.Lock()
	defer f.mu.Unlock()
	prev, seen := f.seen[host]
	f.seen[host] = ips
	if seen && slices.Equal(prev, ips) {
		f.confirm[host] = ips
	}
	return f.confirm[host]
}

// pruneFederation deletes expired tombstones, votes of expired decisions and confirmations of decisions that are
// gone. The outbox is pruned by RunJobs.
func (m *Master) pruneFederation(ctx context.Context) {
	now := m.Now()
	if _, err := m.st.PruneTombstones(ctx, now); err != nil {
		m.log.Error("prune tombstones", "error", err)
	}
	if _, err := m.st.PruneReports(ctx, now); err != nil {
		m.log.Error("prune reports", "error", err)
	}
	if _, err := m.st.PruneConfirmations(ctx, now); err != nil {
		m.log.Error("prune confirmations", "error", err)
	}
}

// errCertRevoked refuses a peer certificate that was revoked by the operator.
var errCertRevoked = errors.New("certificate revoked")
