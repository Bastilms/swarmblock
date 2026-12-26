package master

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
	"golang.org/x/time/rate"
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
	h := peer.Handler(peer.Endpoint{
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
			// A poll with after means the peer processed our outbox up to after (see RecordCommunityAck).
			if err := m.st.RecordCommunityAck(ctx, id, after, m.Now()); err != nil {
				return wire.PeerBatch{}, err
			}
			m.fed.touch(id, m.Now())
			b, err := m.peerBatch(ctx, p, after, req)
			// We do not dial the caller, so this answer is how it learns that a full resync is needed.
			b.WantResync = p.InDue && !m.dials(p)
			return b, err
		},
		Receive: func(ctx context.Context, id string, b wire.PeerBatch) error {
			seq := m.fed.resyncSeq(id)
			p, err := m.st.Peer(ctx, id)
			if err != nil {
				return err
			}
			if err := m.receiveBatch(ctx, id, b); err != nil {
				return err
			}
			// A new run of the caller answers our request for a full resync; stop asking.
			if b.Resync != nil && p.RxRun != b.Resync.Run && !m.dials(p) {
				if err := m.fed.stepResync(id, seq, func() error {
					return m.st.SetPeerInResync(ctx, id, nil, false)
				}); err != nil {
					return err
				}
			}
			m.fed.touch(id, m.Now())
			return nil
		},
	})
	return m.serveTLS(ctx, ln, cfg, m.limitPolls(h))
}

// One GET signs up to 100 decisions, so a peer gets at most 2,000 signatures per second after the burst.
const (
	pollRatePerSec = 20
	pollBurst      = 100
)

// limitPolls allows one running poll and one running batch per peer (429 for a second one) and slows a peer over its
// rate down. Every method except POST is a poll: the GET route also serves HEAD, so HEAD must not bypass the limits.
// It delays instead of refusing, since a refused page would make an honest peer start its resync again. A batch
// holds its own slot, so a peer cannot hold any number of parallel batches (each up to wire.MaxPeerBytes).
func (m *Master) limitPolls(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := m.authPeer(r)
		if err != nil {
			// Not a peer: the handler refuses the request before it does any work.
			next.ServeHTTP(w, r)
			return
		}
		if r.Method == http.MethodPost {
			if !m.fed.admitPost(id) {
				http.Error(w, "another batch is running", http.StatusTooManyRequests)
				return
			}
			defer m.fed.releasePost(id)
			next.ServeHTTP(w, r)
			return
		}
		wait, release, ok := m.fed.admitPoll(id, time.Now())
		if !ok {
			http.Error(w, "another poll is running", http.StatusTooManyRequests)
			return
		}
		defer release()
		select {
		case <-r.Context().Done():
			return
		case <-time.After(wait):
		}
		next.ServeHTTP(w, r)
	})
}

// admitPost takes the POST slot of a peer; releasePost frees it. The slot is not the poll slot: a batch does not refuse
// a poll.
func (f *federation) admitPost(id string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.posting[id] {
		return false
	}
	f.posting[id] = true
	return true
}

func (f *federation) releasePost(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.posting, id)
}

// admitPoll takes the GET slot of a peer and charges its rate: the GET may run after wait. release frees the slot.
func (f *federation) admitPoll(id string, now time.Time) (wait time.Duration, release func(), ok bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.polling[id] {
		return 0, nil, false
	}
	lim := f.pollRates[id]
	if lim == nil {
		lim = rate.NewLimiter(rate.Limit(pollRatePerSec), pollBurst)
		f.pollRates[id] = lim
	}
	f.polling[id] = true
	return lim.ReserveN(now, 1).DelayFrom(now), func() {
		f.mu.Lock()
		defer f.mu.Unlock()
		delete(f.polling, id)
	}, true
}

func (m *Master) peerPool(ctx context.Context) (*x509.CertPool, error) {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	for _, p := range ps {
		// The CA of the link is the access master's: it must not authenticate peers here (see authPeer).
		if !p.Enabled || m.isLink(p.MasterID) {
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
		// The access master is not a peer of ours: its CA issues no master identity we accept.
		if err != nil || !p.Enabled || m.isLink(id) {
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
	if m.isLink(p.MasterID) {
		// The access master never dials us: the link is always dialled by this master.
		return p.Enabled && p.Endpoint != ""
	}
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
	if m.isLink(id) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			m.renewLink(ctx, id)
		}()
	}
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
	seq := m.fed.resyncSeq(id)
	p, err := m.st.Peer(ctx, id)
	if err != nil {
		return err
	}
	if !m.dials(p) || !p.SendEnabled {
		return nil
	}
	err = m.sendStep(ctx, p, seq)
	refused := errors.Is(err, peer.ErrRefused)
	// The position of the run moved before the page was sent, so a run that failed must start again.
	if err != nil && (p.OutResync != nil || refused) {
		// A refused peer has dropped what it held from us: a full resync must follow.
		if serr := m.fed.stepResync(id, seq, func() error {
			return m.st.SetPeerOutResync(ctx, id, nil, p.OutDue || refused)
		}); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err
}

func (m *Master) sendStep(ctx context.Context, p store.Peer, seq uint64) error {
	client, err := m.peerClient(p)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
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
		// The peer accepted the batch up to Next: its community versions count as delivered (RecordCommunityAck).
		if err := m.st.RecordCommunityAck(ctx, p.MasterID, b.Next, m.Now()); err != nil {
			return err
		}
		m.fed.touch(p.MasterID, m.Now())
	}
	switch {
	case b.Resync != nil && b.Resync.End:
		if err := m.st.SetPeerOutCursor(ctx, p.MasterID, b.Next); err != nil {
			return err
		}
		if err := m.fed.stepResync(p.MasterID, seq, func() error {
			return m.st.SetPeerOutResync(ctx, p.MasterID, nil, false)
		}); err != nil {
			return err
		}
		m.fed.mu.Lock()
		m.fed.outRunDone[p.MasterID] = m.Now()
		m.fed.mu.Unlock()
		return nil
	case b.Resync != nil:
		raw, err := json.Marshal(b.Resync)
		if err != nil {
			return err
		}
		return m.fed.stepResync(p.MasterID, seq, func() error {
			return m.st.SetPeerOutResync(ctx, p.MasterID, raw, p.OutDue)
		})
	case b.Next == p.OutCursor:
		return nil
	}
	return m.st.SetPeerOutCursor(ctx, p.MasterID, b.Next)
}

// receiveOnce long-polls the peer for its outbox or the next page of a resync run. The cursor and the run state
// move only after the batch was processed; a run that fails is dropped, so the next attempt starts it again.
func (m *Master) receiveOnce(ctx context.Context, id string) error {
	seq := m.fed.resyncSeq(id)
	p, err := m.st.Peer(ctx, id)
	if err != nil {
		return err
	}
	if !m.dials(p) {
		return nil
	}
	err = m.pollStep(ctx, p, seq)
	refused := errors.Is(err, peer.ErrRefused)
	if err != nil && (p.InResync != nil || refused) {
		if serr := m.fed.stepResync(id, seq, func() error {
			return m.st.SetPeerInResync(ctx, id, nil, p.InDue || refused)
		}); serr != nil {
			return errors.Join(err, serr)
		}
	}
	return err
}

func (m *Master) pollStep(ctx context.Context, p store.Peer, seq uint64) error {
	client, err := m.peerClient(p)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	// The link never resyncs: the access master's resync is unsigned, so its run and due flags are ignored.
	link := m.isLink(p.MasterID)
	req := ""
	switch {
	case link:
	case p.InResync != nil:
		req = string(p.InResync)
	case p.InDue:
		req = "start"
	}
	asked := m.Now()
	b, err := peer.Poll(ctx, client, p.Endpoint, p.InCursor, req)
	if err != nil {
		return err
	}
	if link {
		// The access master may withhold messages but must not withdraw decisions or skip redelivery by a resync.
		b.Resync = nil
	}
	if err := m.receiveBatch(ctx, p.MasterID, b); err != nil {
		return err
	}
	m.fed.touch(p.MasterID, m.Now())
	// The peer asks for a full resync. An answer that was computed before our last run ended may ask for that run
	// (a new peer is asked before its first run arrives), so it is ignored; the next poll asks again. A run that is
	// due or in progress already covers the request.
	m.fed.mu.Lock()
	doneAt := m.fed.outRunDone[p.MasterID]
	m.fed.mu.Unlock()
	if b.WantResync && !link && p.SendEnabled && doneAt < asked {
		cur, err := m.st.Peer(ctx, p.MasterID)
		if err != nil {
			return err
		}
		if cur.OutResync == nil && !cur.OutDue {
			if err := m.fed.requestResync(p.MasterID, func() error {
				return m.st.SetPeerOutResync(ctx, p.MasterID, nil, true)
			}); err != nil {
				return err
			}
		}
	}
	switch {
	case b.Resync != nil && b.Resync.End:
		if err := m.st.SetPeerInCursor(ctx, p.MasterID, b.Next); err != nil {
			return err
		}
		return m.fed.stepResync(p.MasterID, seq, func() error {
			return m.st.SetPeerInResync(ctx, p.MasterID, nil, false)
		})
	case b.Resync != nil:
		raw, err := json.Marshal(b.Resync)
		if err != nil {
			return err
		}
		return m.fed.stepResync(p.MasterID, seq, func() error {
			return m.st.SetPeerInResync(ctx, p.MasterID, raw, p.InDue)
		})
	case link:
		// The cursor of the access master only moves forward; every answer that is not full pauses the next poll.
		if b.Next > p.InCursor {
			if err := m.st.SetPeerInCursor(ctx, p.MasterID, b.Next); err != nil {
				return err
			}
		}
		if len(b.Messages) < wire.MaxPeerMessages {
			m.idleLink(ctx, p.MasterID)
		}
		return nil
	case b.Next == p.InCursor:
		m.idleLink(ctx, p.MasterID)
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

// peerClient returns the client for a peer: our server certificate, the peer's CA pinned. The link to a community
// presents the certificate of this master at the access master instead (see community_link.go).
func (m *Master) peerClient(p store.Peer) (*http.Client, error) {
	cert := m.linkCert(p.MasterID)
	if cert == nil {
		var err error
		if cert, err = m.server.GetCertificate(nil); err != nil {
			return nil, err
		}
	}
	return peer.Client(p.CA, cert, p.ServerName)
}

// idleLink waits linkPollPause after an empty answer of the access master, so that the link does not poll in a loop.
// Other peers answer their polls after a wait of their own and are not paused.
func (m *Master) idleLink(ctx context.Context, id string) {
	if !m.isLink(id) {
		return
	}
	select {
	case <-ctx.Done():
	case <-time.After(linkPollPause):
	}
}

// maxPeerAddrs bounds the addresses one host name of a peer may resolve to. A longer answer is ignored and alarms.
const maxPeerAddrs = 16

// peerAddrWindow is how long after the endpoint was set its first confirmed resolution counts as confirmed by the
// administrator. Later resolutions only protect new blocks: the peer's DNS controls when they happen.
const peerAddrWindow = time.Hour

// lookupHost resolves a host name of a peer endpoint. Master.resolve is replaced in tests.
func lookupHost(ctx context.Context, host string) ([]netip.Addr, error) {
	return net.DefaultResolver.LookupNetIP(ctx, "ip", host)
}

// endpointHost returns the host of the endpoint of an enabled peer, or false if the peer has none.
func endpointHost(p store.Peer) (string, bool) {
	if !p.Enabled || p.Endpoint == "" {
		return "", false
	}
	host, _, err := net.SplitHostPort(p.Endpoint)
	return host, err == nil
}

// forgetEndpoint drops the resolution memory of the host of an endpoint; see federation.forgetResolution.
func (f *federation) forgetEndpoint(endpoint string) {
	if host, _, err := net.SplitHostPort(endpoint); err == nil {
		f.forgetResolution(host)
	}
}

// storedAddrs decodes the confirmed addresses of a peer; none if the peer has not confirmed any.
func storedAddrs(raw []byte) ([]netip.Addr, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	var out []netip.Addr
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("confirmed addresses: %w", err)
	}
	return out, nil
}

// refreshPeerAddrs sets the addresses that protect blocks from the enabled peers (ADR-0016, ADR-0022). A literal
// address counts at once. A host name is resolved here, without the decide lock, and applied under it: its first
// confirmed resolution after the endpoint was set by an administrator is stored with the peer and adjusts the
// existing blocks. Later confirmed resolutions that differ protect new blocks only and raise an alarm.
func (m *Master) refreshPeerAddrs(ctx context.Context) error {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return err
	}
	answers := map[string][]netip.Addr{}
	for _, p := range ps {
		host, ok := endpointHost(p)
		if !ok {
			continue
		}
		if _, err := netip.ParseAddr(host); err == nil {
			continue
		}
		if ips, err := m.resolve(ctx, host); err == nil {
			answers[host] = ips
		}
	}
	m.decide.Lock()
	defer m.decide.Unlock()
	ps, err = m.st.Peers(ctx)
	if err != nil {
		return err
	}
	return m.applyPeerAddrs(ctx, ps, answers)
}

// applyPeerAddrs applies the resolutions answers to the peers ps; the caller holds decide. A host name without an
// answer keeps what it had. The protection is updated only when the set changes.
func (m *Master) applyPeerAddrs(ctx context.Context, ps []store.Peer, answers map[string][]netip.Addr) error {
	f := m.fed
	var confirmed, all []netip.Prefix
	for _, p := range ps {
		host, ok := endpointHost(p)
		if !ok {
			continue
		}
		if a, err := netip.ParseAddr(host); err == nil {
			confirmed = append(confirmed, netset.Key(a))
			all = append(all, netset.Key(a))
			continue
		}
		stored, err := storedAddrs(p.ConfirmedAddrs)
		if err != nil {
			return err
		}
		ips := answers[host]
		switch {
		case len(ips) > maxPeerAddrs:
			m.alarm(ctx, "peer_addresses_too_many", "peer_addresses_too_many/"+p.MasterID, "",
				"peer host name resolves to too many addresses; the answer is ignored",
				map[string]any{"peer": p.MasterID, "addresses": len(ips)})
		case len(ips) > 0:
			set, fresh := f.observe(host, ips)
			switch {
			case len(set) == 0:
			case len(stored) == 0 && m.Now()-p.EndpointSetMs <= peerAddrWindow.Milliseconds():
				// Also when another peer with the same host name confirmed the set before.
				raw, err := json.Marshal(set)
				if err != nil {
					return err
				}
				if err := m.st.SetPeerConfirmedAddrs(ctx, p.MasterID, raw); err != nil {
					return err
				}
				stored = set
			case !slices.Equal(stored, set) && (fresh || len(stored) == 0):
				// The key is the peer only: rotating answers raise one alarm per hour, the details keep the set.
				m.alarm(ctx, "peer_address_changed", "peer_address_changed/"+p.MasterID, "",
					"peer host name resolves to new addresses: they protect new blocks only",
					map[string]any{"peer": p.MasterID, "confirmed": stored, "resolved": set})
			}
		}
		for _, a := range stored {
			confirmed = append(confirmed, netset.Key(a))
			all = append(all, netset.Key(a))
		}
		for _, a := range f.confirmed(host) {
			all = append(all, netset.Key(a))
		}
	}
	confirmed, all = netset.Merge(confirmed), netset.Merge(all)
	slices.SortFunc(confirmed, netset.Compare)
	slices.SortFunc(all, netset.Compare)
	f.mu.Lock()
	adjust := !slices.Equal(confirmed, f.protected)
	changed := adjust || !slices.Equal(all, f.protectedNew)
	f.protected, f.protectedNew = slices.Clone(confirmed), slices.Clone(all)
	f.mu.Unlock()
	if !changed {
		return nil
	}
	return m.setPeerAddrsLocked(ctx, confirmed, all, adjust)
}

// observe records a resolution of a peer host name. Two equal resolutions in a row confirm the set: it is returned
// with fresh true if it differs from the last confirmed set. Every address of the name counts, not only the first.
func (f *federation) observe(host string, ips []netip.Addr) (set []netip.Addr, fresh bool) {
	slices.SortFunc(ips, netip.Addr.Compare)
	ips = slices.Compact(ips)
	f.mu.Lock()
	defer f.mu.Unlock()
	prev, seen := f.seen[host]
	f.seen[host] = ips
	if !seen || !slices.Equal(prev, ips) || slices.Equal(f.confirm[host], ips) {
		return f.confirm[host], false
	}
	f.confirm[host] = ips
	return ips, true
}

// confirmed returns the last confirmed set of a host name.
func (f *federation) confirmed(host string) []netip.Addr {
	f.mu.Lock()
	defer f.mu.Unlock()
	return slices.Clone(f.confirm[host])
}

// forgetResolution drops the answers and confirmations of a host name, so that the next two answers confirm anew.
func (f *federation) forgetResolution(host string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.seen, host)
	delete(f.confirm, host)
}

// pruneFederation deletes expired tombstones, votes of expired decisions, confirmations of decisions that are
// gone, expired aggregates of peers and idle resync runs. The outbox is pruned by RunJobs.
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
	m.fed.mu.Lock()
	m.fed.expireAggregates(now, "")
	m.fed.mu.Unlock()
	m.fed.expireRuns(now)
}

// errCertRevoked refuses a peer certificate that was revoked by the operator.
var errCertRevoked = errors.New("certificate revoked")
