package master

import (
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// A small master joins a community through an access master (ADR-0014). The join redeems a token once and stores
// the community master as an ordinary peer row (role upstream_community, pinned key and access CA) together with the
// membership row. The messages are pulled from the access master with the certificate of this master; the receive
// path is the one of the peers.

// linkKeyName is the key store entry of the TLS key of the link: the ML-DSA-65 seed of the certificate.
const linkKeyName = "community-link"

// linkPollPause is the wait after an empty answer of the access master; its answers are immediate, so polling
// without it would spin.
const linkPollPause = 30 * time.Second

// communityLink is the running link. Renewal replaces the whole value; the key stays the same.
type communityLink struct {
	peerID string // master ID of the community master, the peer row of the link
	key    *mldsa.PrivateKey
	cert   *tls.Certificate
}

// communityState is the link of this master. ks is the key store that holds the TLS key; joining is set while a join
// or a leave runs.
type communityState struct {
	ks      pki.KeyStore
	cur     atomic.Pointer[communityLink]
	joining atomic.Bool
}

// CommunityJoin holds the settings of a join. Receive is "apply", "observe" or "none"; AcceptPolicy is a JSON
// object, empty for the default.
type CommunityJoin struct {
	Token        string
	SendEnabled  bool
	Receive      string
	AcceptPolicy string
}

// CommunityJoined is the answer of a join.
type CommunityJoined struct {
	AccountID       string
	AccessMasterID  string
	CommunityMaster string
	GraceUntilMs    int64
	DataEndpoint    string // client endpoint of the access master, chosen by it
}

// StartCommunity loads the link of this master, if it has one, and keeps ks for the join and the leave. Call it before
// RunPeers.
func (m *Master) StartCommunity(ctx context.Context, ks pki.KeyStore) error {
	m.link.ks = ks
	l, err := m.st.CommunityLink(ctx)
	if errors.Is(err, store.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	cl, err := m.loadLink(ctx, l)
	if err != nil {
		return fmt.Errorf("community link: %w", err)
	}
	m.link.cur.Store(cl)
	return nil
}

// loadLink reads the TLS key and checks the stored certificate against it, the peer row and the membership.
func (m *Master) loadLink(ctx context.Context, l store.CommunityLink) (*communityLink, error) {
	seed, err := m.link.ks.Load(ctx, linkKeyName)
	if err != nil {
		return nil, err
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	p, err := m.st.Peer(ctx, l.PeerID)
	if err != nil {
		return nil, err
	}
	leaf, err := x509.ParseCertificate(l.Cert)
	if err != nil {
		return nil, err
	}
	// The expiry is not checked here: an expired link loads and reports itself on renewal.
	if err := access.VerifyMemberCert(l.Cert, key.PublicKey(), p.CA, l.AccessMasterID, l.AccountID, leaf.NotBefore); err != nil {
		return nil, err
	}
	return &communityLink{peerID: l.PeerID, key: key, cert: &tls.Certificate{Certificate: [][]byte{l.Cert},
		PrivateKey: key, Leaf: leaf}}, nil
}

// isLink reports whether id is the peer row of the running link.
func (m *Master) isLink(id string) bool {
	l := m.link.cur.Load()
	return l != nil && l.peerID == id
}

// linkCert returns the certificate of this master for the link, nil if the peer is not the link.
func (m *Master) linkCert(id string) *tls.Certificate {
	if l := m.link.cur.Load(); l != nil && l.peerID == id {
		return l.cert
	}
	return nil
}

// JoinCommunity redeems the token at the access master it names and stores the link. Requires admin. Every refusal
// before the redemption leaves the token usable. The token never appears in the audit log or in an error.
func (m *Master) JoinCommunity(ctx context.Context, actor Actor, req CommunityJoin) (CommunityJoined, error) {
	if err := actor.require(store.RoleAdmin); err != nil {
		return CommunityJoined{}, err
	}
	if m.access.Load() != nil {
		return CommunityJoined{}, fmt.Errorf("%w: this master is an access master", ErrConflict)
	}
	if m.com != nil {
		return CommunityJoined{}, fmt.Errorf("%w: this master runs the community role", ErrConflict)
	}
	if m.link.ks == nil {
		return CommunityJoined{}, errors.New("community link is not started")
	}
	switch req.Receive {
	case "apply", "observe", "none":
	default:
		return CommunityJoined{}, fmt.Errorf("%w: receive mode %q", ErrInvalid, req.Receive)
	}
	fwd := "{}"
	if req.SendEnabled {
		fwd = `{"send_aggregates":true}`
	}
	acc, fwdJSON, err := policyJSON(req.AcceptPolicy, fwd)
	if err != nil {
		return CommunityJoined{}, err
	}
	tok, err := access.ParseToken(req.Token)
	if err != nil {
		return CommunityJoined{}, fmt.Errorf("%w: invalid token", ErrInvalid)
	}
	if !m.link.joining.CompareAndSwap(false, true) {
		return CommunityJoined{}, fmt.Errorf("%w: a join or a leave is running", ErrConflict)
	}
	defer m.link.joining.Store(false)
	if m.link.cur.Load() != nil {
		return CommunityJoined{}, fmt.Errorf("%w: this master has already joined an access master", ErrConflict)
	}
	// Checks that need no redemption: the community key must be new and not revoked.
	if _, err := m.st.PeerByKeyID(ctx, tok.CommunityKey); err == nil {
		return CommunityJoined{}, fmt.Errorf("%w: a peer with the key of the community exists", ErrConflict)
	} else if !errors.Is(err, store.ErrNotFound) {
		return CommunityJoined{}, err
	}
	ckey, err := hex.DecodeString(tok.CommunityKey)
	if err != nil {
		return CommunityJoined{}, fmt.Errorf("%w: community key id", ErrInvalid)
	}
	revoked, err := m.st.IsRevoked(ctx, store.RevokeKeyID, ckey)
	if err != nil {
		return CommunityJoined{}, err
	}
	if revoked {
		return CommunityJoined{}, fmt.Errorf("%w: the community key is revoked", ErrConflict)
	}
	// Intent first and fail closed: without its audit entry the token is not redeemed.
	intent := m.auditBy(actor, "community.join_intended", tok.Endpoint, map[string]any{
		"access_key_id": tok.AccessKeyID, "community_key_id": tok.CommunityKey,
		"ca_fingerprint": hex.EncodeToString(tok.CAFinger), "endpoint": tok.Endpoint,
	})
	if _, err := m.st.AppendAudit(ctx, *intent); err != nil {
		return CommunityJoined{}, fmt.Errorf("audit join intent: %w", err)
	}
	csrKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return CommunityJoined{}, err
	}
	signing := m.keys
	// The token is spent once the redemption is sent: a cancelled request must not lose the membership.
	ctx = context.WithoutCancel(ctx)
	mem, err := access.Join(ctx, req.Token, signing, csrKey)
	if err != nil {
		// The remote text is short and never carries the token; the refusal is reported as it is.
		return CommunityJoined{}, fmt.Errorf("%w: join refused: %v", ErrInvalid, truncateErr(err))
	}
	if err := m.checkMembership(mem); err != nil {
		return CommunityJoined{}, err
	}
	host, _, _ := net.SplitHostPort(mem.DataEndpoint)
	head, err := m.st.OutboxHead(ctx)
	if err != nil {
		return CommunityJoined{}, err
	}
	now := m.Now()
	rl, _ := json.Marshal(defaultRateLimits())
	p := store.Peer{
		MasterID: mem.CommunityMaster, CA: mem.CA, PublicKey: mem.CommunityKey.Bytes(), KeyID: mem.CommunityKey.KeyID(),
		Endpoint: mem.DataEndpoint, ServerName: host, Enabled: true, SendEnabled: req.SendEnabled,
		Receive: req.Receive, Trust: 0.5, TrustLevel: "trusted", Role: RoleUpstreamCommunity, RateLimits: rl,
		AcceptPolicy: acc, ForwardPolicy: fwdJSON, OutCursor: head, AddedAtMs: now, EndpointSetMs: now,
	}
	link := store.CommunityLink{PeerID: mem.CommunityMaster, AccessMasterID: mem.AccessMasterID,
		AccountID: mem.AccountID, Cert: mem.Cert, GraceUntilMs: mem.GraceUntil.UnixMilli(), JoinedAtMs: now}
	leaf, err := x509.ParseCertificate(mem.Cert)
	if err != nil {
		return CommunityJoined{}, err
	}
	// Checked before the link is set: a foreign peer with this ID would count as the link for a moment.
	if _, err := m.st.Peer(ctx, mem.CommunityMaster); err == nil {
		return CommunityJoined{}, fmt.Errorf("%w: a peer with this id or key exists; the token is used up, ask for a new one", ErrConflict)
	} else if !errors.Is(err, store.ErrNotFound) {
		return CommunityJoined{}, err
	}
	// The key is stored before the rows; a failed write removes it again.
	if err := m.link.ks.Store(ctx, linkKeyName, csrKey.Bytes()); err != nil {
		return CommunityJoined{}, fmt.Errorf("store link key: %w", err)
	}
	// The link is set before its rows: a reconcile that sees the rows must find the link, or it starts the dialer
	// without the renewal. A failed write clears it again.
	m.link.cur.Store(&communityLink{peerID: p.MasterID, key: csrKey, cert: &tls.Certificate{
		Certificate: [][]byte{mem.Cert}, PrivateKey: csrKey, Leaf: leaf}})
	audit := m.auditBy(actor, "community.joined", mem.AccessMasterID, map[string]any{
		"account_id": mem.AccountID, "community_master_id": mem.CommunityMaster,
		"grace_until_ms": link.GraceUntilMs, "send_enabled": req.SendEnabled, "receive_mode": req.Receive,
		"data_endpoint": mem.DataEndpoint,
	})
	if err := m.st.PutCommunityLink(ctx, p, link, *audit); err != nil {
		m.dropLink(ctx)
		if errors.Is(err, store.ErrExists) {
			return CommunityJoined{}, fmt.Errorf("%w: a peer with this id or key exists; the token is used up, ask for a new one", ErrConflict)
		}
		return CommunityJoined{}, err
	}
	m.fed.setRates(p.MasterID, mustRates(p.RateLimits))
	m.refreshPeerAddrs(ctx)
	return CommunityJoined{AccountID: mem.AccountID, AccessMasterID: mem.AccessMasterID,
		CommunityMaster: mem.CommunityMaster, GraceUntilMs: link.GraceUntilMs, DataEndpoint: mem.DataEndpoint}, nil
}

// checkMembership checks the ids and endpoint of a join answer against the project rules and against this master.
func (m *Master) checkMembership(mem access.Membership) error {
	for _, id := range []string{mem.AccessMasterID, mem.AccountID, mem.CommunityMaster} {
		if !peer.ValidID(id) {
			return fmt.Errorf("%w: the join answer carries an invalid id", ErrInvalid)
		}
	}
	if mem.AccessMasterID == m.cfg.MasterID || mem.CommunityMaster == m.cfg.MasterID {
		return fmt.Errorf("%w: the join answer names this master", ErrInvalid)
	}
	if host, port, err := net.SplitHostPort(mem.DataEndpoint); err != nil || host == "" || port == "" {
		return fmt.Errorf("%w: the access master's client endpoint is not usable; the token is used up, ask for a new one", ErrInvalid)
	}
	if err := checkEndpoint(mem.DataEndpoint); err != nil {
		return fmt.Errorf("%w: the access master's client endpoint: %v", ErrInvalid, err)
	}
	return nil
}

// eraseLinkKey replaces the TLS key of the link by an empty entry, so that no key is left after a failed join or a
// leave. The key store has no delete; an empty entry holds no key.
func (m *Master) eraseLinkKey(ctx context.Context) {
	// Cleanup runs after the rows are gone; a cancelled request must not leave the key behind.
	if err := m.link.ks.Store(context.WithoutCancel(ctx), linkKeyName, nil); err != nil {
		slog.Error("community link key not erased", "error", err)
	}
}

// LeaveCommunity stops the link, withdraws the decisions adopted from the community master, and removes its peer row
// with the membership and the key. The community key is not revoked, so the community can be joined again. Requires
// admin.
func (m *Master) LeaveCommunity(ctx context.Context, actor Actor) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	cur := m.link.cur.Load()
	if cur == nil {
		return fmt.Errorf("%w: not joined", ErrNotFound)
	}
	if !m.link.joining.CompareAndSwap(false, true) {
		return fmt.Errorf("%w: a join or a leave is running", ErrConflict)
	}
	defer m.link.joining.Store(false)
	l, err := m.st.CommunityLink(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	return m.removePeer(ctx, actor, "community.left", cur.peerID, true, map[string]any{
		"account_id": l.AccountID, "access_master_id": l.AccessMasterID})
}

// dropLink ends the link in memory after its peer row is gone: the TLS key is erased, the dialer stops.
func (m *Master) dropLink(ctx context.Context) {
	m.link.cur.Store(nil)
	m.eraseLinkKey(ctx)
}

// stopDialer cancels the dialer of a peer, if one runs.
func (m *Master) stopDialer(id string) {
	f := m.fed
	f.mu.Lock()
	defer f.mu.Unlock()
	if cancel, ok := f.dialing[id]; ok {
		cancel()
		delete(f.dialing, id)
	}
}

// renewLink renews the certificate of the link with its key before it expires, until ctx ends or the link is gone.
// A failed renewal is retried with backoff; an expired certificate can no longer renew and is reported as an error.
func (m *Master) renewLink(ctx context.Context, id string) {
	fails := 0
	for {
		cur := m.link.cur.Load()
		if cur == nil || cur.peerID != id {
			return
		}
		leaf := cur.cert.Leaf
		if !m.clock().Before(leaf.NotAfter) {
			slog.Error("community link certificate expired: the link stays down until this master joins again",
				"peer", id, "expired_at", leaf.NotAfter)
			return
		}
		if delay := pki.RenewalDelay(leaf.NotBefore, leaf.NotAfter, m.clock(), pki.DefaultRenewFraction, rand.Float64()); delay > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(min(delay, time.Hour)): // short steps: robust against clock jumps
			}
			continue
		}
		if err := m.renewLinkOnce(ctx, id); err != nil {
			slog.Error("community link certificate renewal failed", "peer", id, "attempt", fails+1, "error", err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(pki.RetryDelay(fails)):
			}
			fails++
			continue
		}
		fails = 0
		slog.Info("community link certificate renewed", "peer", id)
		// Even a valid answer must not start another renewal at once.
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Minute):
		}
	}
}

// renewLinkOnce asks the access master for a new certificate with the same key, checks it and stores it. The new
// certificate is used from the next connection on.
func (m *Master) renewLinkOnce(ctx context.Context, id string) error {
	cur := m.link.cur.Load()
	if cur == nil || cur.peerID != id {
		return errors.New("not joined")
	}
	p, err := m.st.Peer(ctx, id)
	if err != nil {
		return err
	}
	l, err := m.st.CommunityLink(ctx)
	if err != nil {
		return err
	}
	csr, err := pki.NewCSR(cur.key)
	if err != nil {
		return err
	}
	client, err := m.peerClient(p)
	if err != nil {
		return err
	}
	defer client.CloseIdleConnections()
	var resp wire.CertResponse
	status, err := session.PostJSON(ctx, client, "https://"+p.Endpoint+wire.PathRenew, wire.RenewRequest{CSR: csr}, &resp)
	if err != nil {
		return err
	}
	if status != http.StatusOK {
		return fmt.Errorf("renewal answered %d", status)
	}
	if err := access.VerifyMemberCert(resp.Cert, cur.key.PublicKey(), p.CA, l.AccessMasterID, l.AccountID, time.Now()); err != nil {
		return err
	}
	leaf, err := x509.ParseCertificate(resp.Cert)
	if err != nil {
		return err
	}
	if !leaf.NotAfter.After(cur.cert.Leaf.NotAfter) {
		return errors.New("renewal answered a certificate that does not outlast the current one")
	}
	if err := m.st.SetCommunityLinkCert(ctx, resp.Cert); err != nil {
		return err
	}
	m.link.cur.Store(&communityLink{peerID: id, key: cur.key, cert: &tls.Certificate{
		Certificate: [][]byte{resp.Cert}, PrivateKey: cur.key, Leaf: leaf}})
	return nil
}

// linkFieldsFixed refuses the changes of the link's connection settings: the join sets them and a renewal relies on
// them. A value that is already the stored one is accepted.
func linkFieldsFixed(p store.Peer, ch PeerChange) error {
	switch {
	case ch.Endpoint != nil && *ch.Endpoint != p.Endpoint:
		return fmt.Errorf("%w: the endpoint of the community link is set by the join", ErrConflict)
	case ch.ServerName != nil && *ch.ServerName != p.ServerName:
		return fmt.Errorf("%w: the server name of the community link is set by the join", ErrConflict)
	case ch.Role != nil && *ch.Role != p.Role:
		return fmt.Errorf("%w: the role of the community link is fixed", ErrConflict)
	}
	return nil
}

// truncateErr returns the text of err, cut to 200 bytes.
func truncateErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200]
	}
	return s
}
