package master

import (
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"math"
	"net"
	"slices"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// ExportPeerOffer returns the signed offer of this master for its peers (peer export). The endpoint is empty for
// a master that only peers dial; it then receives everything through its own dialled connections.
func ExportPeerOffer(kp *sign.KeyPair, ca *pki.CA, cfg Config) (wire.Signed, error) {
	if len(cfg.ServerNames) == 0 {
		return wire.Signed{}, fmt.Errorf("%w: server_names must not be empty", ErrInvalid)
	}
	s, err := peer.SignOffer(kp, ca.DER(), peer.Offer{
		Master: cfg.MasterID, Operator: cfg.OperatorID, Endpoint: cfg.PeerEndpoint, ServerName: cfg.ServerNames[0],
	})
	if err != nil {
		return wire.Signed{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return s, nil
}

// OwnPeerOffer is the offer of the running master, signed with its current keys.
func (m *Master) OwnPeerOffer() (wire.Signed, error) { return ExportPeerOffer(m.keys, m.ca, m.cfg) }

// PreviewPeerOffer verifies a signed offer and returns it with the fingerprints the operator compares out of
// band. Nothing is stored; AddPeer takes the fingerprints the operator confirmed.
func PreviewPeerOffer(raw []byte) (peer.Offer, peer.Fingerprints, error) {
	o, err := peer.ParseOffer(raw)
	if err != nil {
		return peer.Offer{}, peer.Fingerprints{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return o, o.Prints(), nil
}

// Peer roles (the stored role of the reference). The role is kept with the peer; canary applies to
// downstream submasters only.
const (
	RolePeer                = "peer"
	RoleUpstreamCommunity   = "upstream_community"
	RoleDownstreamSubmaster = "downstream_submaster"
)

// PeerSpec is what the operator sets for a new peer. The policies are JSON texts (see peer.ParseAccept). Empty
// fields take the default or the value of the offer.
type PeerSpec struct {
	Role          string // "peer" (default), "upstream_community" or "downstream_submaster"
	Canary        bool   // voluntary canary subset, downstream_submaster only
	Disabled      bool   // import the peer disabled
	Receive       string // "apply", "observe" or "none" (default)
	SendEnabled   bool
	TrustLevel    string // empty: "observer"
	Trust         float64
	OperatorID    string // empty: the operator of the offer
	Endpoint      string // host:port this master dials; empty: the endpoint of the offer
	ServerName    string // TLS server name; empty: the one of the offer
	AcceptPolicy  string
	ForwardPolicy string
	RateLimits    string // JSON of RateLimits; empty: the defaults
}

// PeerChange sets the parts of a peer that change; nil fields stay as they are. An empty OperatorID clears it.
type PeerChange struct {
	Enabled       *bool
	SendEnabled   *bool
	Receive       *string
	Role          *string
	Canary        *bool
	Trust         *float64
	TrustLevel    *string
	OperatorID    *string
	Endpoint      *string
	ServerName    *string
	AcceptPolicy  *string
	ForwardPolicy *string
	RateLimits    *string
}

// RateLimits bound the messages of one peer and the signature checks it costs (per peer, see federation.go). Zero
// fields take the defaults.
type RateLimits struct {
	MessagesPerMinute int `json:"messages_per_minute"`
	MessageBurst      int `json:"message_burst"`
	VerifyPerMinute   int `json:"verify_per_minute"`
	VerifyBurst       int `json:"verify_burst"`
}

// maxPeerRate bounds each rate limit.
const maxPeerRate = 1_000_000

func defaultRateLimits() RateLimits {
	return RateLimits{MessagesPerMinute: peerMessagesPerMin, MessageBurst: peerMessageBurst,
		VerifyPerMinute: peerVerifyPerMin, VerifyBurst: peerVerifyBurst}
}

// parseRateLimits reads the JSON of a peer's limits and fills the defaults. The result is the stored form.
func parseRateLimits(text string) (RateLimits, error) {
	var rl RateLimits
	if text != "" {
		dec := json.NewDecoder(bytes.NewReader([]byte(text)))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&rl); err != nil || dec.More() {
			return RateLimits{}, fmt.Errorf("%w: rate_limits", ErrInvalid)
		}
	}
	def := defaultRateLimits()
	for _, f := range []struct {
		v   *int
		def int
	}{{&rl.MessagesPerMinute, def.MessagesPerMinute}, {&rl.MessageBurst, def.MessageBurst},
		{&rl.VerifyPerMinute, def.VerifyPerMinute}, {&rl.VerifyBurst, def.VerifyBurst}} {
		if *f.v == 0 {
			*f.v = f.def
		}
		if *f.v < 0 || *f.v > maxPeerRate {
			return RateLimits{}, fmt.Errorf("%w: rate_limits must be between 1 and %d", ErrInvalid, maxPeerRate)
		}
	}
	return rl, nil
}

// loadRates gives each peer its stored limits, unless it has them in memory already.
func (m *Master) loadRates(ctx context.Context) error {
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return err
	}
	for _, p := range ps {
		m.fed.mu.Lock()
		_, ok := m.fed.rates[p.MasterID]
		m.fed.mu.Unlock()
		if ok {
			continue
		}
		rl, err := parseRateLimits(string(p.RateLimits))
		if err != nil {
			return err
		}
		m.fed.setRates(p.MasterID, rl)
	}
	return nil
}

// AddPeer pins a peer from its offer. confirm are the fingerprints the operator checked out of band; they must
// match the offer, so that a changed offer is refused. A key that was revoked, for example by an earlier removal
// without keep_key, is refused as well. Requires admin.
func (m *Master) AddPeer(ctx context.Context, actor Actor, raw []byte, confirm peer.Fingerprints,
	spec PeerSpec) (store.Peer, error) {
	if err := actor.require(store.RoleAdmin); err != nil {
		return store.Peer{}, err
	}
	o, prints, err := PreviewPeerOffer(raw)
	if err != nil {
		return store.Peer{}, err
	}
	if prints != confirm {
		return store.Peer{}, fmt.Errorf("%w: fingerprints do not match the offer", ErrInvalid)
	}
	if o.Master == m.cfg.MasterID {
		return store.Peer{}, fmt.Errorf("%w: the offer is our own", ErrInvalid)
	}
	p, err := newPeerRow(o, spec, m.Now())
	if err != nil {
		return store.Peer{}, err
	}
	key, err := hex.DecodeString(o.KeyID)
	if err != nil {
		return store.Peer{}, fmt.Errorf("%w: key id", ErrInvalid)
	}
	revoked, err := m.st.IsRevoked(ctx, store.RevokeKeyID, key)
	if err != nil {
		return store.Peer{}, err
	}
	if revoked {
		return store.Peer{}, fmt.Errorf("%w: the key of %s is revoked", ErrConflict, o.Master)
	}
	audit := m.auditBy(actor, "peer.add", o.Master, map[string]any{
		"key_id": o.KeyID, "ca_fingerprint": prints.CA, "operator": p.OperatorID, "receive": p.Receive,
		"send": p.SendEnabled, "endpoint": p.Endpoint, "role": p.Role, "enabled": p.Enabled,
	})
	if err := m.st.PutPeer(ctx, p, *audit); err != nil {
		return store.Peer{}, mapStoreErr(err)
	}
	m.fed.setRates(p.MasterID, mustRates(p.RateLimits))
	m.fed.forgetEndpoint(p.Endpoint)
	m.refreshPeerAddrs(ctx)
	return p, nil
}

// mustRates returns the limits of a stored peer; its JSON was checked when it was stored.
func mustRates(text json.RawMessage) RateLimits {
	rl, err := parseRateLimits(string(text))
	if err != nil {
		return defaultRateLimits()
	}
	return rl
}

// newPeerRow builds the stored form of a peer from its offer and the operator's spec. A new peer starts with a
// full resync in both directions.
func newPeerRow(o peer.Offer, spec PeerSpec, nowMs int64) (store.Peer, error) {
	if spec.Role == "" {
		spec.Role = RolePeer
	}
	if !validRole(spec.Role) || (spec.Canary && spec.Role != RoleDownstreamSubmaster) {
		return store.Peer{}, fmt.Errorf("%w: role %q, or canary without downstream_submaster", ErrInvalid, spec.Role)
	}
	if spec.Receive == "" {
		spec.Receive = "none"
	}
	switch spec.Receive {
	case "apply", "observe", "none":
	default:
		return store.Peer{}, fmt.Errorf("%w: receive mode %q", ErrInvalid, spec.Receive)
	}
	if spec.TrustLevel == "" {
		spec.TrustLevel = "observer"
	}
	if !validTrustLevel(spec.TrustLevel) || spec.Trust < 0 || math.IsNaN(spec.Trust) || math.IsInf(spec.Trust, 0) {
		return store.Peer{}, fmt.Errorf("%w: trust", ErrInvalid)
	}
	acc, fwd, err := policyJSON(spec.AcceptPolicy, spec.ForwardPolicy)
	if err != nil {
		return store.Peer{}, err
	}
	rl, err := parseRateLimits(spec.RateLimits)
	if err != nil {
		return store.Peer{}, err
	}
	rlJSON, _ := json.Marshal(rl)
	p := store.Peer{
		MasterID: o.Master, OperatorID: o.Operator, CA: o.CA, PublicKey: o.PublicKey, KeyID: o.KeyID,
		Endpoint: o.Endpoint, ServerName: o.ServerName, Enabled: !spec.Disabled, SendEnabled: spec.SendEnabled,
		Receive: spec.Receive, Trust: spec.Trust, TrustLevel: spec.TrustLevel, Role: spec.Role,
		Canary: spec.Canary, RateLimits: rlJSON, AcceptPolicy: acc, ForwardPolicy: fwd, AddedAtMs: nowMs,
		EndpointSetMs: nowMs, OutDue: true, InDue: true,
	}
	if spec.OperatorID != "" {
		if !peer.ValidID(spec.OperatorID) {
			return store.Peer{}, fmt.Errorf("%w: operator id", ErrInvalid)
		}
		p.OperatorID = spec.OperatorID
	}
	if spec.Endpoint != "" {
		if err := checkEndpoint(spec.Endpoint); err != nil {
			return store.Peer{}, err
		}
		p.Endpoint = spec.Endpoint
	}
	if spec.ServerName != "" {
		p.ServerName = spec.ServerName
	}
	return p, nil
}

// policyJSON checks the accept and forward policy texts and returns their stored form.
func policyJSON(accept, forward string) (json.RawMessage, json.RawMessage, error) {
	acc, err := peer.ParseAccept(accept)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	fwd, err := peer.ParseForward(forward)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	accJSON, _ := json.Marshal(acc)
	fwdJSON, _ := json.Marshal(fwd)
	return accJSON, fwdJSON, nil
}

// checkEndpoint accepts an empty endpoint or host:port of at most 255 characters.
func checkEndpoint(ep string) error {
	if ep == "" {
		return nil
	}
	if len(ep) > 255 {
		return fmt.Errorf("%w: endpoint is too long", ErrInvalid)
	}
	if _, _, err := net.SplitHostPort(ep); err != nil {
		return fmt.Errorf("%w: endpoint must be host:port", ErrInvalid)
	}
	return nil
}

func validTrustLevel(l string) bool {
	return slices.Contains(peer.TrustLevels, l)
}

func validRole(r string) bool {
	return r == RolePeer || r == RoleUpstreamCommunity || r == RoleDownstreamSubmaster
}

// UpdatePeer changes the settings of a peer. Disabling it, or leaving the apply mode, withdraws the decisions
// adopted from it; a run of the resync that is in progress starts again after a disable. Requires admin.
func (m *Master) UpdatePeer(ctx context.Context, actor Actor, masterID string, ch PeerChange) (store.Peer, error) {
	if err := actor.require(store.RoleAdmin); err != nil {
		return store.Peer{}, err
	}
	p, err := m.updatePeer(ctx, actor, masterID, ch)
	if err != nil {
		return store.Peer{}, err
	}
	m.refreshPeerAddrs(ctx)
	return p, nil
}

// updatePeer reads, changes and writes the peer under the decide lock. Penalties and disables are written under the
// same lock, so a write of the whole row cannot undo one that happened since an earlier read.
func (m *Master) updatePeer(ctx context.Context, actor Actor, masterID string, ch PeerChange) (store.Peer, error) {
	m.decide.Lock()
	defer m.decide.Unlock()
	p, err := m.st.Peer(ctx, masterID)
	if err != nil {
		return store.Peer{}, mapStoreErr(err)
	}
	if m.isLink(masterID) {
		if err := linkFieldsFixed(p, ch); err != nil {
			return store.Peer{}, err
		}
	}
	before := p
	if ch.Enabled != nil {
		p.Enabled = *ch.Enabled
	}
	if ch.SendEnabled != nil {
		p.SendEnabled = *ch.SendEnabled
	}
	if ch.Receive != nil {
		p.Receive = *ch.Receive
	}
	if ch.Role != nil {
		p.Role = *ch.Role
	}
	if ch.Canary != nil {
		p.Canary = *ch.Canary
	}
	if ch.Trust != nil {
		p.Trust = *ch.Trust
	}
	if ch.TrustLevel != nil {
		p.TrustLevel = *ch.TrustLevel
	}
	if ch.OperatorID != nil {
		if *ch.OperatorID != "" && !peer.ValidID(*ch.OperatorID) {
			return store.Peer{}, fmt.Errorf("%w: operator id", ErrInvalid)
		}
		p.OperatorID = *ch.OperatorID
	}
	if ch.Endpoint != nil {
		if err := checkEndpoint(*ch.Endpoint); err != nil {
			return store.Peer{}, err
		}
		p.Endpoint = *ch.Endpoint
		// Set again, also to the same value: the administrator confirms the addresses anew, within a new window.
		p.EndpointSetMs = m.Now()
		p.ConfirmedAddrs = nil
	}
	if ch.ServerName != nil {
		if *ch.ServerName == "" || len(*ch.ServerName) > 255 {
			return store.Peer{}, fmt.Errorf("%w: tls server name", ErrInvalid)
		}
		p.ServerName = *ch.ServerName
	}
	if ch.AcceptPolicy != nil || ch.ForwardPolicy != nil {
		acc, fwd := string(p.AcceptPolicy), string(p.ForwardPolicy)
		if ch.AcceptPolicy != nil {
			acc = *ch.AcceptPolicy
		}
		if ch.ForwardPolicy != nil {
			fwd = *ch.ForwardPolicy
		}
		if p.AcceptPolicy, p.ForwardPolicy, err = policyJSON(acc, fwd); err != nil {
			return store.Peer{}, err
		}
	}
	var rl RateLimits
	if ch.RateLimits != nil {
		if rl, err = parseRateLimits(*ch.RateLimits); err != nil {
			return store.Peer{}, err
		}
		p.RateLimits, _ = json.Marshal(rl)
	}
	if err := m.checkPeerMode(p); err != nil {
		return store.Peer{}, err
	}
	audit := m.auditBy(actor, "peer.update", masterID, map[string]any{
		"enabled": p.Enabled, "send": p.SendEnabled, "receive": p.Receive, "trust": p.Trust,
		"trust_level": p.TrustLevel, "role": p.Role, "canary": p.Canary, "endpoint": p.Endpoint,
		"operator": p.OperatorID,
	})
	if m.resyncOnChange(before, p) {
		// The withdrawal and the resync request belong together: a cut-off request must not leave the decisions gone.
		ctx = context.WithoutCancel(ctx)
	}
	if ch.Enabled != nil && !p.Enabled {
		// The withdrawal is one transaction per decision and may outlive the request: a cut-off request must not leave
		// the peer enabled with part of its blocks gone.
		ctx = context.WithoutCancel(ctx)
		if _, err := m.withdrawThrough(ctx, p.MasterID, "peer disabled"); err != nil {
			return store.Peer{}, err
		}
	} else if before.Receive == "apply" && p.Receive != "apply" {
		if _, err := m.withdrawAllFrom(ctx, p.MasterID, "peer disabled or no longer applied", true); err != nil {
			return store.Peer{}, err
		}
	} else if before.Receive == "observe" && p.Receive == "apply" && !m.isLink(masterID) {
		// Observed decisions are not blocks: they go, and the resync that follows brings them back as blocks.
		if _, err := m.withdrawAllFrom(ctx, p.MasterID, "receive mode no longer observes; the resync adopts them", true); err != nil {
			return store.Peer{}, err
		}
	}
	// Votes of a peer that no longer counts are dropped too, so they cannot hold back a valid vote (countedVotes).
	if !p.Enabled {
		if err := m.st.DropPeerVotes(ctx, masterID, true); err != nil {
			return store.Peer{}, err
		}
	} else if p.Receive != "apply" {
		if err := m.st.DropPeerVotes(ctx, masterID, false); err != nil {
			return store.Peer{}, err
		}
	}
	if !p.Enabled || p.Receive != "apply" {
		m.fed.mu.Lock()
		m.fed.dropAggregates(masterID)
		m.fed.mu.Unlock()
	}
	if err := m.st.UpdatePeer(ctx, p, *audit); err != nil {
		return store.Peer{}, mapStoreErr(err)
	}
	if ch.Endpoint != nil {
		m.fed.forgetEndpoint(p.Endpoint)
	}
	if before.Enabled && !p.Enabled {
		if err := m.abortResync(ctx, p); err != nil {
			return store.Peer{}, err
		}
	} else if m.resyncOnChange(before, p) {
		// Messages received before were discarded, only observed or refused: ask for a full run to get them.
		if err := m.fed.requestResync(masterID, func() error {
			return m.st.SetPeerInResync(ctx, masterID, nil, true)
		}); err != nil {
			return store.Peer{}, err
		}
	}
	if ch.RateLimits != nil {
		m.fed.setRates(masterID, rl)
	}
	return p, nil
}

// receiveGrows reports whether a change of the receive mode takes in messages that were discarded or only observed
// before: none to observe, or any mode to apply.
func receiveGrows(before, after string) bool {
	return before != after && (after == "apply" || before == "none")
}

// resyncOnChange reports whether a change of a peer lets in decisions that were discarded, only observed, refused or
// counted with less weight before, so that the peer sends its run again: a receive mode that grows, or a higher trust
// score, a higher trust level or another accept policy while the peer is enabled and receives. A community link is
// never resynced.
func (m *Master) resyncOnChange(before, after store.Peer) bool {
	if m.isLink(after.MasterID) {
		return false
	}
	if receiveGrows(before.Receive, after.Receive) {
		return true
	}
	if !after.Enabled || after.Receive == "none" {
		return false
	}
	return after.Trust > before.Trust ||
		slices.Index(peer.TrustLevels, after.TrustLevel) > slices.Index(peer.TrustLevels, before.TrustLevel) ||
		!bytes.Equal(before.AcceptPolicy, after.AcceptPolicy)
}

// abortResync drops the runs in progress of a peer and asks for a full resync in both directions: a disabled peer
// was withdrawn from, so when it is enabled again it must get everything back.
func (m *Master) abortResync(ctx context.Context, p store.Peer) error {
	return m.fed.requestResync(p.MasterID, func() error {
		if err := m.st.SetPeerOutResync(ctx, p.MasterID, nil, true); err != nil {
			return err
		}
		return m.st.SetPeerInResync(ctx, p.MasterID, nil, true)
	})
}

func (m *Master) checkPeerMode(p store.Peer) error {
	switch p.Receive {
	case "apply", "observe", "none":
	default:
		return fmt.Errorf("%w: receive mode %q", ErrInvalid, p.Receive)
	}
	if !validTrustLevel(p.TrustLevel) || p.Trust < 0 || math.IsNaN(p.Trust) || math.IsInf(p.Trust, 0) {
		return fmt.Errorf("%w: trust", ErrInvalid)
	}
	if !validRole(p.Role) || (p.Canary && p.Role != RoleDownstreamSubmaster) {
		return fmt.Errorf("%w: role %q, or canary without downstream_submaster", ErrInvalid, p.Role)
	}
	return nil
}

// RemovePeer withdraws the decisions adopted from a peer, revokes its key and removes it. With keepKey the key is
// not revoked, so the same peer can be imported again. The peer row goes last, so a failed run is repeated by a
// retry of the same call. Requires admin.
func (m *Master) RemovePeer(ctx context.Context, actor Actor, masterID string, keepKey bool) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	return m.removePeer(ctx, actor, "peer.remove", masterID, keepKey, nil)
}

// removePeer is RemovePeer with the audit action and details of the caller. The peer of the community link goes with
// its link and key (community_link.go).
func (m *Master) removePeer(ctx context.Context, actor Actor, action, masterID string, keepKey bool, extra map[string]any) error {
	p, err := m.st.Peer(ctx, masterID)
	if err != nil {
		return mapStoreErr(err)
	}
	key, err := hex.DecodeString(p.KeyID)
	if err != nil {
		return err
	}
	details := map[string]any{"key_id": p.KeyID, "keep_key": keepKey}
	maps.Copy(details, extra)
	audit := m.auditBy(actor, action, masterID, details)
	// The withdrawal is one transaction per decision and may outlive the request: a cut-off request must not leave
	// the peer behind with part of its blocks gone.
	ctx = context.WithoutCancel(ctx)
	m.stopDialer(masterID)
	err = m.locked(func() error {
		if _, err := m.withdrawThrough(ctx, masterID, "peer removed"); err != nil {
			return err
		}
		if !keepKey {
			if err := m.st.Revoke(ctx, store.Revocation{Kind: store.RevokeKeyID, Value: key, Reason: "peer removed",
				RevokedAtMs: m.Now()}); err != nil {
				return err
			}
		}
		m.fed.mu.Lock()
		m.fed.dropAggregates(masterID)
		m.fed.mu.Unlock()
		return mapStoreErr(m.st.DeletePeer(ctx, masterID, *audit))
	})
	if err != nil {
		return err
	}
	m.fed.forget(masterID)
	if m.com != nil {
		// The votes of a removed sub-master no longer count (community.Consensus.PurgePeer).
		m.com.PurgePeer(masterID)
	}
	if m.isLink(masterID) {
		m.dropLink(ctx)
	}
	m.refreshPeerAddrs(ctx)
	return nil
}

// WithdrawPeer withdraws the active decisions adopted from a peer and returns their number. The peer stays. It
// does not revoke them at their origin. Requires admin.
func (m *Master) WithdrawPeer(ctx context.Context, actor Actor, masterID string) (int, error) {
	if err := actor.require(store.RoleAdmin); err != nil {
		return 0, err
	}
	if _, err := m.st.Peer(ctx, masterID); err != nil {
		return 0, mapStoreErr(err)
	}
	var n int
	err := m.locked(func() error {
		var err error
		n, err = m.withdrawAllFrom(ctx, masterID, "withdrawn by operator", false)
		return err
	})
	if err != nil {
		return n, err
	}
	audit := m.auditBy(actor, "peer.withdraw", masterID, map[string]any{"withdrawn": n})
	_, err = m.st.AppendAudit(ctx, *audit)
	return n, mapStoreErr(err)
}

// withdrawAllFrom removes the active decisions adopted from a peer and returns their number; the caller holds the
// decide lock. The removal is not forwarded: the decisions of the peer are not revoked by their origin, so there
// is nothing to pass on. With relayed, the peer caused the removal (see WithdrawPeerDecision).
func (m *Master) withdrawAllFrom(ctx context.Context, from, reason string, relayed bool) (int, error) {
	refs, err := m.st.ActiveFrom(ctx, from)
	if err != nil {
		return 0, err
	}
	return m.withdrawRefs(ctx, refs, from, reason, relayed)
}

// withdrawThrough removes the active decisions that the peer originated or relayed, whoever delivered them, and
// returns their number; the caller holds the decide lock. Like withdrawAllFrom it is not forwarded. Each removal is
// its own transaction, and the query reads the rows that are still active, so a repeated call completes the work.
// The peer row must still exist: its key identifies the hops.
func (m *Master) withdrawThrough(ctx context.Context, masterID, reason string) (int, error) {
	refs, err := m.st.ActiveThrough(ctx, masterID)
	if err != nil {
		return 0, err
	}
	return m.withdrawRefs(ctx, refs, masterID, reason, true)
}

func (m *Master) withdrawRefs(ctx context.Context, refs []store.DecisionRef, from, reason string, relayed bool) (int, error) {
	for _, r := range refs {
		if err := m.withdrawLocked(ctx, r.Zone, r.ID, false, relayed, from, reason); err != nil {
			return 0, err
		}
	}
	return len(refs), nil
}

// locked runs fn under the decide lock, which admission of peer decisions also takes.
func (m *Master) locked(fn func() error) error {
	m.decide.Lock()
	defer m.decide.Unlock()
	return fn()
}

// RevokePeerCertificate refuses the certificate with this serial (hex) from now on, for example after a leak.
// Requires admin.
func (m *Master) RevokePeerCertificate(ctx context.Context, actor Actor, serialHex string) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	serial, err := hex.DecodeString(serialHex)
	if err != nil || len(serial) == 0 {
		return fmt.Errorf("%w: serial must be hex", ErrInvalid)
	}
	audit := m.auditBy(actor, "peer.cert_revoke", serialHex, nil)
	if err := m.st.Revoke(ctx, store.Revocation{Kind: store.RevokeCertSerial, Value: serial,
		Reason: "revoked by operator", RevokedAtMs: m.Now()}); err != nil {
		return mapStoreErr(err)
	}
	_, err = m.st.AppendAudit(ctx, *audit)
	return err
}

// PeerView is a peer as the admin API shows it: settings, state and counts. Keys and certificates are not shown;
// their fingerprints are.
type PeerView struct {
	PeerID         string           `json:"peer_id"`
	OperatorID     string           `json:"operator_id"`
	Endpoint       string           `json:"endpoint"`
	TLSServerName  string           `json:"tls_server_name"`
	Enabled        bool             `json:"enabled"`
	SendEnabled    bool             `json:"send_enabled"`
	ReceiveMode    string           `json:"receive_mode"`
	Role           string           `json:"role"`
	Canary         bool             `json:"canary"`
	TrustScore     float64          `json:"trust_score"`
	TrustLevel     string           `json:"trust_level"`
	AcceptPolicy   json.RawMessage  `json:"accept_policy"`
	ForwardPolicy  json.RawMessage  `json:"forward_policy"`
	RateLimits     json.RawMessage  `json:"rate_limits"`
	InSeq          int64            `json:"in_seq"`
	OutSeq         int64            `json:"out_seq"`
	CreatedAtMs    int64            `json:"created_at_ms"`
	Connected      bool             `json:"connected"`
	LastExchangeMs int64            `json:"last_exchange_ms"`
	ActiveApplied  int              `json:"active_applied"`
	ActiveObserved int              `json:"active_observed"`
	DecisionResult map[string]int64 `json:"decision_results"`
	CAFingerprint  string           `json:"ca_fingerprint"`
	KeyID          string           `json:"key_id"`
}

// peerView builds the view of a stored peer, with its counts and the state kept in memory.
func (m *Master) peerView(ctx context.Context, p store.Peer) (PeerView, error) {
	adopted, observed, err := m.st.PeerDecisionCounts(ctx, p.MasterID)
	if err != nil {
		return PeerView{}, err
	}
	o := peer.Offer{CA: p.CA, KeyID: p.KeyID}
	now := m.Now()
	f := m.fed
	f.mu.Lock()
	last := f.lastOK[p.MasterID]
	rejects := make(map[string]int64, len(f.rejects[p.MasterID]))
	for reason, n := range f.rejects[p.MasterID] {
		rejects[reason] = n
	}
	f.mu.Unlock()
	return PeerView{
		PeerID: p.MasterID, OperatorID: p.OperatorID, Endpoint: p.Endpoint, TLSServerName: p.ServerName,
		Enabled: p.Enabled, SendEnabled: p.SendEnabled, ReceiveMode: p.Receive, Role: p.Role, Canary: p.Canary,
		TrustScore: p.Trust, TrustLevel: p.TrustLevel, AcceptPolicy: p.AcceptPolicy,
		ForwardPolicy: p.ForwardPolicy, RateLimits: p.RateLimits, InSeq: p.InCursor, OutSeq: p.OutCursor,
		CreatedAtMs: p.AddedAtMs, Connected: last > 0 && now-last < connectedMs, LastExchangeMs: last,
		ActiveApplied: adopted, ActiveObserved: observed, DecisionResult: rejects,
		CAFingerprint: o.Prints().CA, KeyID: p.KeyID,
	}, nil
}

// PeerInfo returns the view of one peer. Requires viewer.
func (m *Master) PeerInfo(ctx context.Context, actor Actor, masterID string) (PeerView, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return PeerView{}, err
	}
	p, err := m.st.Peer(ctx, masterID)
	if err != nil {
		return PeerView{}, mapStoreErr(err)
	}
	return m.peerView(ctx, p)
}

// Peers returns the views of all peers. Requires viewer.
func (m *Master) Peers(ctx context.Context, actor Actor) ([]PeerView, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return nil, err
	}
	ps, err := m.st.Peers(ctx)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	out := make([]PeerView, 0, len(ps))
	for _, p := range ps {
		v, err := m.peerView(ctx, p)
		if err != nil {
			return nil, err
		}
		out = append(out, v)
	}
	return out, nil
}
