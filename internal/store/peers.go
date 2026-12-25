package store

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Peer is another master of the federation with its pinned keys, modes and policies (ADR-0013, ADR-0027).
// Keys are immutable: a changed key is a new peer. Times are Unix milliseconds.
type Peer struct {
	MasterID      string
	OperatorID    string
	CA            []byte // DER certificate of the peer's CA
	PublicKey     []byte // hybrid signing key of the peer
	KeyID         string // hex SHA-256 of PublicKey
	Endpoint      string // host:port this master dials; empty if the peer dials us
	ServerName    string // TLS server name of the peer's listener
	Enabled       bool
	SendEnabled   bool
	Receive       string // "apply", "observe" or "none"
	Trust         float64
	TrustLevel    string // "untrusted", "observer", "trusted" or "core"
	Role          string // "peer", "upstream_community" or "downstream_submaster"
	Canary        bool   // voluntary canary subset, downstream_submaster only
	RateLimits    json.RawMessage
	AcceptPolicy  json.RawMessage
	ForwardPolicy json.RawMessage
	InCursor      int64 // last outbox ID of the peer that was processed
	OutCursor     int64 // last outbox ID of ours that the peer has received
	// Full resync (see master federation_send.go): Due asks for a run from the start; the state is the JSON of
	// the run in progress (wire.Resync), nil if none. RxRun is the run whose staged IDs are kept (receiver side).
	OutDue    bool
	InDue     bool
	OutResync []byte
	InResync  []byte
	RxRun     string
	// ConfirmedAddrs is the JSON list of the addresses the endpoint's host name resolved to when an administrator
	// confirmed them; nil until then (see master federation_net.go).
	ConfirmedAddrs []byte
	// EndpointSetMs is when the endpoint was set or set again by an administrator (Unix milliseconds).
	EndpointSetMs int64
	AddedAtMs     int64
}

// Report is one vote for a foreign decision of a zone and target (reference quorum.rs). Voter is the operator of the
// origin, or the origin master without one; ID, Origin and Relay identify the decision the vote stands for. OriginKey
// and SenderKey are the identities of the origin and of the delivering master: votes that share one count as one.
type Report struct {
	Zone      string
	Target    netip.Prefix
	Voter     string
	ID        string
	Origin    string
	Sender    string
	OriginKey string
	SenderKey string
	Weight    float64
	Single    bool
	ExpiresMs int64
	SeenMs    int64
	Relay     []byte
}

// Chain is the origin and hop signatures of a decision adopted from a peer. Relay is the JSON of wire.RelayedDecision.
// OriginID is the ID of the decision the origin signed: the decision itself, or the block it was cut from.
type Chain struct {
	From     string
	Relay    []byte
	OriginID string
}

// DecisionRef names a decision by zone, ID and target. Origin is the master that signed it; only
// ActiveFromUnlisted sets it.
type DecisionRef struct {
	Zone, ID string
	Target   netip.Prefix
	Origin   string
}

// Tombstone is a revoked decision ID of an origin. Revocation is the JSON of the origin-signed wire.Signed
// revocation. Sender delivered it; Pending means no decision of the origin with the ID was known to the receiver.
type Tombstone struct {
	Revocation []byte
	UntilMs    int64
	Sender     string
	Pending    bool
}

// ErrTombstoneLimit means a pending tombstone was refused: its origin or its sender already holds the maximum.
var ErrTombstoneLimit = errors.New("pending tombstone limit of origin or sender reached")

const peerColumns = `master_id, operator_id, ca_der, public_key, key_id, endpoint, server_name, enabled,
	send_enabled, receive_mode, trust, trust_level, role, canary, rate_limits, accept_policy, forward_policy,
	in_cursor, out_cursor, out_due, in_due, out_resync, in_resync, rx_run, confirmed_addrs, endpoint_set_ms, added_at_ms`

type rowScan interface{ Scan(dest ...any) error }

func scanPeer(sc rowScan) (Peer, error) {
	var p Peer
	var enabled, send, canary, outDue, inDue int
	var rates, accept, forward, outResync, inResync, confirmed string
	err := sc.Scan(&p.MasterID, &p.OperatorID, &p.CA, &p.PublicKey, &p.KeyID, &p.Endpoint, &p.ServerName,
		&enabled, &send, &p.Receive, &p.Trust, &p.TrustLevel, &p.Role, &canary, &rates, &accept, &forward,
		&p.InCursor, &p.OutCursor, &outDue, &inDue, &outResync, &inResync, &p.RxRun, &confirmed, &p.EndpointSetMs, &p.AddedAtMs)
	if err != nil {
		return Peer{}, notFound(err)
	}
	p.Enabled, p.SendEnabled, p.Canary = enabled == 1, send == 1, canary == 1
	p.OutDue, p.InDue = outDue == 1, inDue == 1
	p.RateLimits = json.RawMessage(rates)
	p.AcceptPolicy, p.ForwardPolicy = json.RawMessage(accept), json.RawMessage(forward)
	if outResync != "" {
		p.OutResync = []byte(outResync)
	}
	if inResync != "" {
		p.InResync = []byte(inResync)
	}
	if confirmed != "" {
		p.ConfirmedAddrs = []byte(confirmed)
	}
	return p, nil
}

func (s *sqlStore) Peers(ctx context.Context) ([]Peer, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT `+peerColumns+` FROM peers ORDER BY master_id`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Peer
	for rows.Next() {
		p, err := scanPeer(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

func (s *sqlStore) Peer(ctx context.Context, masterID string) (Peer, error) {
	return scanPeer(s.r.QueryRowContext(ctx, `SELECT `+peerColumns+` FROM peers WHERE master_id = ?`, masterID))
}

func (s *sqlStore) PeerByKeyID(ctx context.Context, keyID string) (Peer, error) {
	return scanPeer(s.r.QueryRowContext(ctx, `SELECT `+peerColumns+` FROM peers WHERE key_id = ?`, keyID))
}

// PutPeer adds a peer with its audit event; ErrExists if the master ID or the key is already known.
func (s *sqlStore) PutPeer(ctx context.Context, p Peer, audit AuditEvent) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := insertPeer(ctx, tx, p); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
	if unique(err) {
		return fmt.Errorf("peer %s: %w", p.MasterID, ErrExists)
	}
	return err
}

// insertPeer writes the row of a peer; the caller runs it in its transaction.
func insertPeer(ctx context.Context, q querier, p Peer) error {
	_, err := q.ExecContext(ctx, `INSERT INTO peers (`+peerColumns+`) VALUES
		(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
		p.MasterID, p.OperatorID, p.CA, p.PublicKey, p.KeyID, p.Endpoint, p.ServerName, b2i(p.Enabled),
		b2i(p.SendEnabled), p.Receive, p.Trust, p.TrustLevel, p.Role, b2i(p.Canary), string(p.RateLimits),
		string(p.AcceptPolicy), string(p.ForwardPolicy), p.InCursor, p.OutCursor, b2i(p.OutDue), b2i(p.InDue),
		string(p.OutResync), string(p.InResync), p.RxRun, string(p.ConfirmedAddrs), p.EndpointSetMs, p.AddedAtMs)
	return err
}

// SetPeerConfirmedAddrs stores the confirmed addresses of a peer's host name; nil clears them.
func (s *sqlStore) SetPeerConfirmedAddrs(ctx context.Context, masterID string, addrs []byte) error {
	return updateOne(ctx, s.wq(), `UPDATE peers SET confirmed_addrs = ? WHERE master_id = ?`, string(addrs), masterID)
}

// UpdatePeer changes the modes, policies, endpoint and confirmed addresses of a peer; keys, cursors and resync
// state are not changed. The endpoint, its time and the confirmed addresses are written in one statement. A peer that
// becomes a downstream sub-master, or a canary, gets the community versions it needs now (see addOutboxTargeted).
func (s *sqlStore) UpdatePeer(ctx context.Context, p Peer, audit AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var wasCanary int
		var wasRole string
		if err := tx.QueryRowContext(ctx, `SELECT canary, role FROM peers WHERE master_id = ?`,
			p.MasterID).Scan(&wasCanary, &wasRole); err != nil {
			return notFound(err)
		}
		err := updateOne(ctx, tx, `UPDATE peers SET operator_id = ?, endpoint = ?, server_name = ?, enabled = ?,
			send_enabled = ?, receive_mode = ?, trust = ?, trust_level = ?, role = ?, canary = ?, rate_limits = ?,
			accept_policy = ?, forward_policy = ?, endpoint_set_ms = ?, confirmed_addrs = ? WHERE master_id = ?`,
			p.OperatorID, p.Endpoint, p.ServerName, b2i(p.Enabled), b2i(p.SendEnabled), p.Receive, p.Trust,
			p.TrustLevel, p.Role, b2i(p.Canary), string(p.RateLimits), string(p.AcceptPolicy),
			string(p.ForwardPolicy), p.EndpointSetMs, string(p.ConfirmedAddrs), p.MasterID)
		if err != nil {
			return err
		}
		newCanary := p.Canary && wasCanary == 0
		roleChanged := wasRole != "downstream_submaster"
		if p.Role == "downstream_submaster" && (newCanary || roleChanged) {
			// Entries before this change were filtered for the old role: the acknowledged position moves to the head,
			// so a late poll with an older cursor cannot record a version the peer never got.
			var head sql.NullInt64
			if err := tx.QueryRowContext(ctx, s.outboxHeadQuery()).Scan(&head); err != nil &&
				!errors.Is(err, sql.ErrNoRows) {
				return err
			}
			if _, err := tx.ExecContext(ctx, `UPDATE peers SET community_ack = ? WHERE master_id = ?`,
				head.Int64, p.MasterID); err != nil {
				return err
			}
			if err := addOutboxTargeted(ctx, tx, p.MasterID, p.Canary, roleChanged, audit.AtMs); err != nil {
				return err
			}
		}
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
}

// DeletePeer removes a peer row with its audit event, and the votes that the peer delivered or whose decision it
// originated: a master imported again with a new key must not count the votes its old key signed. Its chains stay
// until their decisions expire.
func (s *sqlStore) DeletePeer(ctx context.Context, masterID string, audit AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := dropPeerVotes(ctx, tx, masterID, true); err != nil {
			return err
		}
		if err := updateOne(ctx, tx, `DELETE FROM peers WHERE master_id = ?`, masterID); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM peer_resync WHERE from_peer = ?`, masterID); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
}

// DropPeerVotes removes the votes of a peer that is no longer counted (see DeletePeer). With full, the votes it
// originated and the votes relayed through its key go too, as for a disabled peer; without, only the votes it
// delivered, as for a peer that only left receive mode apply.
func (s *sqlStore) DropPeerVotes(ctx context.Context, masterID string, full bool) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		return dropPeerVotes(ctx, tx, masterID, full)
	})
}

// dropPeerVotes is the shared part of DeletePeer and DropPeerVotes. The key of the peer is read from its row, so it
// must run while the row exists.
func dropPeerVotes(ctx context.Context, tx *sql.Tx, masterID string, full bool) error {
	q := `DELETE FROM peer_reports WHERE sender = ?1`
	if full {
		q = `DELETE FROM peer_reports WHERE sender = ?1 OR origin = ?1
			OR EXISTS (SELECT 1 FROM json_each(peer_reports.relay, '$.hops') h
				WHERE json_extract(h.value, '$.key_id') = (SELECT key_id FROM peers WHERE master_id = ?1))`
	}
	_, err := tx.ExecContext(ctx, q, masterID)
	return err
}

func (s *sqlStore) SetPeerInCursor(ctx context.Context, masterID string, cursor int64) error {
	return updateOne(ctx, s.wq(), `UPDATE peers SET in_cursor = ? WHERE master_id = ?`, cursor, masterID)
}

func (s *sqlStore) SetPeerOutCursor(ctx context.Context, masterID string, cursor int64) error {
	return updateOne(ctx, s.wq(), `UPDATE peers SET out_cursor = ? WHERE master_id = ?`, cursor, masterID)
}

// AdoptPeerDecision stores a block decision adopted from a peer with its chain in one transaction, as the next
// version of the zone. An observe decision is stored but never shared. It returns false, and changes nothing, if
// the decision is already adopted from its origin (AdoptedDecision), so repeated deliveries are not stored again. A
// decision that its relay withdrew is adopted again. If the zone holds the ID for another origin, or for a local or
// removed decision, the decision is stored under a random local ID, and the original ID stays its origin_id (ADR-0022,
// as for a cut block).
func (s *sqlStore) AdoptPeerDecision(ctx context.Context, zone string, d wire.Decision, from string,
	relay []byte, audit AuditEvent) (bool, error) {
	p, err := prepare(zone, d)
	if err != nil {
		return false, err
	}
	if err := checkRelayJSON(relay); err != nil {
		return false, err
	}
	if d.Action == wire.Observe {
		p.d.Shareable = false
	}
	originID := p.id
	stored := false
	err = s.write(ctx, func(tx *sql.Tx) error {
		done, err := adopted(ctx, tx, zone, originID, d.Origin)
		if err != nil || done {
			return err
		}
		held, err := heldIn(ctx, tx, zone, originID)
		if err != nil {
			return err
		}
		if held {
			// Another origin or a local decision holds the origin's ID. A random local ID cannot be guessed by
			// a peer, so a peer cannot take it away in turn.
			if p.id, err = randomDecisionID(); err != nil {
				return err
			}
			p.d.ID = hex.EncodeToString(p.id)
			taken, err := heldIn(ctx, tx, zone, p.id)
			if err != nil {
				return err
			}
			if taken {
				return errors.New("random decision ID is taken")
			}
		}
		if _, err := storeTx(ctx, tx, zone, p, true); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO peer_chains (zone, decision_id, origin_id, from_peer, relay)
			VALUES (?, ?, ?, ?, ?)`, zone, p.id, originID, from, string(relay)); err != nil {
			return err
		}
		stored = true
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
	return stored, err
}

// randomDecisionID returns 16 random bytes for a local ID.
func randomDecisionID() ([]byte, error) {
	id := make([]byte, 16)
	if _, err := rand.Read(id); err != nil {
		return nil, fmt.Errorf("random decision id: %w", err)
	}
	return id, nil
}

// heldIn reports whether the zone has a row with the ID, in any state.
func heldIn(ctx context.Context, q querier, zone string, id []byte) (bool, error) {
	var one int
	err := q.QueryRowContext(ctx, `SELECT 1 FROM decisions WHERE zone = ? AND id = ?`, zone, id).Scan(&one)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

// adopted reports whether the zone holds the decision with the ID from the origin, in any state: a row of that origin
// with the ID, or a chain of the zone with origin_id = ID whose decision has that origin. A removed row whose chain has
// an empty from_peer does not count, so the decision can be adopted again. Such a chain is left by a withdrawal by the
// relay (WithdrawPeerDecision) and by the cut of a block (ReplaceDecision). A removal by an administrator or the origin
// keeps from_peer, so it stays final. Accepted consequence: if an administrator removed one part of a block, the
// remaining parts do not come back after a relay withdrawal either.
func adopted(ctx context.Context, q querier, zone string, id []byte, origin string) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT CAST(EXISTS (SELECT 1 FROM decisions d
			WHERE d.zone = ?1 AND d.id = ?2 AND json_extract(d.body, '$.origin') = ?3
			AND NOT (d.removed_at_ms > 0 AND EXISTS (SELECT 1 FROM peer_chains c
				WHERE c.zone = d.zone AND c.decision_id = d.id AND c.from_peer = '')))
		OR EXISTS (SELECT 1 FROM peer_chains c JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
			WHERE c.zone = ?1 AND c.origin_id = ?2 AND json_extract(d.body, '$.origin') = ?3
			AND NOT (d.removed_at_ms > 0 AND c.from_peer = '')) AS INTEGER)`,
		zone, id, origin).Scan(&n)
	return n == 1, err
}

// AdoptedDecision reports whether the zone holds the decision with the ID from the origin, in any state (see adopted).
func (s *sqlStore) AdoptedDecision(ctx context.Context, zone, id, origin string) (bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return false, err
	}
	return adopted(ctx, s.r, zone, raw, origin)
}

// WithdrawPeerDecision removes an active decision as the next version of the zone. With forward, the removal is
// queued for the peers in the same transaction, before the decision leaves the table (ADR-0023). With relayed, the
// removal is caused by the peer that delivered the decision (it dropped or disabled it), not by the origin or an
// operator: the chain of this decision is marked as withdrawn by the relay in the same transaction, so the origin's next
// delivery adopts it again. The other parts of a cut block keep their chains (see ReplaceDecision).
// It returns false if the decision was not active.
func (s *sqlStore) WithdrawPeerDecision(ctx context.Context, zone, id string, forward, relayed bool, nowMs int64,
	audit AuditEvent) (bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return false, err
	}
	done := false
	err = s.write(ctx, func(tx *sql.Tx) error {
		_, err := retire(ctx, tx, zone, raw, nowMs, false, forward)
		if errors.Is(err, ErrNotFound) {
			return nil
		}
		if err != nil {
			return err
		}
		if relayed {
			if _, err := tx.ExecContext(ctx, `UPDATE peer_chains SET from_peer = '' WHERE zone = ? AND decision_id = ?`,
				zone, raw); err != nil {
				return err
			}
		}
		done = true
		_, err = appendAudit(ctx, tx, audit)
		return err
	})
	return done, err
}

// PeerChain returns the chain of a decision adopted from a peer; ok is false for local decisions.
func (s *sqlStore) PeerChain(ctx context.Context, zone, id string) (Chain, bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return Chain{}, false, err
	}
	var c Chain
	var relay string
	err = s.r.QueryRowContext(ctx, `SELECT from_peer, relay, lower(hex(origin_id)) FROM peer_chains
		WHERE zone = ? AND decision_id = ?`, zone, raw).Scan(&c.From, &relay, &c.OriginID)
	if errors.Is(err, sql.ErrNoRows) {
		return Chain{}, false, nil
	}
	if err != nil {
		return Chain{}, false, err
	}
	c.Relay = []byte(relay)
	return c, true, nil
}

// ActiveFrom returns the active decisions adopted from the peer.
func (s *sqlStore) ActiveFrom(ctx context.Context, from string) ([]DecisionRef, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT c.zone, lower(hex(c.decision_id)), d.target FROM peer_chains c
		JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
		WHERE c.from_peer = ? AND d.removed_at_ms = 0`, from)
	if err != nil {
		return nil, err
	}
	return scanDecisionRefs(rows)
}

// ActiveThrough returns the active decisions that the master originated or relayed: it is the origin, or its key is a
// hop of the chain. Decisions the master delivered are included (ActiveFrom). A community decision counts only when the
// master delivered it, because the upstream community master is the only peer that withdraws community decisions.
// Origin and hops are matched as dropPeerVotes matches votes. The query starts at peer_chains, so only adopted
// decisions are read; the hop test scans those rows, as relay has no index. A relay that is not valid JSON, or an
// empty one, has no hops.
func (s *sqliteStore) ActiveThrough(ctx context.Context, masterID string) ([]DecisionRef, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT c.zone, lower(hex(c.decision_id)), d.target FROM peer_chains c
		JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
		WHERE d.removed_at_ms = 0 AND (c.from_peer = ?1 OR (d.source = 'peer' AND (
			json_extract(d.body, '$.origin') = ?1
			OR EXISTS (SELECT 1 FROM json_each(CASE WHEN json_valid(c.relay) THEN c.relay ELSE '{}' END, '$.hops') h
				WHERE json_extract(h.value, '$.key_id') = (SELECT key_id FROM peers WHERE master_id = ?1)))))`, masterID)
	if err != nil {
		return nil, err
	}
	return scanDecisionRefs(rows)
}

// scanDecisionRefs reads rows of zone, ID and target, and closes them.
func scanDecisionRefs(rows *sql.Rows) ([]DecisionRef, error) {
	defer rows.Close()
	var out []DecisionRef
	for rows.Next() {
		var r DecisionRef
		var target string
		if err := rows.Scan(&r.Zone, &r.ID, &target); err != nil {
			return nil, err
		}
		var err error
		if r.Target, err = netip.ParsePrefix(target); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// ActiveByID returns the active decisions with the ID in any zone, and the parts of a block with that ID that a
// peer decision was cut into.
func (s *sqlStore) ActiveByID(ctx context.Context, id string) ([]wire.Decision, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return nil, err
	}
	// decisions has no index on id alone, so each part starts elsewhere: the zones (few) with the primary key
	// (zone, id), and peer_chains by origin_id. UNION drops the rows both parts find.
	rows, err := s.r.QueryContext(ctx, `SELECT z.zone, d.body FROM zones z CROSS JOIN decisions d
		WHERE d.zone = z.zone AND d.id = ?1 AND d.removed_at_ms = 0
		UNION
		SELECT c.zone, d.body FROM peer_chains c JOIN decisions d
		ON d.zone = c.zone AND d.id = c.decision_id WHERE c.origin_id = ?1 AND d.removed_at_ms = 0`, raw)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []wire.Decision
	for rows.Next() {
		var zone, body string
		if err := rows.Scan(&zone, &body); err != nil {
			return nil, err
		}
		var d wire.Decision
		if err := json.Unmarshal([]byte(body), &d); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// DecisionAny returns the decision with the ID in a zone in any state (active, withdrawn or expired).
func (s *sqlStore) DecisionAny(ctx context.Context, zone, id string) (wire.Decision, bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return wire.Decision{}, false, err
	}
	var body string
	err = s.r.QueryRowContext(ctx, `SELECT body FROM decisions WHERE zone = ? AND id = ?`, zone, raw).Scan(&body)
	if errors.Is(err, sql.ErrNoRows) {
		return wire.Decision{}, false, nil
	}
	if err != nil {
		return wire.Decision{}, false, err
	}
	var d wire.Decision
	return d, true, json.Unmarshal([]byte(body), &d)
}

// ErrReportLimit means a vote was refused because its sender or its voter already holds the maximum number of
// votes in the zone. It is not a fault of the sender's data, so it is refused without a penalty.
var ErrReportLimit = errors.New("vote limit of sender or voter reached")

// ReportLimits bound the votes of one zone (ADR-0012): per sender, per voter and in total.
type ReportLimits struct {
	PerSender  int
	PerVoter   int
	MaxEntries int
}

// AddReport records the vote of r.Voter for r.Target; a voter has one vote per target, so a newer vote of the voter
// replaces the older one. A vote from another sender does not replace a live vote of higher weight, so a relay
// cannot weaken a direct vote. A new vote is refused when its sender or voter is at its limit. On global overflow the
// oldest vote of the sender with the most votes is displaced, so one flooding peer never pushes out the votes of
// others. Votes that expired or were seen before windowStartMs are dropped first.
func (s *sqlStore) AddReport(ctx context.Context, r Report, windowStartMs int64, lim ReportLimits) error {
	raw, err := decodeDecisionID(r.ID)
	if err != nil {
		return err
	}
	if err := checkRelayJSON(r.Relay); err != nil {
		return err
	}
	target := r.Target.String()
	return s.write(ctx, func(tx *sql.Tx) error {
		var oldSender string
		var oldWeight float64
		var oldSeen, oldExpires int64
		err := tx.QueryRowContext(ctx, `SELECT sender, weight, seen_at_ms, expires_ms FROM peer_reports
			WHERE zone = ? AND target = ? AND voter = ?`, r.Zone, target, r.Voter).Scan(&oldSender, &oldWeight, &oldSeen, &oldExpires)
		switch {
		case err == nil:
			live := oldSeen >= windowStartMs && oldExpires > r.SeenMs
			if oldSender != r.Sender && r.Weight < oldWeight && live {
				return nil
			}
			_, err = tx.ExecContext(ctx, `UPDATE peer_reports SET decision_id = ?, origin = ?, sender = ?, origin_key = ?,
				sender_key = ?, weight = ?, single = ?, expires_ms = ?, seen_at_ms = ?, relay = ?
				WHERE zone = ? AND target = ? AND voter = ?`, raw, r.Origin, r.Sender, r.OriginKey, r.SenderKey, r.Weight,
				b2i(r.Single), r.ExpiresMs, r.SeenMs, string(r.Relay), r.Zone, target, r.Voter)
			return err
		case errors.Is(err, sql.ErrNoRows):
		default:
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM peer_reports WHERE zone = ? AND (seen_at_ms < ? OR expires_ms <= ?)`,
			r.Zone, windowStartMs, r.SeenMs); err != nil {
			return err
		}
		if err := s.checkReportLimits(ctx, tx, r.Zone, r.Sender, r.Voter, lim); err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO peer_reports (zone, target, voter, decision_id, origin, sender,
			origin_key, sender_key, weight, single, expires_ms, seen_at_ms, relay)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, r.Zone, target, r.Voter, raw, r.Origin, r.Sender,
			r.OriginKey, r.SenderKey, r.Weight, b2i(r.Single), r.ExpiresMs, r.SeenMs, string(r.Relay))
		return err
	})
}

// checkReportLimits refuses a new vote of a sender or voter at its limit, and makes room for it in a full zone.
func (s *sqlStore) checkReportLimits(ctx context.Context, tx *sql.Tx, zone, sender, voter string, lim ReportLimits) error {
	var bySender, byVoter, total int
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_reports WHERE zone = ? AND sender = ?`,
		zone, sender).Scan(&bySender); err != nil {
		return err
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_reports WHERE zone = ? AND voter = ?`,
		zone, voter).Scan(&byVoter); err != nil {
		return err
	}
	if bySender >= lim.PerSender || byVoter >= lim.PerVoter {
		return ErrReportLimit
	}
	if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_reports WHERE zone = ?`, zone).Scan(&total); err != nil {
		return err
	}
	if total < lim.MaxEntries {
		return nil
	}
	// The sender with the most votes loses its oldest one; ties go to the smaller name.
	var top string
	if err := tx.QueryRowContext(ctx, `SELECT sender FROM peer_reports WHERE zone = ? GROUP BY sender
		ORDER BY count(*) DESC, sender ASC LIMIT 1`, zone).Scan(&top); err != nil {
		return err
	}
	// PostgreSQL has no rowid: ties on seen_at_ms go to the smaller primary key.
	q := `DELETE FROM peer_reports WHERE rowid = (SELECT rowid FROM peer_reports
		WHERE zone = ? AND sender = ? ORDER BY seen_at_ms, rowid LIMIT 1)`
	if s.pg {
		q = `DELETE FROM peer_reports WHERE (zone, target, voter) = (SELECT zone, target, voter FROM peer_reports
			WHERE zone = ? AND sender = ? ORDER BY seen_at_ms, target, voter LIMIT 1)`
	}
	_, err := tx.ExecContext(ctx, q, zone, top)
	return err
}

// ClearReports removes the votes of a zone and target, once their decision is adopted.
func (s *sqlStore) ClearReports(ctx context.Context, zone string, target netip.Prefix) error {
	_, err := execCount(ctx, s.wq(), `DELETE FROM peer_reports WHERE zone = ? AND target = ?`, zone, target.String())
	return err
}

// DeleteReports removes the vote of the decision of origin with the ID, when the origin revokes it. It returns the
// number of votes removed.
func (s *sqlStore) DeleteReports(ctx context.Context, origin, id string) (int64, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return 0, err
	}
	return execCount(ctx, s.wq(), `DELETE FROM peer_reports WHERE decision_id = ? AND origin = ?`, raw, origin)
}

// Reports returns the live votes for a zone and target: not expired and seen at or after windowStartMs.
func (s *sqlStore) Reports(ctx context.Context, zone string, target netip.Prefix, nowMs, windowStartMs int64) ([]Report, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT voter, lower(hex(decision_id)), origin, sender, origin_key, sender_key,
		weight, single, expires_ms, seen_at_ms, relay FROM peer_reports
		WHERE zone = ? AND target = ? AND expires_ms > ? AND seen_at_ms >= ?`, zone, target.String(), nowMs, windowStartMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Report
	for rows.Next() {
		r := Report{Zone: zone, Target: target}
		var single int
		var relay string
		if err := rows.Scan(&r.Voter, &r.ID, &r.Origin, &r.Sender, &r.OriginKey, &r.SenderKey, &r.Weight, &single,
			&r.ExpiresMs, &r.SeenMs, &relay); err != nil {
			return nil, err
		}
		r.Single = single == 1
		r.Relay = []byte(relay)
		out = append(out, r)
	}
	return out, rows.Err()
}

// PruneReports deletes the votes whose decision has expired and returns their number.
func (s *sqlStore) PruneReports(ctx context.Context, nowMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM peer_reports WHERE expires_ms <= ?`, nowMs)
}

// PutTombstone records the revocation of a decision ID by its origin; the first tombstone of an ID and origin stays.
// A pending tombstone is refused with ErrTombstoneLimit while its origin or its sender holds pendingLimit pending
// tombstones. The counts use the indexes on origin and sender, so the check does not scan the table.
// A new tombstone queues one removal, at nowMs, for each zone where the origin's decision with the ID was removed
// here: the removal of a copy that was already gone found no tombstone when it was sent, and was dropped (see
// outboundMessage). The zones with an active copy are left to the withdrawal of that copy.
func (s *sqlStore) PutTombstone(ctx context.Context, id, origin string, t Tombstone, nowMs int64,
	pendingLimit int) error {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return err
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if t.Pending {
			var byOrigin, bySender int
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_tombstones WHERE origin = ? AND pending = 1`,
				origin).Scan(&byOrigin); err != nil {
				return err
			}
			if err := tx.QueryRowContext(ctx, `SELECT count(*) FROM peer_tombstones WHERE sender = ? AND pending = 1`,
				t.Sender).Scan(&bySender); err != nil {
				return err
			}
			if byOrigin >= pendingLimit || bySender >= pendingLimit {
				return ErrTombstoneLimit
			}
		}
		res, err := tx.ExecContext(ctx, `INSERT INTO peer_tombstones (decision_id, origin, sender, pending, until_ms,
			revocation) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (decision_id, origin) DO NOTHING`,
			raw, origin, t.Sender, b2i(t.Pending), t.UntilMs, string(t.Revocation))
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil || n == 0 {
			return err
		}
		if t.Pending {
			return nil
		}
		// Every adopted decision and every part of a cut block has a chain, so the search starts at the chains of
		// the ID (peer_chains_origin) and joins decisions by its key.
		_, err = tx.ExecContext(ctx, `INSERT INTO outbox (kind, zone, decision_id, body, created_at_ms)
			SELECT ?1, c.zone, lower(hex(min(d.id))), '{}', ?2 FROM peer_chains c
			JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
			WHERE c.origin_id = ?4 AND d.removed_at_ms > 0 AND d.expires_at_ms > ?2
			AND json_type(d.body, '$.shareable') = 'true' AND json_extract(d.body, '$.origin') = ?3
			AND NOT EXISTS (SELECT 1 FROM peer_chains a_c CROSS JOIN decisions a
				WHERE a_c.zone = c.zone AND a_c.origin_id = ?4 AND a.zone = a_c.zone AND a.id = a_c.decision_id
				AND a.removed_at_ms = 0 AND json_extract(a.body, '$.origin') = ?3)
			GROUP BY c.zone`, OutboxRemove, nowMs, origin, raw)
		return err
	})
}

// Tombstone returns the tombstone of a decision ID revoked by the origin, if any.
func (s *sqlStore) Tombstone(ctx context.Context, id, origin string) (Tombstone, bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return Tombstone{}, false, err
	}
	var t Tombstone
	var rev string
	var pending int
	err = s.r.QueryRowContext(ctx, `SELECT until_ms, revocation, sender, pending FROM peer_tombstones
		WHERE decision_id = ? AND origin = ?`, raw, origin).Scan(&t.UntilMs, &rev, &t.Sender, &pending)
	if errors.Is(err, sql.ErrNoRows) {
		return Tombstone{}, false, nil
	}
	if err != nil {
		return Tombstone{}, false, err
	}
	t.Revocation = []byte(rev)
	t.Pending = pending == 1
	return t, true, nil
}

// KnownDecision reports whether a decision with the ID that the origin signed was adopted from a peer, in any zone
// and state. A vote is not enough: a peer can send any number of decisions and revoke each of them. Another origin's
// decision with the same ID does not count.
func (s *sqlStore) KnownDecision(ctx context.Context, origin, id string) (bool, error) {
	raw, err := decodeDecisionID(id)
	if err != nil {
		return false, err
	}
	var known int
	err = s.r.QueryRowContext(ctx, `SELECT CAST(EXISTS (SELECT 1 FROM peer_chains c
		JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
		WHERE c.origin_id = ? AND json_extract(d.body, '$.origin') = ?) AS INTEGER)`, raw, origin).Scan(&known)
	return known == 1, err
}

// PruneTombstones deletes tombstones that expire before beforeMs and returns their number.
func (s *sqlStore) PruneTombstones(ctx context.Context, beforeMs int64) (int64, error) {
	return execCount(ctx, s.wq(), `DELETE FROM peer_tombstones WHERE until_ms < ?`, beforeMs)
}

// SetPeerOutResync stores the state of the run in which this master sends to the peer (JSON of wire.Resync, nil
// if none) and whether a run is still due.
func (s *sqlStore) SetPeerOutResync(ctx context.Context, masterID string, state []byte, due bool) error {
	return updateOne(ctx, s.wq(), `UPDATE peers SET out_resync = ?, out_due = ? WHERE master_id = ?`,
		string(state), b2i(due), masterID)
}

// SetPeerInResync stores the state of the run in which the peer sends to us (see SetPeerOutResync).
func (s *sqlStore) SetPeerInResync(ctx context.Context, masterID string, state []byte, due bool) error {
	return updateOne(ctx, s.wq(), `UPDATE peers SET in_resync = ?, in_due = ? WHERE master_id = ?`,
		string(state), b2i(due), masterID)
}

// StartRxRun makes run the resync run whose IDs the peer lists. The IDs staged for another run are dropped in the
// same transaction, so a new run starts with an empty list.
func (s *sqlStore) StartRxRun(ctx context.Context, masterID, run string) error {
	if !ValidText(run) {
		return fmt.Errorf("resync run: %w", ErrInvalid)
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE peers SET rx_run = ? WHERE master_id = ?`, run, masterID); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `DELETE FROM peer_resync WHERE from_peer = ?`, masterID)
		return err
	})
}

// StageResync records decision IDs that the peer listed in its current run. Only IDs of decisions adopted from this
// peer are kept, since the others are never withdrawn: so a run without an end cannot fill the database. Malformed
// IDs are skipped; the message itself was already refused.
func (s *sqlStore) StageResync(ctx context.Context, masterID string, ids []string) error {
	raws := make([][]byte, 0, len(ids))
	for _, id := range ids {
		if raw, err := decodeDecisionID(id); err == nil {
			raws = append(raws, raw)
		}
	}
	return s.write(ctx, func(tx *sql.Tx) error {
		for _, raw := range raws {
			if _, err := tx.ExecContext(ctx, `INSERT INTO peer_resync (from_peer, decision_id)
				SELECT DISTINCT from_peer, origin_id FROM peer_chains WHERE from_peer = ? AND origin_id = ?
				ON CONFLICT DO NOTHING`, masterID, raw); err != nil {
				return err
			}
		}
		return nil
	})
}

// ActiveFromUnlisted returns the active decisions adopted from the peer that the IDs staged for its current run do
// not name: what the peer no longer holds.
func (s *sqlStore) ActiveFromUnlisted(ctx context.Context, from string) ([]DecisionRef, error) {
	rows, err := s.r.QueryContext(ctx, `SELECT c.zone, lower(hex(c.decision_id)), d.target, json_extract(d.body, '$.origin')
		FROM peer_chains c
		JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
		WHERE c.from_peer = ? AND d.removed_at_ms = 0
		AND NOT EXISTS (SELECT 1 FROM peer_resync r WHERE r.from_peer = c.from_peer AND r.decision_id = c.origin_id)`, from)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DecisionRef
	for rows.Next() {
		var r DecisionRef
		var target string
		if err := rows.Scan(&r.Zone, &r.ID, &target, &r.Origin); err != nil {
			return nil, err
		}
		if r.Target, err = netip.ParsePrefix(target); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// SharedDecision is an active shareable decision with its stored JSON body.
type SharedDecision struct {
	Zone string
	ID   string
	Body []byte
}

// ShareableAfter returns up to limit active shareable decisions after the position (zone, id) in (zone, id)
// order; the empty position starts at the beginning. Expired and removed decisions are skipped.
func (s *sqlStore) ShareableAfter(ctx context.Context, zone, id string, nowMs int64, limit int) ([]SharedDecision, error) {
	raw, err := decodeDecisionIDOpt(id)
	if err != nil {
		return nil, err
	}
	rows, err := s.r.QueryContext(ctx, `SELECT zone, lower(hex(id)), body FROM decisions
		WHERE removed_at_ms = 0 AND expires_at_ms > ? AND json_type(body, '$.shareable') = 'true'
		AND (zone > ? OR (zone = ? AND id > ?))
		ORDER BY zone, id LIMIT ?`, nowMs, zone, zone, raw, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []SharedDecision
	for rows.Next() {
		var d SharedDecision
		var body string
		if err := rows.Scan(&d.Zone, &d.ID, &body); err != nil {
			return nil, err
		}
		d.Body = []byte(body)
		out = append(out, d)
	}
	return out, rows.Err()
}

// decodeDecisionIDOpt is decodeDecisionID for a position that may be empty (the start).
func decodeDecisionIDOpt(id string) ([]byte, error) {
	if id == "" {
		return []byte{}, nil
	}
	return decodeDecisionID(id)
}

// OutboxHead returns the ID of the last outbox entry ever written, 0 if there was none.
func (s *sqlStore) OutboxHead(ctx context.Context) (int64, error) {
	var head sql.NullInt64
	err := s.r.QueryRowContext(ctx, s.outboxHeadQuery()).Scan(&head)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return head.Int64, err
}

// OutboxGap reports whether entries after the position were pruned before the peer read them: the position is
// older than the retained outbox.
func (s *sqlStore) OutboxGap(ctx context.Context, after int64) (bool, error) {
	head, err := s.OutboxHead(ctx)
	if err != nil || head <= after {
		return false, err
	}
	var first sql.NullInt64
	if err := s.r.QueryRowContext(ctx, `SELECT min(id) FROM outbox WHERE id > ?`, after).Scan(&first); err != nil {
		return false, err
	}
	return !first.Valid || first.Int64 != after+1, nil
}

// PeerDecisionCounts returns the active decisions adopted from the peer: blocks and observed decisions.
func (s *sqlStore) PeerDecisionCounts(ctx context.Context, from string) (adopted, observed int, err error) {
	rows, err := s.r.QueryContext(ctx, `SELECT d.action, count(*) FROM peer_chains c
		JOIN decisions d ON d.zone = c.zone AND d.id = c.decision_id
		WHERE c.from_peer = ? AND d.removed_at_ms = 0 GROUP BY d.action`, from)
	if err != nil {
		return 0, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		var action string
		var n int
		if err := rows.Scan(&action, &n); err != nil {
			return 0, 0, err
		}
		switch action {
		case string(wire.Block):
			adopted = n
		case string(wire.Observe):
			observed = n
		}
	}
	return adopted, observed, rows.Err()
}
