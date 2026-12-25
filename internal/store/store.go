// Package store holds the persistent state of a master: zones, clients, enrollment tokens, decisions with
// their per-zone version log, strikes, replay protection, the audit log, users, sessions, API tokens and
// allowlists. Store is the interface; sqlite.go implements it (ADR-0029). Times are Unix milliseconds and
// come from the caller. Methods that change several rows do it in one transaction (ADR-0023).
package store

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

var (
	ErrNotFound     = errors.New("not found")
	ErrExists       = errors.New("already exists")
	ErrInvalid      = errors.New("invalid input")
	ErrTokenInvalid = errors.New("enrollment token unknown, used or expired")
	ErrLastAdmin    = errors.New("would leave no active admin")
	ErrNeedSnapshot = errors.New("cursor too old or invalid: snapshot needed")
	// ErrNotLeader: another master took over the database, so this one may not write any more.
	ErrNotLeader = errors.New("not the leader: another master holds the database")
)

type ClientKind string

const (
	KindClient  ClientKind = "client"
	KindBouncer ClientKind = "bouncer"
)

type ClientStatus string

const (
	StatusPending   ClientStatus = "pending"
	StatusActive    ClientStatus = "active"
	StatusSuspended ClientStatus = "suspended"
)

// Role of a user or API token.
type Role string

const (
	RoleViewer   Role = "viewer"
	RoleOperator Role = "operator"
	RoleAdmin    Role = "admin"
)

type RevocationKind string

const (
	RevokeCertSerial RevocationKind = "cert_serial"
	RevokeKeyID      RevocationKind = "key_id"
	RevokeTokenHash  RevocationKind = "token_hash"
)

// CertRenewal is the outcome of RenewClientCert.
type CertRenewal int

const (
	Renewed CertRenewal = iota + 1
	RateLimited
	Conflict
)

type Zone struct {
	ID          string
	Policy      json.RawMessage
	DryRun      wire.DryRun
	CreatedAtMs int64
	Version     uint64
}

// Client is a client or bouncer. KeyID is the hex SHA-256 of PublicKey. Zero times and empty
// values mean "not set".
type Client struct {
	Zone, ID       string
	Kind           ClientKind
	PublicKey      []byte
	KeyID          string
	CertSerial     []byte
	PrevCertSerial []byte
	CertRenewedMs  int64
	Status         ClientStatus
	Trust          float64
	DryRun         wire.DryRun
	EnrolledAtMs   int64
	LastSeenMs     int64
	LastAddr       string
	ConfirmedAddr  string
	Version        string // program version of the client's last heartbeat; empty if none
}

// NewClient is built by the caller of EnrollWithToken once the token is redeemed. LastAddr is the source
// address of the enrollment request.
type NewClient struct {
	ID         string
	PublicKey  []byte
	CertSerial []byte
	LastAddr   string
}

// ClientChange is an administrative change of one client, written with its audit event. Nil fields stay as
// they are. ForgetAddrs clears the last seen and the confirmed address.
type ClientChange struct {
	Status        *ClientStatus
	Trust         *float64
	ConfirmedAddr *string
	ForgetAddrs   bool
}

// OutboxEntry is defined in outbox.go.

// RedeemedToken is what EnrollWithToken hands to its builder: zone and kind come from the token.
type RedeemedToken struct {
	Zone string
	Kind ClientKind
}

type Revocation struct {
	Kind        RevocationKind
	Value       []byte
	Reason      string
	RevokedAtMs int64
}

// Strike is the backoff state of a target prefix.
type Strike struct {
	Target        netip.Prefix
	Level         uint8
	LastExpiresMs int64
}

// DecisionFilter selects decisions for ListDecisions; zero values mean "no filter".
type DecisionFilter struct {
	Action wire.Action
	Source wire.Source
	Target netip.Prefix // decisions that overlap it
}

// Replacement is the result of ReplaceDecision; Stored have zone and version set.
type Replacement struct {
	RemovedVersion uint64
	Stored         []wire.Decision
}

// Snapshot is the active state of a zone at Version.
type Snapshot struct {
	Version   uint64
	Decisions []wire.Decision
}

// Change is the last change of one decision after a cursor. Decision is nil for a removal.
type Change struct {
	Version  uint64
	ID       string
	Decision *wire.Decision
}

// Delta holds one change per decision, sorted by version; Version is the zone version (new cursor).
type Delta struct {
	Version uint64
	Changes []Change
}

// Expired is a decision removed by Expire, with the version of its removal.
type Expired struct {
	Zone    string
	ID      string
	Version uint64
}

type APIToken struct {
	ID, Name, Scope string
	Hash            [32]byte
	Role            Role
	ExpiresMs       int64
	CreatedMs       int64
	LastUsedMs      int64
	RevokedMs       int64
}

type User struct {
	Name, PasswordHash, Scope string
	Role                      Role
	TOTPSecret                []byte // sealed by the caller
	TOTPLastStep              int64
	Disabled                  bool
	CreatedMs                 int64
	LastLoginMs               int64
}

// Session is a browser session; only the hash of its ID is stored.
type Session struct {
	Hash                               [32]byte
	UserName, CSRFToken, IP, UserAgent string
	CreatedMs, LastSeenMs, ExpiresMs   int64
}

type AuditEvent struct {
	ID      int64 // set by the store
	AtMs    int64
	Actor   string
	Action  string
	Target  string
	Details json.RawMessage // JSON object; "{}" if empty
}

// AuditFilter selects events; zero values mean "no filter".
type AuditFilter struct {
	Action, Actor, Zone string
	SinceMs, UntilMs    int64
}

// Store is the persistent state of a master.
type Store interface {
	Close() error

	// Access master accounts, tokens, bans and portal data (access.go).
	AccessStore

	// Community master decisions, disputes and deliveries (community.go).
	CommunityStore

	// Zones.
	CreateZone(ctx context.Context, zone string, policy json.RawMessage, nowMs int64) error
	Zone(ctx context.Context, zone string) (Zone, error)
	Zones(ctx context.Context) ([]Zone, error)
	// SetZoneDryRun and SetClientDryRun take the next zone version and write the audit event in the same
	// transaction: a replayed control frame with the old state is then refused.
	SetZoneDryRun(ctx context.Context, zone string, dry wire.DryRun, audit AuditEvent) error
	SetZonePolicy(ctx context.Context, zone string, policy json.RawMessage) error

	// Clients and enrollment.
	EnrollWithToken(ctx context.Context, tokenHash [32]byte, nowMs int64,
		build func(RedeemedToken) (NewClient, AuditEvent, error)) (Client, error)
	CreateEnrollmentToken(ctx context.Context, tokenHash [32]byte, zone string, kind ClientKind,
		expiresMs int64, createdBy string) error
	Client(ctx context.Context, zone, id string) (Client, error)
	ClientByKeyID(ctx context.Context, keyID string) (Client, error)
	Clients(ctx context.Context, zone string) ([]Client, error)
	// UpdateClient applies an administrative change and writes its audit event in one transaction.
	UpdateClient(ctx context.Context, zone, id string, ch ClientChange, audit AuditEvent) error
	SetClientDryRun(ctx context.Context, zone, id string, dry wire.DryRun, audit AuditEvent) error
	SetClientTrust(ctx context.Context, zone, id string, trust float64) error
	SetClientLastAddr(ctx context.Context, zone, id, addr string) error
	TouchClient(ctx context.Context, zone, id string, nowMs int64) error
	SetClientVersion(ctx context.Context, zone, id, version string) error
	RenewClientCert(ctx context.Context, zone, id string, expected, next []byte, nowMs, minIntervalMs int64) (CertRenewal, error)
	ClearPrevCertSerial(ctx context.Context, zone, id string, current []byte) (bool, error)
	// RemoveClient stores the revocations, removes the client and appends the audit event in one transaction.
	RemoveClient(ctx context.Context, zone, id string, revoke []Revocation, audit AuditEvent) error

	// Statistics history (stats.go): counters add to their hour, gauges replace it, in one transaction.
	AddStats(ctx context.Context, samples []StatSample) error
	StatSums(ctx context.Context, f StatFilter, bucketMs int64) ([]StatSum, error)
	StatHours(ctx context.Context, f StatFilter) ([]StatHour, error)
	PruneStats(ctx context.Context, beforeMs int64) (int64, error)
	DropClientSeries(ctx context.Context, zone, client string) error

	// Revocations.
	Revoke(ctx context.Context, r Revocation) error
	IsRevoked(ctx context.Context, kind RevocationKind, value []byte) (bool, error)
	Revocations(ctx context.Context) ([]Revocation, error)

	// Decisions. Every change takes the next version of the zone and writes a log entry. A non-nil
	// audit or strike is written in the same transaction.
	PutDecision(ctx context.Context, zone string, d wire.Decision, strike *Strike, audit *AuditEvent) (wire.Decision, error)
	// PutDecisions stores several decisions in one transaction, all or none, with the audit event (put_many.go).
	PutDecisions(ctx context.Context, zone string, ds []wire.Decision, audit *AuditEvent) ([]wire.Decision, error)
	// RemoveDecision returns ErrNotFound if the decision is not active.
	RemoveDecision(ctx context.Context, zone, id string, nowMs int64, audit *AuditEvent) (uint64, error)
	// ReplaceDecision removes an active, unexpired decision and stores parts; ErrNotFound and no change otherwise.
	ReplaceDecision(ctx context.Context, zone, id string, parts []wire.Decision, nowMs int64, audit *AuditEvent) (Replacement, error)
	// ListDecisions returns active decisions in version order after afterVersion, filtered; limit 1..1000.
	ListDecisions(ctx context.Context, zone string, f DecisionFilter, nowMs int64, afterVersion uint64, limit int) ([]wire.Decision, error)
	// OverlappingDecisions returns the active decisions that overlap net, and all active allow decisions.
	OverlappingDecisions(ctx context.Context, zone string, net netip.Prefix, nowMs int64) ([]wire.Decision, error)
	// BumpVersionWithState takes the next zone version without a decision and sets state key to value
	// in the same transaction.
	BumpVersionWithState(ctx context.Context, zone, key, value string) (uint64, error)
	Snapshot(ctx context.Context, zone string, nowMs int64) (Snapshot, error)
	// ChangesSince returns ErrNeedSnapshot if the cursor was compacted or is ahead of the zone.
	ChangesSince(ctx context.Context, zone string, from uint64) (Delta, error)
	// Expire removes decisions with expires_at <= nowMs.
	Expire(ctx context.Context, nowMs int64) ([]Expired, error)
	// CompactLog keeps the newest keep log entries of each zone.
	CompactLog(ctx context.Context, keep uint64) (int64, error)
	// PruneDecisions deletes the decisions removed and expired before beforeMs, with their peer chains, unless
	// a change log entry still names them.
	PruneDecisions(ctx context.Context, beforeMs int64) (int64, error)

	// Strikes.
	GetStrike(ctx context.Context, target netip.Prefix) (Strike, error)
	SetStrike(ctx context.Context, s Strike) error
	PruneStrikes(ctx context.Context, beforeMs int64) (int64, error)

	// Replay protection of signal batches.
	HasSeenBatch(ctx context.Context, client string, batch []byte) (bool, error)
	// RecordBatch reports whether the batch was new.
	RecordBatch(ctx context.Context, client string, batch []byte, nowMs int64) (bool, error)
	ForgetBatch(ctx context.Context, client string, batch []byte) (bool, error)
	PruneSeenBatches(ctx context.Context, beforeMs int64) (int64, error)

	// Audit log (append only).
	AppendAudit(ctx context.Context, ev AuditEvent) (int64, error)
	// AuditEvents returns up to limit events, newest first; beforeID 0 starts at the newest.
	AuditEvents(ctx context.Context, f AuditFilter, limit int, beforeID int64) ([]AuditEvent, error)
	PruneAudit(ctx context.Context, beforeMs int64) (int64, error)

	// Key-value state of the master.
	State(ctx context.Context, key string) (string, error)
	SetState(ctx context.Context, key, value string) error
	DeleteState(ctx context.Context, key string) error

	// API tokens (only the hash of the secret is stored).
	CreateAPIToken(ctx context.Context, t APIToken) error
	APIToken(ctx context.Context, id string) (APIToken, error)
	APITokens(ctx context.Context) ([]APIToken, error)
	RevokeAPIToken(ctx context.Context, id string, nowMs int64) (bool, error)
	TouchAPIToken(ctx context.Context, id string, nowMs int64) error

	// Users and sessions. Disabling or removing a user, and replacing its TOTP secret, ends its sessions.
	// With keepAdmin, ErrLastAdmin is returned if no other active master admin would remain.
	CreateUser(ctx context.Context, u User) error
	User(ctx context.Context, name string) (User, error)
	Users(ctx context.Context) ([]User, error)
	DeleteUser(ctx context.Context, name string, keepAdmin bool) error
	SetUserDisabled(ctx context.Context, name string, disabled, keepAdmin bool) error
	ReplaceUserTOTP(ctx context.Context, name string, secret []byte) error
	// ConsumeTOTPStep records step if it is newer than the last accepted one.
	ConsumeTOTPStep(ctx context.Context, name string, step int64) (bool, error)
	RecordLogin(ctx context.Context, name string, nowMs int64) error
	CreateSession(ctx context.Context, s Session) error
	SessionUser(ctx context.Context, hash [32]byte) (Session, User, error)
	TouchSession(ctx context.Context, hash [32]byte, nowMs int64) error
	DeleteSession(ctx context.Context, hash [32]byte) (bool, error)
	PruneSessions(ctx context.Context, nowMs, idleBeforeMs int64) (int64, error)

	// Allowlists by scope ("global" or "zone:<id>"), replaced as a whole. The write takes the next version of
	// each zone in zones and writes the audit event in the same transaction, so streams see the change.
	Allowlist(ctx context.Context, scope string) ([]string, error)
	SetAllowlist(ctx context.Context, scope string, entries []string, nowMs int64, updatedBy string,
		zones []string, audit AuditEvent) error
	Allowlists(ctx context.Context) (map[string][]string, error)

	// SetStatesAndBump sets several state keys, takes the next version of each zone and writes the optional
	// audit event in one transaction.
	SetStatesAndBump(ctx context.Context, states map[string]string, zones []string, audit *AuditEvent) error

	// Outbox returns up to limit entries after the ID after, oldest first (1..1000). PruneOutbox deletes
	// entries created before beforeMs.
	Outbox(ctx context.Context, after int64, limit int) ([]OutboxEntry, error)
	PruneOutbox(ctx context.Context, beforeMs int64) (int64, error)
	// AddOutboxDispute queues a signed dispute for the upstream community master peerID (OutboxDispute, outbox.go).
	AddOutboxDispute(ctx context.Context, zone, decisionID, peerID string, signed json.RawMessage, atMs int64) error

	// Peers (ADR-0027). AdoptPeerDecision and WithdrawPeerDecision change a decision and its chain in one
	// transaction; WithdrawPeerDecision queues the removal for the peers first when forward is set.
	Peers(ctx context.Context) ([]Peer, error)
	Peer(ctx context.Context, masterID string) (Peer, error)
	PeerByKeyID(ctx context.Context, keyID string) (Peer, error)
	// Community link of a small master (community_link.go): the link and its peer row in one transaction.
	CommunityLink(ctx context.Context) (CommunityLink, error)
	PutCommunityLink(ctx context.Context, p Peer, l CommunityLink, audit AuditEvent) error
	SetCommunityLinkCert(ctx context.Context, der []byte) error
	PutPeer(ctx context.Context, p Peer, audit AuditEvent) error
	UpdatePeer(ctx context.Context, p Peer, audit AuditEvent) error
	DeletePeer(ctx context.Context, masterID string, audit AuditEvent) error
	SetPeerInCursor(ctx context.Context, masterID string, cursor int64) error
	SetPeerOutCursor(ctx context.Context, masterID string, cursor int64) error
	AdoptPeerDecision(ctx context.Context, zone string, d wire.Decision, from string, relay []byte,
		audit AuditEvent) (bool, error)
	WithdrawPeerDecision(ctx context.Context, zone, id string, forward, relayed bool, nowMs int64,
		audit AuditEvent) (bool, error)
	DropPeerVotes(ctx context.Context, masterID string, full bool) error
	PeerChain(ctx context.Context, zone, id string) (Chain, bool, error)
	ActiveFrom(ctx context.Context, from string) ([]DecisionRef, error)
	// ActiveThrough returns the active decisions the master originated or relayed (see peers.go).
	ActiveThrough(ctx context.Context, masterID string) ([]DecisionRef, error)
	ActiveByID(ctx context.Context, id string) ([]wire.Decision, error)
	DecisionAny(ctx context.Context, zone, id string) (wire.Decision, bool, error)
	AddReport(ctx context.Context, r Report, windowStartMs int64, lim ReportLimits) error
	DeleteReports(ctx context.Context, origin, id string) (int64, error)
	ClearReports(ctx context.Context, zone string, target netip.Prefix) error
	Reports(ctx context.Context, zone string, target netip.Prefix, nowMs, windowStartMs int64) ([]Report, error)
	PruneReports(ctx context.Context, nowMs int64) (int64, error)
	PruneConfirmations(ctx context.Context, nowMs int64) (int64, error)
	PutTombstone(ctx context.Context, id, origin string, t Tombstone, nowMs int64, pendingLimit int) error
	Tombstone(ctx context.Context, id, origin string) (Tombstone, bool, error)
	KnownDecision(ctx context.Context, origin, id string) (bool, error)
	AdoptedDecision(ctx context.Context, zone, id, origin string) (bool, error)
	PruneTombstones(ctx context.Context, beforeMs int64) (int64, error)
	// Full resync and its receiver side (federation_send.go, federation_resync.go). ShareableAfter pages the active
	// shareable decisions; OutboxGap reports entries pruned after a position.
	SetPeerOutResync(ctx context.Context, masterID string, state []byte, due bool) error
	SetPeerInResync(ctx context.Context, masterID string, state []byte, due bool) error
	// SetPeerConfirmedAddrs stores the addresses an administrator confirmed for the peer's host name (JSON list).
	SetPeerConfirmedAddrs(ctx context.Context, masterID string, addrs []byte) error
	StartRxRun(ctx context.Context, masterID, run string) error
	StageResync(ctx context.Context, masterID string, ids []string) error
	ActiveFromUnlisted(ctx context.Context, from string) ([]DecisionRef, error)
	ShareableAfter(ctx context.Context, zone, id string, nowMs int64, limit int) ([]SharedDecision, error)
	OutboxHead(ctx context.Context) (int64, error)
	OutboxGap(ctx context.Context, after int64) (bool, error)
	PeerDecisionCounts(ctx context.Context, from string) (adopted, observed int, err error)
	// AdjustPeerTrust and ConfirmPeerDecision change peer trust and write their audit event in the same transaction.
	AdjustPeerTrust(ctx context.Context, masterID string, delta, floor, ceil float64, audit AuditEvent) (float64, bool, error)
	ConfirmPeerDecision(ctx context.Context, zone, id string, peers []string, gain, ceil float64, nowMs int64,
		audit AuditEvent) (bool, error)
}
