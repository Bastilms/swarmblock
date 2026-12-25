// Package wire holds the JSON messages between swarmblock components, their HTTP paths and size limits.
// Times are Unix milliseconds, IDs lower-case hex, prefixes masked. Validation is done by the receiver.
package wire

import "net/netip"

// Paths of the client listener (mutual TLS), the enrollment listener (server TLS) and the peer listener.
const (
	PathEnroll    = "/v1/enroll"    // POST EnrollRequest -> EnrollResponse
	PathSignals   = "/v1/signals"   // POST SignalBatch -> PushAck
	PathStream    = "/v1/stream"    // GET ?from=<version> -> newline-delimited SyncMessage, never ends
	PathHeartbeat = "/v1/heartbeat" // POST Heartbeat -> HeartbeatAck
	PathRenew     = "/v1/renew"     // POST RenewRequest -> CertResponse
	PathPeer      = "/v1/messages"  // GET ?after=<id> (long poll) -> PeerBatch; POST PeerBatch -> 204
	PathJoin      = "/v1/join"      // POST JoinRequest -> JoinResponse (access master)
)

// Limits of request bodies, applied before decoding (ADR-0021).
const (
	MaxEnrollBytes    = 32 << 10
	MaxSignalsBytes   = 1 << 20
	MaxHeartbeatBytes = 16 << 10
	MaxPeerBytes      = 4 << 20
	MaxListBytes      = 64 << 20 // one line of the stream; 100,000 decisions fit
	MaxPackageBytes   = 1 << 20  // signed scenario package

	MaxSignalsPerBatch = 500
	MaxPeerMessages    = 100
	MaxReportCases     = 20
	MaxAllowlist       = 2000
)

// Action of a decision.
type Action string

const (
	Block   Action = "block"
	Allow   Action = "allow"
	Observe Action = "observe"
)

// Source of a decision.
type Source string

const (
	Local     Source = "local"
	Peer      Source = "peer"
	Community Source = "community"
	Manual    Source = "manual"
)

// Decision about one prefix. Version is the zone version that contains it; it is 0 in peer messages.
type Decision struct {
	ID           string          `json:"id"` // 16 bytes hex
	Version      uint64          `json:"version,omitempty"`
	Zone         string          `json:"zone,omitempty"`
	Target       netip.Prefix    `json:"target"`
	Action       Action          `json:"action"`
	Source       Source          `json:"source"`
	AdminWide    bool            `json:"admin_wide,omitempty"`
	Shareable    bool            `json:"shareable,omitempty"`
	SingleSource bool            `json:"single_source,omitempty"`
	Score        float64         `json:"score"`
	Confidence   float64         `json:"confidence"`
	Scenarios    []string        `json:"scenarios,omitempty"`
	CreatedAtMs  int64           `json:"created_at_ms"`
	ExpiresAtMs  int64           `json:"expires_at_ms"`
	Strike       int             `json:"strike,omitempty"`
	Origin       string          `json:"origin"` // master ID
	AuditID      int64           `json:"audit_id,omitempty"`
	Access       *AccessEvidence `json:"access,omitempty"`
}

// AccessEvidence is the quorum behind a decision of an access master.
type AccessEvidence struct {
	Accounts int `json:"accounts"`
	ASNs     int `json:"asns"`
	Subnets  int `json:"subnets"`
}

// Signed is a payload with a hybrid signature; see package sign.
type Signed struct {
	KeyID   string `json:"key_id"`
	Payload []byte `json:"payload"`
	Ed25519 []byte `json:"ed25519"`
	MLDSA65 []byte `json:"mldsa65"`
}

// SyncMessage is one line of the stream. Exactly one field is set; unknown lines are ignored.
type SyncMessage struct {
	Snapshot  *Signed `json:"snapshot,omitempty"`  // List with From == 0
	Delta     *Signed `json:"delta,omitempty"`     // List with From > 0
	Control   *Signed `json:"control,omitempty"`   // Control
	Scenarios *Signed `json:"scenarios,omitempty"` // scenario package; clients only
}

// List is a snapshot (From 0: Upserts is the whole list) or a delta from version From to Version.
type List struct {
	Zone         string         `json:"zone"`
	From         uint64         `json:"from"`
	Version      uint64         `json:"version"`
	ValidUntilMs int64          `json:"valid_until_ms"`
	MasterTimeMs int64          `json:"master_time_ms"`
	Upserts      []Decision     `json:"upserts,omitempty"`
	Removes      []string       `json:"removes,omitempty"`
	Allowlist    []netip.Prefix `json:"allowlist"`
}

// DryRun is one dry-run switch; UntilMs 0 means without limit.
type DryRun struct {
	Enabled bool  `json:"enabled"`
	UntilMs int64 `json:"until_ms,omitempty"`
}

// Control carries the dry-run switches. Target is the client or bouncer ID the frame is made for.
type Control struct {
	Zone         string `json:"zone"`
	Target       string `json:"target"`
	Version      uint64 `json:"version"`
	ValidUntilMs int64  `json:"valid_until_ms"`
	MasterTimeMs int64  `json:"master_time_ms"`
	Master       DryRun `json:"master"`
	ZoneDry      DryRun `json:"zone_dry"`
	TargetDry    DryRun `json:"target_dry"`
}

// Signal is one detection of a client.
type Signal struct {
	ID             string     `json:"id"` // 16 bytes hex
	IP             netip.Addr `json:"ip"`
	Scenario       string     `json:"scenario"`
	Severity       int        `json:"severity"`
	Count          int        `json:"count"`
	FirstSeenMs    int64      `json:"first_seen_ms"`
	LastSeenMs     int64      `json:"last_seen_ms"`
	ObservedAtMs   int64      `json:"observed_at_ms"`
	Protocol       string     `json:"protocol,omitempty"`
	TCPEstablished bool       `json:"tcp_established,omitempty"`
	Accounts       int        `json:"accounts,omitempty"`
	Paths          int        `json:"paths,omitempty"`
}

// SignalBatch is retried with the same ID until it is acknowledged.
type SignalBatch struct {
	ID       string   `json:"id"`
	SentAtMs int64    `json:"sent_at_ms"`
	Signals  []Signal `json:"signals"`
}

type PushAck struct {
	Accepted int `json:"accepted"`
	Rejected int `json:"rejected"`
}

// EnrollRequest: the CSR carries the ML-DSA-65 key of the participant and proves its possession.
type EnrollRequest struct {
	Token string `json:"token"`
	CSR   []byte `json:"csr"`
}

type RenewRequest struct {
	CSR []byte `json:"csr"` // same key as the current certificate
}

// CertResponse is the answer to renew.
type CertResponse struct {
	Cert []byte `json:"cert"` // DER
}

type EnrollResponse struct {
	Cert      []byte `json:"cert"`       // DER
	CA        []byte `json:"ca"`         // DER, already pinned by the token
	MasterKey []byte `json:"master_key"` // hybrid public key, pinned by the token
	ID        string `json:"id"`
	Zone      string `json:"zone"`
}

// Heartbeat reports the state of a client.
type Heartbeat struct {
	Report              *EnforcerReport `json:"report,omitempty"`
	EnforcerUnreachable bool            `json:"enforcer_unreachable,omitempty"`
	ScenarioVersion     uint64          `json:"scenario_version,omitempty"`
	Version             string          `json:"version,omitempty"` // program version of the client, see ValidVersion
}

// MaxVersionLen bounds the program version a client reports.
const MaxVersionLen = 32

// ValidVersion reports whether a reported program version is usable. Anything else counts as not reported.
func ValidVersion(v string) bool {
	if v == "" || len(v) > MaxVersionLen {
		return false
	}
	for i := 0; i < len(v); i++ {
		c := v[i]
		switch {
		case c >= '0' && c <= '9', c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z':
		case c == '.', c == '+', c == '~', c == '-':
		default:
			return false
		}
	}
	return true
}

// CumulativeCounters are the enforcer counters that only grow between two reports, apart from a restart of the
// enforcer (names: package enforce). The others are gauges or per-sync values and are not counted over time.
var CumulativeCounters = []string{
	"immediate_blocked", "immediate_rejected_invalid", "immediate_rejected_protected", "immediate_rejected_limit",
	"would_block_total", "would_reject_total", "forwards_accepted", "forwards_rejected", "discarded_entries",
	"receiver_evicted", "sync_errors", "peers_rejected",
}

type HeartbeatAck struct {
	ServerTimeMs int64 `json:"server_time_ms"`
}

// DrySource names what keeps a dry run active.
type DrySource string

const (
	DryLocal           DrySource = "local"
	DryMaster          DrySource = "master"
	DryZone            DrySource = "zone"
	DryTarget          DrySource = "target"
	DryAwaitingControl DrySource = "awaiting_control"
)

// EnforcerReport is the status of the enforcer; the local status command prints the same data.
type EnforcerReport struct {
	TimeMs      int64            `json:"time_ms"`
	Backend     string           `json:"backend"`
	DryRun      bool             `json:"dry_run"`
	DrySources  []DrySource      `json:"dry_sources,omitempty"`
	ListVersion uint64           `json:"list_version"`
	ListExpired bool             `json:"list_expired,omitempty"`
	Fallback    bool             `json:"fallback,omitempty"`
	Counters    map[string]int64 `json:"counters"` // names: package enforce
	Cases       []EnforcerCase   `json:"cases,omitempty"`
}

// EnforcerCase is one recent special case, for example a cut or rejected block.
type EnforcerCase struct {
	Kind       string       `json:"kind"`
	Target     netip.Prefix `json:"target"`
	DecisionID string       `json:"decision_id,omitempty"`
	TimeMs     int64        `json:"time_ms"`
}

// PeerBatch carries messages between masters in both directions. The receiver stores Next as its cursor
// only after all messages are processed, so nothing is lost and repeats are harmless.
type PeerBatch struct {
	Messages []PeerMessage `json:"messages"`
	Next     int64         `json:"next"`
	Resync   *Resync       `json:"resync,omitempty"`
	// WantResync asks the poller for a full resync: the answering master needs one and does not dial the poller.
	WantResync bool `json:"want_resync,omitempty"`
}

// Resync is one page of a full resync. Run names the run; the sender keeps its position. At End the receiver
// withdraws what it holds from the sender and the sender no longer lists.
type Resync struct {
	Run string `json:"run"`
	End bool   `json:"end,omitempty"`
}

// PeerMessage has exactly one field set. The signed parts carry the signature of the origin master.
type PeerMessage struct {
	Decision   *RelayedDecision `json:"decision,omitempty"`
	Revocation *Signed          `json:"revocation,omitempty"` // Revocation
	Directory  *Signed          `json:"directory,omitempty"`  // Directory
	Dispute    *Signed          `json:"dispute,omitempty"`    // Dispute
	Aggregates []Aggregate      `json:"aggregates,omitempty"` // of the sending master itself
}

// RelayedDecision is a Decision signed by its origin plus one signed Hop per relaying master.
type RelayedDecision struct {
	Origin Signed   `json:"origin"`
	Hops   []Signed `json:"hops,omitempty"`
}

// Hop binds a relaying master to the previous link of the chain.
type Hop struct {
	PrevHash string `json:"prev_hash"` // SHA-256 of the previous payload, hex
	Master   string `json:"master"`
}

type Revocation struct {
	DecisionID  string `json:"decision_id"`
	Origin      string `json:"origin"`
	RevokedAtMs int64  `json:"revoked_at_ms"`
	Reason      string `json:"reason"`
}

type Dispute struct {
	Target     netip.Prefix `json:"target"`
	DecisionID string       `json:"decision_id"`
	Reason     string       `json:"reason"`
	ObservedMs int64        `json:"observed_ms"`
	Origin     string       `json:"origin"`
	Automatic  bool         `json:"automatic,omitempty"`
}

// Directory lists the keys of all masters admitted by a community master.
type Directory struct {
	Issuer       string           `json:"issuer"`
	Version      uint64           `json:"version"`
	IssuedAtMs   int64            `json:"issued_at_ms"`
	ValidUntilMs int64            `json:"valid_until_ms"`
	Entries      []DirectoryEntry `json:"entries"`
}

type DirectoryEntry struct {
	Master    string `json:"master"`
	Operator  string `json:"operator"`
	PublicKey []byte `json:"public_key"`
	Revoked   bool   `json:"revoked,omitempty"`
}

// Aggregate counts signals of the sender's clients without naming them.
type Aggregate struct {
	Target       netip.Prefix `json:"target"`
	Scenario     string       `json:"scenario"`
	FirstSeenMs  int64        `json:"first_seen_ms"`
	LastSeenMs   int64        `json:"last_seen_ms"`
	Clients      int          `json:"clients"`
	Count        int          `json:"count"`
	SingleSource bool         `json:"single_source,omitempty"`
}

// JoinRequest registers a small master at an access master.
type JoinRequest struct {
	Token     string `json:"token"`
	CSR       []byte `json:"csr"`
	PublicKey []byte `json:"public_key"` // hybrid signing key of the small master
	Proof     Signed `json:"proof"`      // over the CSR, proves possession of the signing key
}

type JoinResponse struct {
	Cert            []byte `json:"cert"`
	CA              []byte `json:"ca"`
	Account         string `json:"account"`
	AccessMaster    string `json:"access_master"`
	CommunityMaster string `json:"community_master"`
	CommunityKey    []byte `json:"community_key"`
	GraceUntilMs    int64  `json:"grace_until_ms"`
	DataEndpoint    string `json:"data_endpoint"` // host:port of the client listener, where the members connect
}
