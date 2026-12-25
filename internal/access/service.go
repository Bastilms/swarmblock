package access

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"strings"
	"sync"
	"time"

	"golang.org/x/time/rate"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Config is the [access] configuration that the access master uses. Zero values are replaced by the
// defaults of DefaultConfig when the service is created.
type Config struct {
	Zone               string        // access zone that holds the decisions
	Endpoint           string        // public enrollment endpoint, goes into the tokens
	ClientEndpoint     string        // public client listener, where the members connect; goes into join answers
	TokenTTL           time.Duration // lifetime of an enrollment token
	MaxOpenTokens      int           // open tokens per account
	MaxKeys            int           // live keys per account
	KeyGrace           time.Duration // waiting period of a new key (minimal weight)
	CertValidity       time.Duration // lifetime of the certificate of a small master
	InitialTrust       float64       // trust of a new account
	MaxTrust           float64       // cap of trust and of a vote
	GraceWeight        float64       // weight of a vote during the grace period
	MinAccounts        int           // independent accounts for a quorum (>= 2)
	TLocal             float64       // sum of vote weights that makes a decision
	NewTrustThreshold  float64       // trust of an account that is not new
	Window             time.Duration // votes count within this window
	DecisionTTL        time.Duration // lifetime of an issued decision
	ReregisterCooldown time.Duration // waiting time after a self-deletion
	BanRetention       time.Duration // 0: bans without limit
	RatePerMinute      int           // decisions per account and minute
	RateBurst          int           // burst of decisions per account
	NewTargetsPerHour  int           // new targets per account and hour
	Rules              Rules         // canonicalisation of login identities
}

// DefaultConfig holds the defaults of the reference implementation.
func DefaultConfig() Config {
	return Config{
		Zone: "access", TokenTTL: time.Hour, MaxOpenTokens: 3, MaxKeys: 3, KeyGrace: 24 * time.Hour,
		CertValidity: 90 * 24 * time.Hour, InitialTrust: 0.1, MaxTrust: 0.9, GraceWeight: 0.02, MinAccounts: 2,
		TLocal: 0.3, NewTrustThreshold: 0.3, Window: time.Hour, DecisionTTL: 4 * time.Hour,
		ReregisterCooldown: 7 * 24 * time.Hour, RatePerMinute: 60, RateBurst: 120, NewTargetsPerHour: 500,
	}
}

// Validate checks the invariants of the configuration.
func (c Config) Validate() error {
	switch {
	case c.Zone == "" || c.Endpoint == "":
		return errors.New("access: zone and endpoint are required")
	case c.MinAccounts < 2:
		return errors.New("access: min_accounts must be at least 2")
	case c.MaxTrust <= 0 || c.MaxTrust > 1 || c.InitialTrust < 0 || c.InitialTrust > c.MaxTrust:
		return errors.New("access: trust must satisfy 0 <= initial <= max <= 1")
	case c.GraceWeight < 0 || c.GraceWeight > c.InitialTrust:
		return errors.New("access: grace_weight must be between 0 and initial_trust")
	case c.TLocal <= 0 || c.Window <= 0 || c.DecisionTTL <= 0 || c.TokenTTL <= 0 || c.KeyGrace < 0:
		return errors.New("access: thresholds and durations must be positive")
	case c.MaxOpenTokens < 1 || c.MaxKeys < 1 || c.RatePerMinute < 1 || c.RateBurst < 1 || c.NewTargetsPerHour < 1:
		return errors.New("access: limits must be at least 1")
	}
	return nil
}

// issuedDecision is the marker of a decision of this process. It covers later votes for one window after its
// issue: the community master counts a vote for one window only, so a longer cover would let the vote lapse
// while the attack goes on.
type issuedDecision struct {
	id     string // decision that holds the marker
	at     time.Time
	expMs  int64
	single bool
}

// Community is the community master whose key goes into the tokens and into the join answer.
type Community struct {
	ID  string
	Key *sign.PublicKey
}

// Identity is the identity of the access master: its CA, its signing key and the community it serves.
type Identity struct {
	MasterID  string
	CA        *pki.CA
	Signing   *sign.PublicKey
	Community Community
}

// ErrRefused is returned by an Issuer that does not store a decision because the protections of its zone forbid
// it. The decision is then neither counted as issued nor kept.
var ErrRefused = errors.New("access: decision refused by a protection")

// ErrRequestLimit means a small master sent its batches too often.
var ErrRequestLimit = errors.New("access: too many requests")

// Issuer receives the decisions of the access master. The master stores them in the access zone with
// source local and withdraws them again; the access package holds no decision state of its own.
type Issuer interface {
	IssueDecision(ctx context.Context, d wire.Decision) error
	WithdrawDecision(ctx context.Context, decisionID string, reason string) error
}

// Hooks are the notifications of the owner and the ends of portal sessions. Nil hooks do nothing.
type Hooks struct {
	// Notify is called after an owner-relevant change (token issued, key revoked, ...). Only the
	// event name is passed, never an address.
	Notify func(accountID, event string)
	// EndSessions ends the portal sessions of an account (suspension, removal, admin revocation).
	EndSessions func(accountID string)
}

// Actor names who makes a change; Kind is "owner", "admin" or "system" and appears in the owner's events.
type Actor struct {
	Name string
	Kind string
	// Role, Auth, Scope and Source are the audit fields of the admin API (as master.Actor); empty for the portal.
	Role   store.Role
	Auth   string
	Scope  string
	Source string
}

// Service is the access master. It is safe for concurrent use.
type Service struct {
	cfg    Config
	st     store.AccessStore
	keys   *Keys
	id     Identity
	issuer Issuer
	hooks  Hooks
	now    func() time.Time

	// lock serializes status changes and vote changes, so that a block cannot take effect between the
	// check and the write of a vote.
	lock        sync.Mutex
	votes       map[netip.Prefix]map[string]*vote
	barred      map[string]bool
	targetLimit int                             // targets tracked at once (maxTargets; tests lower it)
	lastSweep   time.Time                       // last sweep at the target limit
	issued      map[netip.Prefix]issuedDecision // decisions issued by this process, for coverage
	ledger      map[string]*trustLedger
	rate        *Limiter
	newTargets  *Limiter // new targets per account and hour
	requests    *Limiter // batches per account and minute
	join        *Limiter // joins per source address

	// joining holds the keys with a join in progress; a parallel join of the same key is refused.
	joinMu  sync.Mutex
	joining map[string]bool
}

// New creates the access service. It does not touch the database.
func New(cfg Config, st store.AccessStore, keys *Keys, id Identity, issuer Issuer, hooks Hooks) (*Service, error) {
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if id.CA == nil || id.Signing == nil || id.Community.Key == nil || id.MasterID == "" {
		return nil, errors.New("access: identity is incomplete")
	}
	rl := NewLimiter(rateOf(cfg.RatePerMinute), cfg.RateBurst)
	requests, requestsBurst := PerMinute(30)
	newTargets := NewLimiter(rate.Limit(float64(cfg.NewTargetsPerHour)/3600), cfg.NewTargetsPerHour)
	joinRate, joinBurst := PerHour(20)
	return &Service{
		cfg: cfg, st: st, keys: keys, id: id, issuer: issuer, hooks: hooks, now: time.Now,
		votes: map[netip.Prefix]map[string]*vote{}, barred: map[string]bool{}, targetLimit: maxTargets, issued: map[netip.Prefix]issuedDecision{},
		ledger: map[string]*trustLedger{}, rate: rl, newTargets: newTargets, join: NewLimiter(joinRate, joinBurst),
		requests: NewLimiter(requests, requestsBurst),
		joining:  map[string]bool{},
	}, nil
}

// SetHooks sets the notifications; the portal needs the service first, so hooks are set after it.
func (s *Service) SetHooks(h Hooks) { s.hooks = h }

// SetClock replaces the clock (tests).
func (s *Service) SetClock(now func() time.Time) { s.now = now }

func (s *Service) nowMs() int64 { return s.now().UnixMilli() }

// rateOf turns n events per minute into a rate per second.
func rateOf(perMinute int) rate.Limit {
	return rate.Limit(float64(perMinute) / 60)
}

// audit builds the audit event of a change. Details never hold addresses or tokens.
func (s *Service) audit(actor, action, target string, details map[string]any) store.AuditEvent {
	if details == nil {
		details = map[string]any{}
	}
	b, _ := json.Marshal(details)
	return store.AuditEvent{AtMs: s.nowMs(), Actor: actor, Action: action, Target: target, Details: b}
}

// auditBy is audit for a change made by an actor: the actor's role, authentication, scope and source are kept
// with the event.
func (s *Service) auditBy(a Actor, action, target string, details map[string]any) store.AuditEvent {
	if details == nil {
		details = map[string]any{}
	}
	details["actor_role"], details["auth"], details["scope"], details["source"] = string(a.Role), a.Auth, a.Scope, a.Source
	return s.audit(a.Name, action, target, details)
}

// event records an owner event and notifies the owner.
func (s *Service) event(ctx context.Context, accountID, kind string, actor Actor) {
	if err := s.st.AddAccessEvent(ctx, accountID, kind, actor.Kind, s.nowMs()); err != nil {
		// The event is information for the owner; the change it describes has already happened.
		slog.Warn("access event not recorded", "event", kind, "err", err)
	}
	if s.hooks.Notify != nil {
		s.hooks.Notify(accountID, kind)
	}
}

// newID returns n random bytes as lower-case hex.
func newID(n int) (string, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Token is the enrollment token: a one-time secret plus the values the small master pins.
type Token struct {
	Version      int    `json:"v"`
	Secret       []byte `json:"s"`
	CAFinger     []byte `json:"ca"` // SHA-256 of the access master's CA certificate
	AccessKeyID  string `json:"ak"` // key ID of the access master
	CommunityKey string `json:"ck"` // key ID of the community master
	Endpoint     string `json:"e"`
}

const (
	tokenPrefix  = "swba1."
	tokenVersion = 1
	maxTokenLen  = 2048
)

// Encode returns the text form of the token.
func (t Token) Encode() string {
	b, _ := json.Marshal(t)
	return tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
}

// ParseToken checks the text form and returns the token.
func ParseToken(s string) (Token, error) {
	var t Token
	if len(s) > maxTokenLen || !strings.HasPrefix(s, tokenPrefix) {
		return t, errors.New("token: malformed")
	}
	raw, err := base64.RawURLEncoding.DecodeString(s[len(tokenPrefix):])
	if err != nil {
		return t, errors.New("token: malformed")
	}
	if err := json.Unmarshal(raw, &t); err != nil {
		return t, errors.New("token: malformed")
	}
	if t.Version != tokenVersion || len(t.Secret) != 32 || len(t.CAFinger) != sha256.Size {
		return t, errors.New("token: unsupported")
	}
	return t, nil
}

// tokenHash is what the store keeps of a token secret.
func tokenHash(secret []byte) []byte {
	h := sha256.Sum256(secret)
	return h[:]
}

// hashOf returns the lower-case hex of b, for references in audit details.
func hashOf(b []byte) string {
	if len(b) > 8 {
		b = b[:8]
	}
	return hex.EncodeToString(b)
}
