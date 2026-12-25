package master

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/community"
	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Lock order: Master.decide, then zone.mu, then Master.mu. Master.mu is a leaf for in-memory state: it is never
// held across a store call. Limiters have their own mutex and are leaves too.

// Errors of the administration functions. The API maps them to 403, 404, 409 and 422 with errors.Is.
var (
	ErrForbidden = errors.New("forbidden")
	ErrNotFound  = errors.New("not found")
	ErrConflict  = errors.New("conflict")
	ErrInvalid   = errors.New("invalid")
	// ErrAdjustFailed: a change is stored, but some blocks could not be adjusted; the retry is scheduled. It is the only
	// error of a change that comes after its store write: callers can tell it from a failed change with errors.Is, and
	// every other error means that the change was not stored.
	ErrAdjustFailed = errors.New("blocks could not be adjusted")
)

// Options are the parts a Master is built from. Keys, CA and Store are opened by the caller (see Init and Run).
type Options struct {
	Config Config
	Store  store.Store
	Keys   *sign.KeyPair // master signing key: lists, control frames, scenario packages
	CA     *pki.CA
	Clock  func() time.Time // nil: time.Now
	Bus    Bus              // nil: in-process bus
	Log    *slog.Logger     // nil: discard
}

// Master is the state of one master. Its methods are safe for concurrent use.
type Master struct {
	cfg    Config
	st     store.Store
	lost   <-chan struct{}        // closed when the leader lock is lost; nil without PostgreSQL
	join   http.Handler           // join path of the access master, nil if off (access.go)
	access atomic.Pointer[Access] // running access master, nil if off (access.go)
	keys   *sign.KeyPair
	ca     *pki.CA
	clock  func() time.Time
	bus    Bus
	log    *slog.Logger
	met    *Metrics
	server *pki.ServerCert
	link   communityState // this master's link to a community, see community_link.go

	decide sync.Mutex // serialises decision writes, adjustments and admin changes

	// allowMu guards the inputs of the protections and of the signed lists: allowlists, adminNet, peers, own and
	// known. Writers hold it across their store transaction and the memory change (decide is taken first), so a
	// reader that sees a new store version also sees the new list. Nothing calls the store while readers wait.
	allowMu  sync.RWMutex
	allow    map[string][]netip.Prefix // "global" and "zone:<id>"
	adminNet []netip.Prefix
	peers    []netip.Prefix // confirmed addresses of configured peers: protect new and existing blocks
	peersNew []netip.Prefix // all addresses of configured peers: protect new blocks (see federation_net.go)
	own      ownState       // addresses of this host, see own.go
	known    knownState     // known services, see known.go

	mu             sync.Mutex
	zones          map[string]*zoneRT
	builtin        *netset.Set // built-in never-block set (ADR-0016)
	alarms         map[string]int64
	retry          map[string]*retryState
	scenVersion    uint64       // version of the scenario package in force
	scenPkg        *wire.Signed // signed scenario package for clients, nil if none
	snaps          snapshotCache
	deltas         deltaCache
	serverNotAfter time.Time // expiry of the server certificate in use
	lim            limiters
	lastSeen       map[string]int64 // client key -> last touch, see heartbeat.go
	stats          statsBuffer      // statistics not yet written, see stats_collect.go
	statsSince     int64            // start of the statistics history (Unix ms), see loadStatsSince
	seriesSem      chan struct{}    // one series query at a time, see acquireSeries (stats_series.go)
	slots          streamSlots      // open streams, see stream.go
	reportsMu      sync.Mutex
	reports        map[string]*clientReport // client key -> latest enforcer report, see heartbeat.go

	// readOwn reads the interfaces and routes of this host (tests replace it). httpGet downloads a known-service
	// list (tests replace it); knownHTTP is its client.
	readOwn         func() (ownRaw, error, error)
	resolve         func(context.Context, string) ([]netip.Addr, error) // host names of peers (tests replace it)
	httpGet         func(context.Context, string) ([]byte, error)
	knownHTTP       *http.Client
	classicalLogged sync.Map             // host -> true once logged, see logClassicalOnce
	fed             *federation          // peering state, see federation.go
	com             *community.Consensus // community core, nil unless [community] enabled (community.go)
}

// retryState is the backoff of a failed adjustment of one zone.
type retryState struct {
	failures int
	due      int64
}

// zoneRT is the runtime of a zone: its policy, score board, trust ledger and the reporters per target.
type zoneRT struct {
	mu        sync.Mutex
	id        string
	policy    scoring.Policy
	board     *scoring.ScoreBoard
	ledger    *scoring.Ledger
	seen      map[string]map[string]int64 // client -> signal ID -> first seen ms, see signals.go
	reporters map[netip.Prefix]map[string]reporter
	seeded    map[string]bool
	dirty     map[string]bool // clients whose trust must be written back
}

type reporter struct {
	info scoring.ClientInfo
	at   int64 // Unix seconds
}

// New builds a master around an open store. It does not listen or start jobs; see Run.
func New(opt Options) (*Master, error) {
	if err := opt.Config.Validate(); err != nil {
		return nil, err
	}
	if opt.Store == nil || opt.Keys == nil || opt.CA == nil {
		return nil, errors.New("store, keys and ca are required")
	}
	m := &Master{
		cfg:       opt.Config,
		st:        opt.Store,
		keys:      opt.Keys,
		ca:        opt.CA,
		clock:     opt.Clock,
		bus:       opt.Bus,
		log:       opt.Log,
		met:       newMetrics(),
		server:    &pki.ServerCert{},
		zones:     map[string]*zoneRT{},
		alarms:    map[string]int64{},
		retry:     map[string]*retryState{},
		lastSeen:  map[string]int64{},
		slots:     streamSlots{byClient: map[string][]*streamSlot{}},
		seriesSem: make(chan struct{}, 1),
		builtin:   netset.Builtin(),
		snaps:     snapshotCache{entries: map[string]snapEntry{}},
		allow:     map[string][]netip.Prefix{},
		readOwn:   readOwnSystem,
		resolve:   lookupHost,
		knownHTTP: newKnownClient(),
	}
	m.fed = newFederation(m.met)
	m.httpGet = m.fetchPublicHTTPS
	if m.clock == nil {
		m.clock = time.Now
	}
	if m.bus == nil {
		m.bus = newMemBus()
	}
	if m.log == nil {
		m.log = slog.New(slog.DiscardHandler)
	}
	for _, s := range opt.Config.AdminNetworks {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, fmt.Errorf("admin_networks: %w", err)
		}
		if _, err := netset.Check(p, true); err != nil {
			return nil, fmt.Errorf("admin_networks %s: %w", s, err)
		}
		m.adminNet = append(m.adminNet, netset.Normalize(p))
	}
	m.lim = newLimiters(opt.Config.Limits)
	com, err := m.newCommunity()
	if err != nil {
		return nil, err
	}
	m.com = com
	// The stored state (allowlists, known services, scenario package) is loaded here, so that every way of
	// building a master sees it. Its reads are bounded by the store; ctx is only needed for them.
	if err := m.loadState(context.Background()); err != nil {
		return nil, err
	}
	if err := m.loadStatsSince(context.Background()); err != nil {
		return nil, err
	}
	return m, nil
}

// LeaseLost is closed when the leader lock of PostgreSQL is lost. The process must then stop: a standby takes over.
// It is nil, and never closes, without PostgreSQL.
func (m *Master) LeaseLost() <-chan struct{} { return m.lost }

// Close writes the pending statistics and releases the store and the leader lock. The listeners are closed by Run.
// After the leader lock is lost nothing is written: another instance owns the database, and the write would be
// refused in any case, but it would hold the process for the length of the timeout.
func (m *Master) Close() error {
	var flush error
	if !m.leaseLost() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		flush = m.flushStats(ctx)
	}
	return errors.Join(flush, m.st.Close())
}

// leaseLost reports whether the leader lock is known to be lost. Without PostgreSQL it is never lost.
func (m *Master) leaseLost() bool {
	select {
	case <-m.lost:
		return true
	default:
		return false
	}
}

// Store is the persistent state of the master, for the admin API.
func (m *Master) Store() store.Store { return m.st }

// Now is the master clock in Unix milliseconds.
func (m *Master) Now() int64 { return m.clock().UnixMilli() }

// Metrics returns the metric registry of the master.
func (m *Master) Metrics() *Metrics { return m.met }

// SetPeerAddrs sets the addresses of the configured peers as confirmed: they protect new and existing blocks.
func (m *Master) SetPeerAddrs(ctx context.Context, addrs []netip.Prefix) error {
	m.decide.Lock()
	defer m.decide.Unlock()
	return m.setPeerAddrsLocked(ctx, addrs, addrs, true)
}

// setPeerAddrsLocked sets the confirmed addresses of the peers, which protect new and existing blocks, and all
// their addresses, which protect new blocks. Existing blocks are adjusted only if adjust is set. The caller holds
// decide.
func (m *Master) setPeerAddrsLocked(ctx context.Context, confirmed, all []netip.Prefix, adjust bool) error {
	m.allowMu.Lock()
	m.peers = netset.Merge(confirmed)
	m.peersNew = netset.Merge(all)
	m.allowMu.Unlock()
	if !adjust {
		return nil
	}
	_, err := m.runAdjustLocked(ctx, "", "peer_addresses")
	return err
}

// zone returns the runtime of a zone, loading it from the store on first use. Its policy is the one in the
// store; a changed policy replaces the runtime through SetZonePolicy.
func (m *Master) zone(ctx context.Context, id string) (*zoneRT, error) {
	m.mu.Lock()
	if z, ok := m.zones[id]; ok {
		m.mu.Unlock()
		return z, nil
	}
	m.mu.Unlock()
	row, err := m.st.Zone(ctx, id)
	if err != nil {
		return nil, mapStoreErr(err)
	}
	if !ValidZoneID(id) {
		return nil, fmt.Errorf("zone %q: reserved name", id)
	}
	pol, err := scoring.ParsePolicy(row.Policy)
	if err != nil {
		return nil, fmt.Errorf("zone %s policy: %w", id, err)
	}
	z, err := newZoneRT(id, pol)
	if err != nil {
		return nil, err
	}
	m.mu.Lock()
	if old, ok := m.zones[id]; ok {
		z = old // another caller loaded it first
	} else {
		m.zones[id] = z
	}
	m.mu.Unlock()
	return z, nil
}

func newZoneRT(id string, pol scoring.Policy) (*zoneRT, error) {
	board, err := scoring.NewScoreBoard(pol)
	if err != nil {
		return nil, fmt.Errorf("zone %s: %w", id, err)
	}
	ledger, err := scoring.NewLedger(pol)
	if err != nil {
		return nil, fmt.Errorf("zone %s: %w", id, err)
	}
	return &zoneRT{
		id:        id,
		policy:    pol,
		board:     board,
		ledger:    ledger,
		seen:      map[string]map[string]int64{},
		reporters: map[netip.Prefix]map[string]reporter{},
		seeded:    map[string]bool{},
		dirty:     map[string]bool{},
	}, nil
}

// alarm logs an alarm and writes an audit event "alarm.<name>". Each dedupe key raises at most once per hour.
func (m *Master) alarm(ctx context.Context, name, key, zone, text string, details map[string]any) bool {
	return m.alarmEvery(ctx, time.Hour, name, key, zone, text, details)
}

// alarmEvery is alarm with the dedupe interval of the key given by the caller.
func (m *Master) alarmEvery(ctx context.Context, every time.Duration, name, key, zone, text string,
	details map[string]any) bool {
	now := m.Now()
	m.mu.Lock()
	last, seen := m.alarms[key]
	if seen && now-last < every.Milliseconds() {
		m.mu.Unlock()
		return false
	}
	m.alarms[key] = now
	m.mu.Unlock()
	m.met.alarms.Inc(name)
	m.log.Error("ALARM: "+text, "zone", zone, "name", name)
	d, _ := json.Marshal(details)
	_, err := m.st.AppendAudit(ctx, store.AuditEvent{AtMs: now, Actor: "system", Action: "alarm." + name,
		Target: zone, Details: d})
	if err != nil {
		m.log.Error("cannot write alarm audit", "error", err)
	}
	return true
}

// audit builds a system audit event for the change of a zone.
func (m *Master) audit(actor, action, target string, details any) *store.AuditEvent {
	d, _ := json.Marshal(details)
	return &store.AuditEvent{AtMs: m.Now(), Actor: actor, Action: action, Target: target, Details: d}
}

// auditBy builds the audit event of an administrative change. Role, authentication, scope and source of the actor
// are added to the details, so that every change says who made it (ADR-0015).
func (m *Master) auditBy(a Actor, action, target string, details map[string]any) *store.AuditEvent {
	d := make(map[string]any, len(details)+4)
	maps.Copy(d, details)
	d["actor_role"], d["auth"], d["scope"], d["source"] = a.Role, a.Auth, a.Scope, a.Source
	return m.audit(a.Name, action, target, d)
}

// notify wakes the streams of a zone (see stream.go).
func (m *Master) notify(zone string) { m.bus.Publish(zone) }

// mapStoreErr turns store errors into the administration errors.
func mapStoreErr(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, store.ErrNotFound):
		return fmt.Errorf("%w: %v", ErrNotFound, err)
	case errors.Is(err, store.ErrExists), errors.Is(err, store.ErrLastAdmin):
		return fmt.Errorf("%w: %v", ErrConflict, err)
	case errors.Is(err, store.ErrInvalid):
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	return err
}

// Actor is the authenticated caller of an administration function. Role decides what it may do.
type Actor struct {
	Name   string
	Role   store.Role
	Auth   string // how the actor authenticated: "session", "api_token" or "cli"
	Scope  string // zone scope of the credential; empty for all zones
	Source string // source address of the request
}

// require returns ErrForbidden unless the actor has at least the role want. Viewers never write.
func (a Actor) require(want store.Role) error {
	rank := map[store.Role]int{store.RoleViewer: 1, store.RoleOperator: 2, store.RoleAdmin: 3}
	if rank[a.Role] < rank[want] {
		return fmt.Errorf("%w: role %s needed", ErrForbidden, want)
	}
	return nil
}
