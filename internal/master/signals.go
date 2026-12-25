package master

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// abuseAllowlistHits is the number of signals about allowlisted addresses in one batch that counts as a false
// positive against the client (ADR-0012).
const abuseAllowlistHits = 10

// maxScenarioLen bounds the scenario name of a signal.
const maxScenarioLen = 64

// Reasons a signal is rejected; they are metric labels.
const (
	rejectMalformed  = "malformed"
	rejectWindow     = "window"
	rejectProtected  = "protected"
	rejectUnknown    = "unknown_scenario"
	rejectDuplicate  = "duplicate"
	rejectObservaton = "observation"
	rejectKeyShare   = "key_share"
	rejectSeenCap    = "seen_capacity"
)

// handleSignals accepts one signal batch of a client. A batch ID is processed once; a batch that fails inside
// the master is forgotten, so the client can retry it with the same ID.
func (m *Master) handleSignals(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	c, err := m.authenticate(ctx, r, store.KindClient)
	if err != nil {
		writeAuthErr(w, err)
		return
	}
	if !m.takeToken("signals", zoneKey(c)) {
		m.report(ctx, c, scoring.RateLimitViolation, map[string]any{"limit": "signals"})
		m.met.batchesRejected.Inc(c.zone, "rate_limited")
		http.Error(w, "rate limit exceeded", http.StatusTooManyRequests)
		return
	}
	var b wire.SignalBatch
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, wire.MaxSignalsBytes)).Decode(&b); err != nil {
		m.met.batchesRejected.Inc(c.zone, "malformed")
		http.Error(w, "invalid batch", http.StatusBadRequest)
		return
	}
	batchID, err := hex.DecodeString(b.ID)
	if err != nil || len(batchID) != 16 {
		m.met.batchesRejected.Inc(c.zone, "malformed")
		http.Error(w, "invalid batch id", http.StatusBadRequest)
		return
	}
	if len(b.Signals) > wire.MaxSignalsPerBatch {
		m.met.batchesRejected.Inc(c.zone, "too_many_signals")
		http.Error(w, "too many signals", http.StatusBadRequest)
		return
	}
	fresh, err := m.st.RecordBatch(ctx, zoneKey(c), batchID, m.Now())
	if err != nil {
		m.log.Error("record batch", "zone", c.zone, "error", err)
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	if !fresh {
		m.met.batchesRejected.Inc(c.zone, "replay")
		http.Error(w, "batch already seen", http.StatusConflict)
		return
	}
	ack, err := m.processBatch(ctx, c, b)
	if err != nil {
		m.log.Error("process batch", "zone", c.zone, "error", err)
		if _, ferr := m.st.ForgetBatch(ctx, zoneKey(c), batchID); ferr != nil {
			m.log.Error("forget batch", "zone", c.zone, "error", ferr)
		}
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	writeJSON(w, ack)
}

// validateSignal checks one signal without side effects. It returns the address or the reason for rejection.
func (m *Master) validateSignal(zone string, s wire.Signal, now int64, z *zoneRT) (netip.Addr, string) {
	if id, err := hex.DecodeString(s.ID); err != nil || len(id) != 16 {
		return netip.Addr{}, rejectMalformed
	}
	if !s.IP.IsValid() || s.Scenario == "" || len(s.Scenario) > maxScenarioLen {
		return netip.Addr{}, rejectMalformed
	}
	d := s.ObservedAtMs - now
	if d < 0 {
		d = -d
	}
	if time.Duration(d)*time.Millisecond > time.Duration(m.cfg.SignalWindow) {
		return netip.Addr{}, rejectWindow
	}
	addr := netset.NormalizeAddr(s.IP)
	if m.allowlistHit(zone, addr) {
		return netip.Addr{}, rejectProtected
	}
	if _, ok := z.policy.Scenarios[s.Scenario]; !ok {
		return netip.Addr{}, rejectUnknown
	}
	return addr, ""
}

// processBatch scores the valid signals of one batch and issues the decisions they produce. Scoring runs under
// the zone mutex; the decisions are issued afterwards, so the lock order (decide, then zone) holds.
func (m *Master) processBatch(ctx context.Context, c caller, b wire.SignalBatch) (wire.PushAck, error) {
	now := m.Now()
	z, err := m.zone(ctx, c.zone)
	if err != nil {
		return wire.PushAck{}, err
	}
	clients, err := m.st.Clients(ctx, c.zone)
	if err != nil {
		return wire.PushAck{}, mapStoreErr(err)
	}
	var active uint32
	for _, cl := range clients {
		if cl.Status == store.StatusActive {
			active++
		}
	}

	var ok []validSignal
	var rejected, protectedHits int
	var tally batchTally
	for _, s := range b.Signals {
		addr, reason := m.validateSignal(c.zone, s, now, z)
		if reason != "" {
			rejected++
			tally.reject(reason)
			m.met.signalsRejected.Inc(c.zone, reason)
			if reason == rejectProtected {
				protectedHits++
			}
			continue
		}
		ok = append(ok, validSignal{addr, s})
	}
	if protectedHits >= abuseAllowlistHits {
		m.report(ctx, c, scoring.FalsePositive, map[string]any{"allowlist_hits": protectedHits})
	}
	m.checkOwnClients(ctx, c.zone, clients, ok)

	proposals, sc, err := m.score(z, c, ok, active, now, &tally)
	if err != nil {
		return wire.PushAck{}, err
	}
	if sc.capped > 0 {
		m.report(ctx, c, scoring.RateLimitViolation, map[string]any{"limit": "signal_ids", "rejected": sc.capped})
	}
	rejected += sc.rejected
	m.met.signalsAccepted.Add(float64(sc.accepted), c.zone)
	if len(proposals) > 0 {
		if err := m.issueDecisions(ctx, c.zone, proposals, now); err != nil {
			return wire.PushAck{}, err
		}
	}
	m.recordBatch(c.zone, c.id, &tally, now)
	return wire.PushAck{Accepted: sc.accepted, Rejected: rejected}, nil
}

// validSignal is a signal that passed validation, with its normalised address.
type validSignal struct {
	addr netip.Addr
	sig  wire.Signal
}

// scoreResult counts what scoring did with one batch. capped counts the IDs refused at the per-client limit.
type scoreResult struct {
	accepted, rejected, capped int
}

// maxReporters bounds the reporters kept per target; maxReporterKeys bounds the targets kept per zone.
const (
	maxReporters    = 64
	maxReporterKeys = 100_000
)

// score records the valid signals of a client, confirms earlier reporters of the same target from other
// subnets, and evaluates each target that was touched. Callers hold no lock.
func (m *Master) score(z *zoneRT, c caller, ok []validSignal, active uint32, now int64, tally *batchTally) ([]scoring.Proposal, scoreResult, error) {
	z.mu.Lock()
	defer z.mu.Unlock()
	nowS := now / 1000
	z.seedTrust(c.id, c.client.Trust, nowS)
	trust := z.ledger.Trust(c.id)
	sub := subnetOf(c.addr)
	me := scoring.ClientInfo{ID: c.id, Subnet: sub, Operator: m.cfg.MasterID}
	seen := z.seen[c.id]
	if seen == nil {
		seen = map[string]int64{}
		z.seen[c.id] = seen
	}
	dedup := time.Duration(m.cfg.DedupWindow).Milliseconds()
	if len(seen) >= m.cfg.DedupCapacity {
		// Once per batch and only at the limit: the bound of the map is what makes this scan cheap.
		for id, at := range seen {
			if now-at >= dedup {
				delete(seen, id)
			}
		}
	}
	var res scoreResult
	keys := map[netip.Prefix]bool{}
	window := int64(z.policy.WindowSecs)
	for _, v := range ok {
		key := netset.Key(v.addr)
		if at, dup := seen[v.sig.ID]; dup && now-at < dedup {
			res.rejected++
			tally.reject(rejectDuplicate)
			m.met.signalsRejected.Inc(z.id, rejectDuplicate)
			keys[key] = true
			continue
		}
		if len(seen) >= m.cfg.DedupCapacity {
			res.rejected++
			res.capped++
			tally.reject(rejectSeenCap)
			m.met.signalsRejected.Inc(z.id, rejectSeenCap)
			continue
		}
		seen[v.sig.ID] = now
		counted, _, err := z.board.Observe(scoring.Observation{
			ClientID: c.id, ClientTrust: trust, Subnet: sub, Scenario: v.sig.Scenario,
			Target: v.addr, ObservedAt: v.sig.ObservedAtMs / 1000,
		})
		if err != nil || !counted {
			res.rejected++
			reason := rejectObservaton
			if errors.Is(err, scoring.ErrKeyShare) {
				reason = rejectKeyShare
			}
			tally.reject(reason)
			m.met.signalsRejected.Inc(z.id, reason)
			continue
		}
		res.accepted++
		tally.accept(v.sig.Scenario)
		keys[key] = true
		rs := z.reporters[key]
		if rs == nil && len(z.reporters) < maxReporterKeys {
			rs = map[string]reporter{}
			z.reporters[key] = rs
		}
		if rs == nil {
			continue
		}
		for id, r := range rs {
			if id != c.id && nowS-r.at < window {
				if _, outcome := z.ledger.Confirm(r.info, me, nowS); outcome == scoring.Gained {
					z.dirty[id] = true
				}
			}
		}
		if _, known := rs[c.id]; known || len(rs) < maxReporters {
			rs[c.id] = reporter{info: me, at: nowS}
		}
	}
	var props []scoring.Proposal
	for key := range keys {
		if ev := z.board.EvaluateWithExternal(key, nowS, active, m.peerExternal(z, key, m.Now())); ev.Decision != nil {
			props = append(props, *ev.Decision)
		}
	}
	return props, res, nil
}

// pruneZones drops the replay records, reporter markers and observations that fall outside their retention, and
// the empty per-client maps. Each zone takes its lock once per prune run, so the scan is hourly, not per batch.
func (m *Master) pruneZones(now int64) {
	m.mu.Lock()
	zones := make([]*zoneRT, 0, len(m.zones))
	for _, z := range m.zones {
		zones = append(zones, z)
	}
	m.mu.Unlock()
	dedup := time.Duration(m.cfg.DedupWindow).Milliseconds()
	nowS := now / 1000
	for _, z := range zones {
		z.mu.Lock()
		window := int64(z.policy.WindowSecs)
		for id, seen := range z.seen {
			for sid, at := range seen {
				if now-at >= dedup {
					delete(seen, sid)
				}
			}
			if len(seen) == 0 {
				delete(z.seen, id)
			}
		}
		for key, rs := range z.reporters {
			for id, r := range rs {
				if nowS-r.at >= window {
					delete(rs, id)
				}
			}
			if len(rs) == 0 {
				delete(z.reporters, key)
			}
		}
		z.board.Prune(nowS)
		z.mu.Unlock()
	}
}

// checkOwnClients alarms when signals concern the address of an active client of the zone: such a block would
// be suppressed anyway (see issueDecisions), but the signal itself is a warning.
func (m *Master) checkOwnClients(ctx context.Context, zone string, clients []store.Client, ok []validSignal) {
	own := map[netip.Addr]string{}
	for _, cl := range clients {
		if cl.Status != store.StatusActive {
			continue
		}
		for _, s := range []string{cl.LastAddr, cl.ConfirmedAddr} {
			if a, err := netip.ParseAddr(s); err == nil {
				own[a] = cl.ID
			}
		}
	}
	var hits []string
	for _, v := range ok {
		if id, hit := own[v.addr]; hit {
			hits = append(hits, id+" "+v.addr.String())
		}
	}
	if len(hits) > 0 {
		m.alarm(ctx, "signal_own_client", "signal_own_client/"+zone, zone,
			"signals concern addresses of own active clients", map[string]any{"hits": hits})
	}
}

// subnetOf is the client subnet used for the diversity quorum: /24 for IPv4, /48 for IPv6 (ADR-0012).
func subnetOf(a netip.Addr) netip.Prefix {
	if a.Is4() {
		return netip.PrefixFrom(a, 24).Masked()
	}
	return netip.PrefixFrom(a, 48).Masked()
}

// report lowers the trust of a client and writes an audit event. Trust is written back by the flush job.
func (m *Master) report(ctx context.Context, c caller, reason scoring.PenaltyReason, details map[string]any) {
	if !m.takeToken("abuse", zoneKey(c)) {
		return
	}
	z, err := m.zone(ctx, c.zone)
	if err != nil {
		m.log.Error("abuse report", "zone", c.zone, "error", err)
		return
	}
	z.mu.Lock()
	z.seedTrust(c.id, c.client.Trust, m.Now()/1000)
	trust := z.ledger.Penalize(c.id, reason, m.Now()/1000)
	z.dirty[c.id] = true
	z.mu.Unlock()
	m.met.trustPenalties.Inc(c.zone, reasonLabel(reason))
	d, _ := json.Marshal(map[string]any{"reason": reasonLabel(reason), "trust_after": trust, "details": details})
	if _, err := m.st.AppendAudit(ctx, store.AuditEvent{AtMs: m.Now(), Actor: "system", Action: "client.abuse",
		Target: zoneKey(c), Details: d}); err != nil {
		m.log.Error("abuse audit", "zone", c.zone, "error", err)
	}
}

func reasonLabel(r scoring.PenaltyReason) string {
	switch r {
	case scoring.FalsePositive:
		return "false_positive"
	case scoring.RateLimitViolation:
		return "rate_limit_violation"
	}
	return "invalid_signature"
}

// seedTrust sets the trust of a client once, from the store, before its first use in this process.
func (z *zoneRT) seedTrust(id string, trust float64, nowS int64) {
	if z.seeded[id] {
		return
	}
	z.seeded[id] = true
	z.ledger.SetTrust(id, trust, nowS)
}
