package access

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Limits of the aggregation (memory and input checks, ADR-0021).
const (
	maxTargets           = 100_000     // targets tracked at once
	maxVotesPerTarget    = 256         // accounts per target
	voteSweepMinInterval = time.Second // smallest time between two sweeps at the target limit
	maxScenarios         = 16
	maxScenarioLen       = 64
	maxAggregatesBatch   = 256      // aggregates of one batch, over all its messages (reference aggregate_max_batch)
	maxDecisionBytes     = 16 << 10 // one signed decision
	clockTolerance       = 5 * time.Minute
)

// Trust confirmation (ledger): a vote from another subnet confirms the earlier account. The gain is doubled
// because every account is its own operator; the day caps and the cap of trust apply.
const (
	gainPerConfirmation = 0.02
	otherOperatorFactor = 2.0
	gainCapPerDay       = 0.1
	confirmationsPerDay = 3
)

// vote is the last message of an account for one counting key.
type vote struct {
	account   string
	subnet    netip.Prefix
	weight    float64
	graced    bool
	at        time.Time
	scenarios map[string]bool
}

// trustLedger holds the trust of one account and its confirmations of the current day.
type trustLedger struct {
	trust     float64
	day       int64
	gained    float64
	perSource map[string]int
}

// Outcome names are the labels of the messages in Receive's result.
const (
	OutcomeApplied   = "applied"
	OutcomePending   = "pending"
	OutcomeCovered   = "covered"
	OutcomeInvalid   = "invalid"
	OutcomeDenied    = "denied"
	OutcomeRateLimit = "rate_limited"
	OutcomeRefused   = "refused" // the protections of the zone forbid the decision; nothing is stored
)

// Receive takes one batch of a small master: its decisions and aggregates. Messages of other kinds are
// not accepted from a small master. The result counts the outcome of each message; the caller stores its
// cursor only after the call returns without error.
func (s *Service) Receive(ctx context.Context, m Member, remote netip.Addr, batch wire.PeerBatch) (map[string]int, error) {
	if len(batch.Messages) > wire.MaxPeerMessages {
		return nil, ErrInput
	}
	aggregates := 0
	for _, msg := range batch.Messages {
		aggregates += len(msg.Aggregates)
	}
	if aggregates > maxAggregatesBatch {
		return nil, ErrInput
	}
	if !s.requests.Allow(m.Account.ID, s.now()) {
		return nil, ErrRequestLimit
	}
	out := map[string]int{}
	for _, msg := range batch.Messages {
		switch {
		case msg.Decision != nil:
			out[s.receiveDecision(ctx, m, remote, *msg.Decision)]++
		case len(msg.Aggregates) > 0:
			for _, a := range msg.Aggregates {
				out[s.receiveAggregate(ctx, m, remote, a)]++
			}
		default:
			out["not_accepted"]++
		}
	}
	s.countOutcomes(ctx, m.Account.ID, out)
	return out, nil
}

func (s *Service) receiveDecision(ctx context.Context, m Member, remote netip.Addr, rd wire.RelayedDecision) string {
	if len(rd.Hops) > 0 {
		return OutcomeInvalid // small masters send their own decisions, no relays
	}
	pk, err := sign.ParsePublicKey(m.Key.PublicKey)
	if err != nil {
		return OutcomeDenied
	}
	var d wire.Decision
	if err := (sign.KeySet{pk.KeyID(): pk}).Verify(sign.ContextDecision, rd.Origin, maxDecisionBytes, &d); err != nil {
		return OutcomeDenied
	}
	key, scenarios, ok := checkDecision(d, s.now())
	if !ok {
		return OutcomeInvalid
	}
	return s.cast(ctx, m, remote, key, scenarios)
}

func (s *Service) receiveAggregate(ctx context.Context, m Member, remote netip.Addr, a wire.Aggregate) string {
	key, ok := counting(a.Target)
	if !ok || !validScenario(a.Scenario) || a.Count < 1 || a.Clients < 1 {
		return OutcomeInvalid
	}
	return s.cast(ctx, m, remote, key, []string{a.Scenario})
}

// checkDecision validates a decision of a small master and returns its counting key.
func checkDecision(d wire.Decision, now time.Time) (netip.Prefix, []string, bool) {
	if len(d.ID) != 32 || d.Action != wire.Block || d.Source != wire.Local || d.Access != nil || !d.Shareable {
		return netip.Prefix{}, nil, false
	}
	if len(d.Scenarios) == 0 || len(d.Scenarios) > maxScenarios {
		return netip.Prefix{}, nil, false
	}
	for _, sc := range d.Scenarios {
		if !validScenario(sc) {
			return netip.Prefix{}, nil, false
		}
	}
	created := time.UnixMilli(d.CreatedAtMs)
	expires := time.UnixMilli(d.ExpiresAtMs)
	if !expires.After(created) || created.After(now.Add(clockTolerance)) || !expires.After(now) {
		return netip.Prefix{}, nil, false
	}
	key, ok := counting(d.Target)
	return key, d.Scenarios, ok
}

// validScenario checks a scenario name of a member. A control character or invalid UTF-8 is refused: the name is
// stored in JSON that the database queries later.
func validScenario(s string) bool {
	return s != "" && len(s) <= maxScenarioLen && store.ValidText(s)
}

// counting maps a target to its counting key: IPv4 /32, IPv6 /64.
func counting(p netip.Prefix) (netip.Prefix, bool) {
	if !p.IsValid() {
		return netip.Prefix{}, false
	}
	addr := p.Addr().Unmap()
	if addr.Is4() {
		if p.Bits() != 32 && p.Bits() != 128 {
			return netip.Prefix{}, false
		}
		return netip.PrefixFrom(addr, 32), true
	}
	if p.Bits() != 64 && p.Bits() != 128 {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(addr, 64).Masked(), true
}

// subnetOf returns the /24 or /48 of a connection address: the independence of two votes.
func subnetOf(a netip.Addr) netip.Prefix {
	a = a.Unmap()
	if a.Is4() {
		return netip.PrefixFrom(a, 24).Masked()
	}
	return netip.PrefixFrom(a, 48).Masked()
}

// cast files the vote of m for key and issues a decision when the votes reach the threshold.
func (s *Service) cast(ctx context.Context, m Member, remote netip.Addr, key netip.Prefix, scenarios []string) string {
	s.lock.Lock()
	defer s.lock.Unlock()
	acc := m.Account.ID
	now := s.now()
	if s.barred[acc] {
		return OutcomeDenied
	}
	if !s.rate.Allow(acc, now) {
		return OutcomeRateLimit
	}
	if _, known := s.votes[key][acc]; !known && !s.newTargets.Allow(acc, now) {
		return OutcomeRateLimit
	}
	if err := s.checkLimits(key, acc, now); err != nil {
		return OutcomeRateLimit
	}
	led, err := s.ledgerOf(ctx, acc)
	if err != nil {
		slog.Warn("access vote: account unreadable", "err", err)
		return OutcomeInvalid
	}
	subnet := subnetOf(remote)
	graced := m.Graced
	if !graced {
		s.confirm(ctx, key, acc, subnet, now)
	}
	weight := min(led.trust, s.cfg.MaxTrust)
	if graced {
		weight = min(weight, s.cfg.GraceWeight)
	}
	v := s.votes[key]
	if v == nil {
		v = map[string]*vote{}
		s.votes[key] = v
	}
	cur, ok := v[acc]
	if !ok {
		cur = &vote{account: acc, scenarios: map[string]bool{}, graced: graced}
		v[acc] = cur
	}
	cur.at = now
	cur.subnet = subnet
	cur.weight = max(cur.weight, weight)
	cur.graced = cur.graced && graced
	for _, sc := range scenarios {
		cur.scenarios[sc] = true
	}
	live := s.live(key, now)
	verdict, ok := judge(live, s.cfg)
	if !ok {
		return OutcomePending
	}
	// A decision with quorum covers later votes; a single-source one is upgraded when quorum is reached.
	if iss, ok := s.issued[key]; ok && iss.expMs > now.UnixMilli() && now.Sub(iss.at) < s.cfg.Window && (!iss.single || verdict.single) {
		if err := s.refresh(ctx, key, now); err != nil {
			slog.Warn("access vote: votes not kept", "err", err)
			return OutcomeInvalid
		}
		return OutcomeCovered
	}
	if err := s.issue(ctx, key, verdict, now); err != nil {
		if errors.Is(err, ErrRefused) {
			return OutcomeRefused // not issued and not counted: the votes stay until they expire
		}
		slog.Warn("access decision not issued", "err", err)
		return OutcomeInvalid
	}
	return OutcomeApplied
}

// checkLimits enforces the size of the table; expired votes are swept once before refusing.
func (s *Service) checkLimits(key netip.Prefix, acc string, now time.Time) error {
	if _, ok := s.votes[key]; !ok && len(s.votes) >= s.targetLimit {
		// At most one sweep per second at the limit: a flood of new targets must not cost a full scan each time.
		if s.lastSweep.IsZero() || now.Sub(s.lastSweep) >= voteSweepMinInterval {
			s.lastSweep = now
			s.sweep(now)
		}
		if len(s.votes) >= s.targetLimit {
			return errors.New("target limit")
		}
	}
	if _, ok := s.votes[key][acc]; !ok && len(s.votes[key]) >= maxVotesPerTarget {
		return errors.New("vote limit")
	}
	return nil
}

// live returns the votes of key that are inside the window, sorted by account for stable output.
func (s *Service) live(key netip.Prefix, now time.Time) []*vote {
	var out []*vote
	for _, v := range s.votes[key] {
		if now.Sub(v.at) < s.cfg.Window {
			out = append(out, v)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].account < out[j].account })
	return out
}

// sweep removes expired votes, empty targets and issued markers.
func (s *Service) sweep(now time.Time) {
	for key, iss := range s.issued {
		if iss.expMs <= now.UnixMilli() {
			delete(s.issued, key)
		}
	}
	for key, m := range s.votes {
		for acc, v := range m {
			if now.Sub(v.at) >= s.cfg.Window {
				delete(m, acc)
			}
		}
		if len(m) == 0 {
			delete(s.votes, key)
		}
	}
}

// Maintain sweeps expired votes and issued markers. The access master runs it regularly.
func (s *Service) Maintain() {
	s.lock.Lock()
	defer s.lock.Unlock()
	s.sweep(s.now())
}

// dropVotes removes all votes of an account.
func (s *Service) dropVotes(acc string) {
	for key, m := range s.votes {
		delete(m, acc)
		if len(m) == 0 {
			delete(s.votes, key)
		}
	}
}

// verdict is the outcome of judge.
type verdict struct {
	sum       float64
	accounts  int
	subnets   int
	single    bool
	scenarios []string
}

// judge decides whether the votes make a decision: the sum of the weights reaches TLocal and one vote comes
// from an account that is not new. Quorum (MinAccounts independent accounts) is reported as single=false.
func judge(votes []*vote, cfg Config) (verdict, bool) {
	var sum float64
	trusted := false
	for _, v := range votes {
		sum += v.weight
		if !v.graced && v.weight >= cfg.NewTrustThreshold {
			trusted = true
		}
	}
	if len(votes) == 0 || sum < cfg.TLocal || !trusted {
		return verdict{}, false
	}
	subnets := map[netip.Prefix]bool{}
	var out verdict
	scen := map[string]bool{}
	for _, v := range votes {
		for sc := range v.scenarios {
			scen[sc] = true
		}
		if !v.graced && v.weight >= cfg.NewTrustThreshold {
			out.accounts++
			subnets[v.subnet] = true
		}
	}
	out.sum = sum
	out.subnets = len(subnets)
	out.single = out.accounts < cfg.MinAccounts
	for sc := range scen {
		out.scenarios = append(out.scenarios, sc)
	}
	sort.Strings(out.scenarios)
	return out, true
}

// issue creates the decision of a verdict and keeps its votes for withdrawal.
func (s *Service) issue(ctx context.Context, key netip.Prefix, v verdict, now time.Time) error {
	id, err := newID(16)
	if err != nil {
		return err
	}
	expires := now.Add(s.cfg.DecisionTTL)
	score := max(v.sum, s.cfg.TLocal)
	confidence := min(max(v.sum/(2*s.cfg.TLocal), 0), 1)
	d := wire.Decision{
		ID: id, Zone: s.cfg.Zone, Target: key, Action: wire.Block, Source: wire.Local, Shareable: true,
		SingleSource: v.single, Score: score, Confidence: confidence, Scenarios: v.scenarios,
		CreatedAtMs: now.UnixMilli(), ExpiresAtMs: expires.UnixMilli(), Origin: s.id.MasterID,
	}
	if !v.single {
		d.Access = &wire.AccessEvidence{Accounts: v.accounts, Subnets: v.subnets}
	}
	if err := s.issuer.IssueDecision(ctx, d); err != nil {
		if errors.Is(err, ErrRefused) {
			return err
		}
		return fmt.Errorf("issue decision: %w", err)
	}
	rec, err := json.Marshal(voteRec{Target: key.String(), Single: v.single, Votes: s.voteRecs(key, now)})
	if err != nil {
		return err
	}
	raw, err := hex.DecodeString(id)
	if err != nil {
		return err
	}
	if err := s.st.PutAccessVotes(ctx, store.AccessVoteRecord{DecisionID: raw, Target: key.String(), ExpiresMs: expires.UnixMilli(), Votes: rec}); err != nil {
		return err
	}
	for _, v := range s.live(key, now) {
		if err := s.st.AddAccessDecision(ctx, v.account, now.UnixMilli()); err != nil {
			slog.Warn("access decision not counted", "err", err)
		}
	}
	s.issued[key] = issuedDecision{id: id, at: now, expMs: expires.UnixMilli(), single: v.single}
	return nil
}

// voteRec is what is kept of a decision's votes. Single records whether it was issued without quorum.
type voteRec struct {
	Target string    `json:"target"`
	Single bool      `json:"single"`
	Votes  []recVote `json:"votes"`
}

type recVote struct {
	Account string  `json:"account"`
	Subnet  string  `json:"subnet"`
	Weight  float64 `json:"weight"`
	Graced  bool    `json:"graced"`
}

// voteRecs returns the live votes of key as they are kept with its decisions.
func (s *Service) voteRecs(key netip.Prefix, now time.Time) []recVote {
	var out []recVote
	for _, v := range s.live(key, now) {
		out = append(out, recVote{Account: v.account, Subnet: v.subnet.String(), Weight: v.weight, Graced: v.graced})
	}
	return out
}

// refresh adds the current votes of key to the records of its live decisions, so that withdrawal sees them. Only
// the records of key are read.
func (s *Service) refresh(ctx context.Context, key netip.Prefix, now time.Time) error {
	recs, err := s.st.AccessVoteRecordsFor(ctx, key.String(), now.UnixMilli())
	if err != nil {
		return err
	}
	for _, r := range recs {
		var rec voteRec
		if err := json.Unmarshal(r.Votes, &rec); err != nil {
			return err
		}
		rec.Votes = mergeVotes(rec.Votes, s.voteRecs(key, now))
		raw, err := json.Marshal(rec)
		if err != nil {
			return err
		}
		if err := s.st.PutAccessVotes(ctx, store.AccessVoteRecord{DecisionID: r.DecisionID, Target: r.Target, ExpiresMs: r.ExpiresMs, Votes: raw}); err != nil {
			return err
		}
	}
	return nil
}

// withdraw takes the votes of an account out of every decision that holds them. A decision that still
// holds without them keeps its other votes; one that loses its quorum (or its only support) is withdrawn.
func (s *Service) withdraw(ctx context.Context, acc, reason string) error {
	recs, err := s.st.AccessVoteRecords(ctx, s.nowMs())
	if err != nil {
		return err
	}
	for _, r := range recs {
		var rec voteRec
		if err := json.Unmarshal(r.Votes, &rec); err != nil {
			return err
		}
		keep, drop := splitVotes(rec.Votes, acc)
		if len(drop) == 0 {
			continue
		}
		id := hex.EncodeToString(r.DecisionID)
		if len(keep) > 0 && s.holds(rec, keep) {
			rec.Votes = keep
			raw, err := json.Marshal(rec)
			if err != nil {
				return err
			}
			if err := s.st.PutAccessVotes(ctx, store.AccessVoteRecord{DecisionID: r.DecisionID, Target: r.Target, ExpiresMs: r.ExpiresMs, Votes: raw}); err != nil {
				return err
			}
			continue
		}
		if err := s.issuer.WithdrawDecision(ctx, id, reason); err != nil {
			return fmt.Errorf("withdraw decision: %w", err)
		}
		// The withdrawn decision no longer covers its target: later votes may issue a new one. Another live
		// decision of the target keeps its marker.
		if p, err := netip.ParsePrefix(rec.Target); err == nil && s.issued[p].id == id {
			delete(s.issued, p)
		}
		if err := s.st.DeleteAccessVotes(ctx, r.DecisionID); err != nil {
			return err
		}
	}
	return nil
}

func splitVotes(votes []recVote, acc string) (keep, drop []recVote) {
	for _, v := range votes {
		if v.Account == acc {
			drop = append(drop, v)
		} else {
			keep = append(keep, v)
		}
	}
	return keep, drop
}

// holds reports whether the remaining votes still make the decision: the threshold is met, and a decision
// that was issued with quorum keeps its quorum.
func (s *Service) holds(rec voteRec, keep []recVote) bool {
	var votes []*vote
	for _, v := range keep {
		p, err := netip.ParsePrefix(v.Subnet)
		if err != nil {
			return false
		}
		votes = append(votes, &vote{account: v.Account, subnet: p, weight: v.Weight, graced: v.Graced})
	}
	vd, ok := judge(votes, s.cfg)
	if !ok {
		return false
	}
	return rec.Single || !vd.single
}

// ledgerOf returns the trust ledger of an account, loaded from the store on first use.
func (s *Service) ledgerOf(ctx context.Context, acc string) (*trustLedger, error) {
	if l, ok := s.ledger[acc]; ok {
		return l, nil
	}
	a, err := s.st.AccessAccount(ctx, acc)
	if err != nil {
		return nil, err
	}
	l := &trustLedger{trust: a.Trust, perSource: map[string]int{}}
	s.ledger[acc] = l
	return l, nil
}

// confirm gives trust to the earlier accounts of key that come from another subnet.
func (s *Service) confirm(ctx context.Context, key netip.Prefix, acc string, subnet netip.Prefix, now time.Time) {
	day := now.Unix() / 86400
	for prev, v := range s.votes[key] {
		if prev == acc || v.graced || v.subnet == subnet || now.Sub(v.at) >= s.cfg.Window {
			continue
		}
		l, err := s.ledgerOf(ctx, prev)
		if err != nil {
			continue
		}
		if l.day != day {
			l.day, l.gained, l.perSource = day, 0, map[string]int{}
		}
		if l.perSource[acc] >= confirmationsPerDay || l.gained >= gainCapPerDay || l.trust >= s.cfg.MaxTrust {
			continue
		}
		gain := min(gainPerConfirmation*otherOperatorFactor, gainCapPerDay-l.gained, s.cfg.MaxTrust-l.trust)
		l.trust += gain
		l.gained += gain
		l.perSource[acc]++
		if err := s.st.SetAccessTrust(ctx, prev, l.trust); err != nil {
			slog.Warn("access trust not stored", "account", prev, "err", err)
		}
	}
}

// Forward queues a community message for the small masters (proposals, directory, revocations). The
// federation calls it; Pull hands the queue out by cursor.
func (s *Service) Forward(ctx context.Context, msg wire.PeerMessage) error {
	raw, err := json.Marshal(msg)
	if err != nil {
		return err
	}
	_, err = s.st.AppendDownstream(ctx, raw, s.nowMs())
	return err
}

// Pull returns the community messages after the cursor for a member. The small master checks their
// signatures against the pinned community key; it stores Next as its cursor after processing.
func (s *Service) Pull(ctx context.Context, m Member, after int64, limit int) (wire.PeerBatch, error) {
	// The member may have been suspended since it was authorized.
	if _, err := s.Authorize(ctx, m.Account.ID, m.Key.KeyID); err != nil {
		return wire.PeerBatch{}, err
	}
	limit = min(max(limit, 1), wire.MaxPeerMessages)
	entries, err := s.st.Downstream(ctx, after, limit)
	if err != nil {
		return wire.PeerBatch{}, err
	}
	out := wire.PeerBatch{Next: after, Messages: make([]wire.PeerMessage, 0, len(entries))}
	for _, e := range entries {
		var msg wire.PeerMessage
		if err := json.Unmarshal(e.Body, &msg); err != nil {
			return wire.PeerBatch{}, fmt.Errorf("downstream entry %d: %w", e.ID, err)
		}
		out.Messages = append(out.Messages, msg)
		out.Next = e.ID
	}
	return out, nil
}

// mergeVotes adds the current votes to the votes of a decision record. Votes of earlier windows stay: they support
// the decision until it is gone.
func mergeVotes(old, cur []recVote) []recVote {
	byAccount := make(map[string]recVote, len(old)+len(cur))
	for _, v := range old {
		byAccount[v.Account] = v
	}
	for _, v := range cur {
		byAccount[v.Account] = v
	}
	out := make([]recVote, 0, len(byAccount))
	for _, v := range byAccount {
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Account < out[j].Account })
	return out
}
