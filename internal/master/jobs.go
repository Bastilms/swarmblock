package master

import (
	"context"
	"errors"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Periods of the jobs. Expiry runs often so that blocks end on time; pruning and compaction hourly.
const (
	expiryPeriod    = 30 * time.Second
	flushPeriod     = time.Minute
	retryPeriod     = time.Minute
	prunePeriod     = time.Hour
	ownAddrPeriod   = 10 * time.Minute
	knownPeriod     = 24 * time.Hour
	serverCertCheck = time.Hour
	// strikeRetention is how long a strike is kept after its last expiry.
	strikeRetention = 30 * 24 * time.Hour
	// outboxRetention is how long federation entries stay for the peers to read them.
	outboxRetention = 7 * 24 * time.Hour
	// decisionRetention keeps removed decisions after their expiry. Outbox entries of a removal look up the decision
	// and its peer chain, so the rows must outlive those entries; outboxRetention is the longest of these readers.
	decisionRetention = outboxRetention
)

// RunJobs runs the periodic work until ctx ends: expiry, list refresh, trust write-back, retries, own addresses,
// known services, pruning and the renewal of the server certificate. A failing job is logged and runs again at its
// next period. Known services run at once, at start. Own addresses were read by Open, so their second read comes
// one period later.
func (m *Master) RunJobs(ctx context.Context) {
	type job struct {
		period  time.Duration
		name    string
		fn      func(context.Context) error
		atStart bool
	}
	jobs := []job{
		{expiryPeriod, "expire", m.expireJob, false},
		{m.cfg.listRefresh(), "list_refresh", m.refreshListsJob, false},
		{flushPeriod, "trust_flush", m.flushTrust, false},
		{flushPeriod, "stats", m.statsJob, false},
		{retryPeriod, "retry", m.retryDue, false},
		{ownAddrPeriod, "own_addresses", m.ownAddrJob, false}, // read once by Open; the second read comes a period later
		{knownPeriod, "known_services", m.refreshKnownJob, true},
		{prunePeriod, "prune", m.pruneJob, false},
		{serverCertCheck, "server_cert", m.serverCertJob, false},
	}
	if m.com != nil {
		jobs = append(jobs, job{communityPeriod, "community", m.communityJob, false})
	}
	done := make(chan struct{})
	for _, j := range jobs {
		go func() {
			defer func() { done <- struct{}{} }()
			run := func() {
				if err := j.fn(ctx); err != nil && ctx.Err() == nil {
					m.log.Error("job failed", "job", j.name, "error", err)
				}
			}
			if j.atStart {
				run()
			}
			t := time.NewTicker(j.period)
			defer t.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-t.C:
					run()
				}
			}
		}()
	}
	for range jobs {
		<-done
	}
}

// listRefresh is half the list validity: each refresh gives every zone a new version, so every stream sends a
// fresh valid_until before the old one passes (ADR-0025).
func (c Config) listRefresh() time.Duration {
	return time.Duration(c.ListValidity) / 2
}

// expireJob removes decisions that reached their expiry. Each zone is notified once per tick, however many
// decisions expired; subscribers fetch the change set from their cursor, not a snapshot.
func (m *Master) expireJob(ctx context.Context) error {
	exp, err := m.st.Expire(ctx, m.Now())
	if err != nil {
		return err
	}
	zones := map[string]bool{}
	for _, e := range exp {
		zones[e.Zone] = true
	}
	for z := range zones {
		m.notify(z)
	}
	return nil
}

// refreshListsJob gives every zone a new version without a change, so the lists get a new valid_until.
func (m *Master) refreshListsJob(ctx context.Context) error {
	zs, err := m.st.Zones(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	var errs error
	for _, z := range zs {
		if _, err := m.st.BumpVersionWithState(ctx, z.ID, "list_refreshed/"+z.ID, m.clock().UTC().Format(time.RFC3339)); err != nil {
			errs = errors.Join(errs, err)
			continue
		}
		m.notify(z.ID)
	}
	return errs
}

// flushTrust writes the trust of changed clients back to the store. A failed write keeps the client dirty, so the
// next tick retries it.
func (m *Master) flushTrust(ctx context.Context) error {
	type pending struct {
		zone, id string
		trust    float64
	}
	var todo []pending
	m.mu.Lock()
	zones := make([]*zoneRT, 0, len(m.zones))
	for _, z := range m.zones {
		zones = append(zones, z)
	}
	m.mu.Unlock()
	for _, z := range zones {
		z.mu.Lock()
		for id := range z.dirty {
			todo = append(todo, pending{z.id, id, z.ledger.Trust(id)})
		}
		z.mu.Unlock()
	}
	var errs error
	for _, p := range todo {
		if err := m.st.SetClientTrust(ctx, p.zone, p.id, p.trust); err != nil {
			if errors.Is(err, store.ErrNotFound) {
				m.dropDirty(p.zone, p.id)
				continue
			}
			errs = errors.Join(errs, err)
			continue
		}
		m.dropDirty(p.zone, p.id)
	}
	return errs
}

func (m *Master) dropDirty(zone, id string) {
	m.mu.Lock()
	z := m.zones[zone]
	m.mu.Unlock()
	if z == nil {
		return
	}
	z.mu.Lock()
	delete(z.dirty, id)
	z.mu.Unlock()
}

// ownAddrJob reads the addresses of this host. New interface addresses and gateways seen in two reads adjust
// existing blocks (see own.go); a failed read keeps the last set.
func (m *Master) ownAddrJob(ctx context.Context) error {
	added := m.readOwnAddrs()
	if len(added) == 0 {
		return nil
	}
	_, err := m.runAdjust(ctx, "", "own_address_changed")
	return err
}

// pruneJob removes old replay records, strikes, audit events, expired change log entries, and removed decisions
// that expired long ago.
func (m *Master) pruneJob(ctx context.Context) error {
	now := m.Now()
	var errs error
	if _, err := m.st.PruneSeenBatches(ctx, now-2*time.Duration(m.cfg.SignalWindow).Milliseconds()); err != nil {
		errs = errors.Join(errs, err)
	}
	if _, err := m.st.PruneStrikes(ctx, now-strikeRetention.Milliseconds()); err != nil {
		errs = errors.Join(errs, err)
	}
	if _, err := m.st.PruneAudit(ctx, now-time.Duration(m.cfg.AuditRetention).Milliseconds()); err != nil {
		errs = errors.Join(errs, err)
	}
	if _, err := m.st.CompactLog(ctx, m.cfg.LogKeep); err != nil {
		errs = errors.Join(errs, err)
	}
	if _, err := m.st.PruneOutbox(ctx, now-outboxRetention.Milliseconds()); err != nil {
		errs = errors.Join(errs, err)
	}
	if _, err := m.st.PruneDecisions(ctx, now-decisionRetention.Milliseconds()); err != nil {
		errs = errors.Join(errs, err)
	}
	m.pruneZones(now)
	if _, err := m.st.PruneStats(ctx, now-statsRetention.Milliseconds()); err != nil {
		errs = errors.Join(errs, err)
	}
	return errs
}

// serverCertJob renews the server certificate when less than a third of its validity is left.
func (m *Master) serverCertJob(context.Context) error {
	m.mu.Lock()
	left := time.Until(m.serverNotAfter)
	m.mu.Unlock()
	if left > pki.ServerCertValidity/3 {
		return nil
	}
	m.log.Info("renewing server certificate")
	return m.IssueServerCert()
}
