package client

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// heartbeat reports the enforcer status; if the enforcer does not answer in time, the heartbeat says so.
func (d *daemon) heartbeat(ctx context.Context) wire.Heartbeat {
	ver, _ := d.st.pinnedU64(ctx, pinScenarioVersion)
	hb := wire.Heartbeat{ScenarioVersion: ver, Version: d.version}
	d.logClassical()
	cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	resp, err := ipc.Call(cctx, d.cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindStatus}, maxFrame)
	if err != nil || resp.Status == nil {
		hb.EnforcerUnreachable = true
		return hb
	}
	rep := resp.Status.EnforcerReport
	hb.Report = &rep
	return hb
}

// logClassical logs the classical syslog connections when their count has changed since the last heartbeat.
// Each sender is logged once when it connects (source.Syslog); this line keeps the total visible.
func (d *daemon) logClassical() {
	if d.syslog == nil {
		return
	}
	n := d.syslog.Classical.Load()
	if prev := d.classicalSeen.Swap(n); n != prev {
		slog.Warn("syslog connections with classical key exchange so far", "total", n)
	}
}

// pushLoop sends the outbox in batches, at the interval or when a full batch is queued.
func (d *daemon) pushLoop(ctx context.Context, cl *http.Client) error {
	t := time.NewTicker(time.Duration(d.cfg.BatchSecs) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-t.C:
		case <-d.flush:
		}
		for {
			n, err := d.pushOnce(ctx, cl)
			if err != nil {
				return err
			}
			if n < d.cfg.BatchMax {
				break
			}
		}
	}
}

// pushOnce sends one section of the outbox. A replayed batch (409) and an invalid batch (400) are acknowledged,
// so that the queue does not stop; everything else is retried with the same batch ID.
func (d *daemon) pushOnce(ctx context.Context, cl *http.Client) (int, error) {
	id, err := newBatchID()
	if err != nil {
		return 0, err
	}
	batchID, rows, err := d.st.NextBatch(ctx, d.cfg.BatchMax, id)
	if err != nil || len(rows) == 0 {
		return 0, err
	}
	seqs := make([]int64, len(rows))
	sigs := make([]wire.Signal, len(rows))
	for i, r := range rows {
		seqs[i], sigs[i] = r.Seq, r.Signal
	}
	var ack wire.PushAck
	status, err := session.PostJSON(ctx, cl, d.cfg.Master.URL+wire.PathSignals, wire.SignalBatch{ID: batchID, SentAtMs: time.Now().UnixMilli(), Signals: sigs}, &ack)
	switch {
	case err != nil && status == 0:
		_ = d.st.MarkAttempt(ctx, seqs)
		return 0, fmt.Errorf("push: %w", err)
	case status == http.StatusOK:
		if ack.Rejected > 0 {
			slog.Warn("master rejected signals", "rejected", ack.Rejected, "accepted", ack.Accepted)
		}
	case status == http.StatusConflict:
		slog.Debug("master already has this batch", "signals", len(rows))
	case status == http.StatusBadRequest:
		total := d.droppedInvalid.Add(int64(len(rows)))
		slog.Warn("master rejected a batch as invalid; dropping its signals", "signals", len(rows), "dropped_total", total)
	default:
		_ = d.st.MarkAttempt(ctx, seqs)
		return 0, fmt.Errorf("push: HTTP %d", status)
	}
	if err := d.st.Ack(ctx, seqs); err != nil {
		return 0, err
	}
	return len(rows), nil
}

// errEnforcerRestarted ends a session whose enforcer lost its list; the reconnect asks for a snapshot.
var errEnforcerRestarted = errors.New("enforcer restarted without its list; reconnecting for a snapshot")

// streamSync is the stream hook: it forwards each list, control frame or scenario package. Ending the stream ends
// the session, so the reconnect resumes from resumeCursor.
func (d *daemon) streamSync(ctx context.Context, cl *http.Client) error {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	var applied, lost atomic.Bool // per stream: a new stream starts with no list applied, unless it resumes from one
	go d.watchEnforcer(ctx, cancel, &applied, &lost)
	cursor := func(ctx context.Context) (uint64, error) {
		from, err := d.resumeCursor(ctx)
		if from > 0 {
			applied.Store(true) // the enforcer holds the list of this cursor; the master may send no list on this stream
		}
		return from, err
	}
	err := session.StreamLoop(ctx, cl, d.cfg.Master.URL, cursor, func(ctx context.Context, sm wire.SyncMessage) (bool, error) {
		return d.handleSync(ctx, sm, &applied)
	})
	if lost.Load() {
		return errEnforcerRestarted
	}
	return err
}

// watchEnforcer ends the stream when the enforcer restarts alone: it has lost the list this stream applied, and
// nothing else would ask the master for a snapshot until the next change. It polls at the heartbeat interval and
// only after the stream applied a list or resumed from one, so an empty enforcer at start is not a restart.
// "expired" is not a restart: the master is out and there is nothing to send.
func (d *daemon) watchEnforcer(ctx context.Context, stop context.CancelFunc, applied, lost *atomic.Bool) {
	t := time.NewTicker(time.Duration(d.cfg.Master.HeartbeatSecs) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		if !applied.Load() {
			continue
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := ipc.Call(cctx, d.cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindStatus}, maxFrame)
		cancel()
		if err != nil || resp.Status == nil || resp.Status.ListState != "empty" { // "empty": enforce listStateName
			continue
		}
		slog.Warn("enforcer restarted without its list; asking the master for a snapshot")
		lost.Store(true)
		stop()
		return
	}
}

// resumeCursor is the version the stream resumes from. An enforcer without a valid list has only the entries of its
// last write (once a minute), so it gets a snapshot (version 0) instead of a resume that would send nothing. An
// enforcer that does not answer may just be starting: the stream waits for its answer rather than asking the master
// for a snapshot that the enforcer cannot take yet. The wait ends with ctx. A cursor above 0 names a list the enforcer
// holds, which streamSync counts as applied.
func (d *daemon) resumeCursor(ctx context.Context) (uint64, error) {
	warned := false
	var st *ipc.Status
	for {
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		resp, err := ipc.Call(cctx, d.cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindStatus}, maxFrame)
		cancel()
		if err == nil && resp.Status != nil {
			st = resp.Status
			break
		}
		if !warned {
			slog.Warn("enforcer does not answer; the stream waits for it", "err", err)
			warned = true
		}
		if err := sleep(ctx, retryWait); err != nil {
			return 0, err
		}
	}
	if st.ListState != "valid" { // "valid": enforce listStateName
		return 0, nil
	}
	return d.st.pinnedU64(ctx, pinCursor)
}

// handleSync takes one message of the stream. Lists and controls go to the enforcer unchanged.
func (d *daemon) handleSync(ctx context.Context, sm wire.SyncMessage, applied *atomic.Bool) (bool, error) {
	switch {
	case sm.Scenarios != nil:
		if d.cfg.ScenarioPackage != "" {
			return false, nil // a configured local package takes precedence
		}
		if err := d.acceptStreamPackage(d.root, *sm.Scenarios); err != nil {
			slog.Warn("scenario package from the master rejected", "err", err)
		}
		return false, nil
	case sm.Snapshot != nil, sm.Delta != nil, sm.Control != nil:
		return d.forwardSync(ctx, sm, applied)
	}
	slog.Warn("empty sync message ignored")
	return false, nil
}

// retryWait spaces the retries towards the enforcer, so that a refusing enforcer is not polled in a tight loop.
const retryWait = time.Second

// sleep waits for d or until ctx ends.
func sleep(ctx context.Context, d time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// forwardSync passes one signed list or control frame to the enforcer. The cursor moves only after the enforcer
// has applied the list. A snapshot request or an enforcer error waits retryWait; an error ends the stream, and the
// reconnect resumes from the cursor, so the master sends the list again.
func (d *daemon) forwardSync(ctx context.Context, sm wire.SyncMessage, applied *atomic.Bool) (bool, error) {
	var msg string
	var s wire.Signed
	switch {
	case sm.Snapshot != nil:
		msg, s = ipc.MsgSnapshot, *sm.Snapshot
	case sm.Delta != nil:
		msg, s = ipc.MsgDelta, *sm.Delta
	default:
		msg, s = ipc.MsgControl, *sm.Control
	}
	resp, err := ipc.Call(ctx, d.cfg.EnforcerSocket, ipc.Request{Kind: ipc.KindForward, Message: msg, Signed: &s}, maxFrame)
	if err != nil {
		return false, fmt.Errorf("enforcer: %w", err)
	}
	switch resp.Outcome {
	case ipc.Applied:
		if msg == ipc.MsgControl {
			return false, nil
		}
		applied.Store(true)
		var l wire.List // the enforcer has verified the payload; its version only moves the cursor
		if err := json.Unmarshal(s.Payload, &l); err != nil {
			return false, nil
		}
		cur, err := d.st.pinnedU64(ctx, pinCursor)
		if err != nil {
			return false, err
		}
		if l.Version > cur {
			return false, d.st.setPinnedU64(ctx, pinCursor, l.Version)
		}
		return false, nil
	case ipc.NeedSnapshot:
		return true, sleep(ctx, retryWait)
	case ipc.Error:
		if err := sleep(ctx, retryWait); err != nil {
			return false, err
		}
		return false, fmt.Errorf("enforcer error on %s: %s", msg, resp.Detail)
	default:
		slog.Warn("enforcer rejected a message", "kind", msg, "outcome", resp.Outcome, "detail", resp.Detail)
		return false, nil
	}
}
