package master

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Full resync. A peer whose cursor is older than the retained outbox, or that has no cursor yet, gets all active
// shareable decisions again in pages of resyncPageSize. The state sent to the peer is the run ID and the end flag;
// the position of the run stays in memory (resyncRun), so the peer learns neither IDs nor times of decisions. The
// receiver withdraws at the end what it holds from the sender and the sender no longer lists. An aborted run removes
// nothing and starts again; an unknown run ID, for example after a restart, starts a new run.
const resyncPageSize = wire.MaxPeerMessages

// resyncRunTTL is how long a run may stand idle before its position is dropped; resyncRunsPerPeer bounds the runs
// kept per peer, the oldest go first. An honest peer has two runs at most: its GET and our POST.
const (
	resyncRunTTL      = time.Hour
	resyncRunsPerPeer = 8
)

// resyncRun is where the next page of a run of ours starts. seen is the time of its last page.
type resyncRun struct {
	peer  string
	zone  string
	id    string
	until int64
	seen  int64
	// com is the last community decision listed; comDone is set when all of them are listed.
	com     int64
	comDone bool
}

// resyncPage returns one page of a run after the position in st. An empty or unknown run starts a run that covers
// the outbox up to its current head; the cursor moves to that head at the end. Every page is filtered with the peer
// row read after the head (see peerNow): a row read before it could miss a change that the run covers.
func (m *Master) resyncPage(ctx context.Context, p store.Peer, after int64, st wire.Resync) (wire.PeerBatch, error) {
	now := m.Now()
	run, ok := m.fed.runOf(p.MasterID, st.Run)
	if !ok {
		id, err := newID()
		if err != nil {
			return wire.PeerBatch{}, err
		}
		head, err := m.st.OutboxHead(ctx)
		if err != nil {
			return wire.PeerBatch{}, err
		}
		st.Run = id
		run = resyncRun{peer: p.MasterID, until: head}
	}
	p, pol, err := m.peerNow(ctx, p.MasterID)
	if err != nil {
		return wire.PeerBatch{}, err
	}
	if !p.SendEnabled || !p.Enabled {
		return wire.PeerBatch{Next: after}, nil
	}
	out := wire.PeerBatch{Next: after}
	if !run.comDone {
		// Community decisions come first, in pages of their own; zone decisions follow once they are all listed.
		com, err := m.communityRunPage(ctx, p, &run)
		if err != nil {
			return wire.PeerBatch{}, err
		}
		if len(com) > 0 {
			out.Messages = com
			run.seen = now
			m.fed.setRun(st.Run, run)
			out.Resync = &wire.Resync{Run: st.Run}
			return out, nil
		}
	}
	rows, err := m.st.ShareableAfter(ctx, run.zone, run.id, now, resyncPageSize)
	if err != nil {
		return wire.PeerBatch{}, err
	}
	for _, r := range rows {
		msg, ok, err := m.outboundMessage(ctx, p, pol, store.OutboxEntry{Kind: store.OutboxUpsert, Zone: r.Zone,
			DecisionID: r.ID, Body: r.Body})
		if err != nil {
			return wire.PeerBatch{}, err
		}
		if ok {
			out.Messages = append(out.Messages, msg)
		}
		run.zone, run.id = r.Zone, r.ID
	}
	end := len(rows) < resyncPageSize
	if end {
		out.Next = run.until
		m.fed.endRun(st.Run)
	} else {
		run.seen = now
		m.fed.setRun(st.Run, run)
	}
	out.Resync = &wire.Resync{Run: st.Run, End: end}
	return out, nil
}

// runOf returns the position of a run of the peer, or false if the run is unknown.
func (f *federation) runOf(peer, run string) (resyncRun, bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	r, ok := f.runs[run]
	return r, ok && r.peer == peer && run != ""
}

// setRun stores the position of a run. More than resyncRunsPerPeer runs of one peer evict the oldest.
func (f *federation) setRun(id string, r resyncRun) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.runs[id] = r
	var held []string
	for k, v := range f.runs {
		if v.peer == r.peer {
			held = append(held, k)
		}
	}
	for len(held) > resyncRunsPerPeer {
		oldest := held[0]
		for _, k := range held {
			if f.runs[k].seen < f.runs[oldest].seen {
				oldest = k
			}
		}
		delete(f.runs, oldest)
		held = slices.DeleteFunc(held, func(k string) bool { return k == oldest })
	}
}

// endRun drops the position of a finished run.
func (f *federation) endRun(id string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.runs, id)
}

// expireRuns drops the positions of runs that stood idle for resyncRunTTL.
func (f *federation) expireRuns(now int64) {
	f.mu.Lock()
	defer f.mu.Unlock()
	for k, r := range f.runs {
		if now-r.seen >= resyncRunTTL.Milliseconds() {
			delete(f.runs, k)
		}
	}
}

// parseResyncQuery reads the resync parameter of a poll: empty for an ordinary exchange, "start" for a new run,
// otherwise the state of the run in progress.
func parseResyncQuery(v string) (*wire.Resync, error) {
	switch v {
	case "":
		return nil, nil
	case "start":
		return &wire.Resync{}, nil
	}
	var st wire.Resync
	if err := json.Unmarshal([]byte(v), &st); err != nil {
		return nil, fmt.Errorf("%w: resync state: %v", ErrInvalid, err)
	}
	if st.Run == "" || len(st.Run) > 64 {
		return nil, fmt.Errorf("%w: resync state", ErrInvalid)
	}
	return &st, nil
}

// applyResync is the receiving side of a resync page, run after the page was processed. The IDs of the page are
// staged for the run; at the end of the run the decisions adopted from the sender that are not staged are
// withdrawn. A repeated page or a repeated end is harmless: nothing is withdrawn before the end.
func (m *Master) applyResync(ctx context.Context, from string, b wire.PeerBatch) error {
	if b.Resync == nil {
		return nil
	}
	p, err := m.st.Peer(ctx, from)
	if err != nil {
		return err
	}
	if p.RxRun != b.Resync.Run {
		if err := m.st.StartRxRun(ctx, from, b.Resync.Run); err != nil {
			return err
		}
	}
	var ids []string
	for _, msg := range b.Messages {
		if msg.Decision == nil {
			continue
		}
		var d wire.Decision
		if err := json.Unmarshal(msg.Decision.Origin.Payload, &d); err != nil {
			continue
		}
		ids = append(ids, d.ID)
	}
	if err := m.st.StageResync(ctx, from, ids); err != nil {
		return err
	}
	if !b.Resync.End {
		return nil
	}
	return m.locked(func() error {
		refs, err := m.st.ActiveFromUnlisted(ctx, from)
		if err != nil {
			return err
		}
		for _, r := range refs {
			// The origin's own resync removes its decision for good; another peer only relayed it.
			viaRelay := r.Origin != from
			if err := m.withdrawLocked(ctx, r.Zone, r.ID, false, viaRelay, from, "not listed by the peer in its resync"); err != nil {
				return err
			}
		}
		return nil
	})
}

// resyncSeq returns the number of resync requests of a peer so far. A step takes it before it reads the peer row and
// passes it to stepResync, so that a request made during the step is not undone by the step.
func (f *federation) resyncSeq(id string) uint64 {
	f.resyncMu.Lock()
	defer f.resyncMu.Unlock()
	return f.resyncReqs[id]
}

// requestResync counts a request for a full resync of a peer and stores its flags in the same step.
func (f *federation) requestResync(id string, write func() error) error {
	f.resyncMu.Lock()
	defer f.resyncMu.Unlock()
	f.resyncReqs[id]++
	return write()
}

// stepResync stores the run state of a step only if no request came since seq was taken. Otherwise the row keeps
// what the request stored: the state the step read is older than the request.
func (f *federation) stepResync(id string, seq uint64, write func() error) error {
	f.resyncMu.Lock()
	defer f.resyncMu.Unlock()
	if f.resyncReqs[id] != seq {
		return nil
	}
	return write()
}
