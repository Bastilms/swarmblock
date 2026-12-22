package master

import (
	"context"
	"encoding/json"
	"fmt"

	"git.ar21.de/sebleh/swarmblock/internal/peer"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Full resync. A peer whose cursor is older than the retained outbox, or that has no cursor yet, gets all active
// shareable decisions again in pages of resyncPageSize. The run is stateless on the answering side: the page
// names the position to continue from, and the asking side echoes it. The receiver withdraws at the end what it
// holds from the sender and the sender no longer lists. An aborted run removes nothing and starts again.
const resyncPageSize = wire.MaxPeerMessages

// resyncPage returns one page of a run after the position in st. An empty Run starts a run that covers the outbox
// up to its current head; the cursor moves to that head at the end.
func (m *Master) resyncPage(ctx context.Context, p store.Peer, pol peer.ForwardPolicy, after int64,
	st wire.Resync) (wire.PeerBatch, error) {
	if st.Run == "" {
		run, err := newID()
		if err != nil {
			return wire.PeerBatch{}, err
		}
		head, err := m.st.OutboxHead(ctx)
		if err != nil {
			return wire.PeerBatch{}, err
		}
		st = wire.Resync{Run: run, Until: head}
	}
	rows, err := m.st.ShareableAfter(ctx, st.Zone, st.ID, m.Now(), resyncPageSize)
	if err != nil {
		return wire.PeerBatch{}, err
	}
	out := wire.PeerBatch{Next: after}
	for _, r := range rows {
		msg, ok, err := m.outboundMessage(ctx, p, pol, store.OutboxEntry{Kind: store.OutboxUpsert, Zone: r.Zone,
			DecisionID: r.ID, Body: r.Body})
		if err != nil {
			return wire.PeerBatch{}, err
		}
		if ok {
			out.Messages = append(out.Messages, msg)
		}
		st.Zone, st.ID = r.Zone, r.ID
	}
	st.End = len(rows) < resyncPageSize
	if st.End {
		out.Next = st.Until
	}
	out.Resync = &st
	return out, nil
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
	if st.Run == "" || len(st.Run) > 64 || (st.Zone != "" && !peer.ValidID(st.Zone)) {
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
			if err := m.withdrawLocked(ctx, r.Zone, r.ID, false, "not listed by the peer in its resync"); err != nil {
				return err
			}
		}
		return nil
	})
}
