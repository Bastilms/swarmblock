package access

import (
	"context"
	"errors"
	"log/slog"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// maxPage bounds one page of the account list.
const maxPage = 500

// AccountView is an account as the admin API shows it. It never carries the identity or OIDC hashes.
type AccountView struct {
	ID          string
	Masked      string
	Status      store.AccessStatus
	Trust       float64
	CreatedAtMs int64
	UpdatedAtMs int64
}

// AccountPage returns up to limit accounts after the account ID after, in ID order, in every state.
func (s *Service) AccountPage(ctx context.Context, after string, limit int) ([]AccountView, error) {
	if limit < 1 || limit > maxPage {
		return nil, ErrInput
	}
	accs, err := s.st.AccessAccountsPage(ctx, after, limit)
	if err != nil {
		return nil, err
	}
	out := make([]AccountView, 0, len(accs))
	for _, a := range accs {
		out = append(out, AccountView{ID: a.ID, Masked: a.Masked, Status: a.Status, Trust: a.Trust,
			CreatedAtMs: a.CreatedAtMs, UpdatedAtMs: a.UpdatedAtMs})
	}
	return out, nil
}

// Stats is the statistics of an account: accepted messages, rejections by reason, decisions its contributions
// took part in, and the time of the last accepted message.
type Stats struct {
	Accepted       int64
	Decisions      int64
	LastAcceptedMs int64
	Rejected       map[string]int64
}

// AccountStats returns the statistics of an account; store.ErrNotFound if the account does not exist.
func (s *Service) AccountStats(ctx context.Context, accountID string) (Stats, error) {
	if _, err := s.st.AccessAccount(ctx, accountID); err != nil {
		return Stats{}, err
	}
	r, err := s.st.AccessStatsOf(ctx, accountID)
	if err != nil {
		return Stats{}, err
	}
	return Stats{Accepted: r.Accepted, Decisions: r.Decisions, LastAcceptedMs: r.LastAcceptedMs, Rejected: r.Rejected}, nil
}

// countOutcomes writes the outcomes of a batch into the statistics of the account, once. A failed count is logged:
// the messages themselves have already been decided.
func (s *Service) countOutcomes(ctx context.Context, accountID string, out map[string]int) {
	if err := s.st.RecordAccessOutcomes(ctx, accountID, out, s.nowMs()); err != nil && !errors.Is(err, store.ErrNotFound) {
		slog.Warn("access statistics not recorded", "err", err)
	}
}
