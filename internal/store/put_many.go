package store

import (
	"context"
	"database/sql"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// PutDecisions stores several decisions of one zone in one transaction: all of them or none, each taking the
// next zone version. An audit event, if given, is written in the same transaction. Manual blocks use it for
// the parts of a cut block.
func (s *sqliteStore) PutDecisions(ctx context.Context, zone string, ds []wire.Decision, audit *AuditEvent) ([]wire.Decision, error) {
	ps := make([]prepared, 0, len(ds))
	for _, d := range ds {
		p, err := prepare(zone, d)
		if err != nil {
			return nil, err
		}
		ps = append(ps, p)
	}
	out := make([]wire.Decision, 0, len(ps))
	err := s.write(ctx, func(tx *sql.Tx) error {
		out = out[:0]
		for _, p := range ps {
			d, err := storeTx(ctx, tx, zone, p, true)
			if err != nil {
				return err
			}
			out = append(out, d)
		}
		if audit != nil {
			_, err := appendAudit(ctx, tx, *audit)
			return err
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}
