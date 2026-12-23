package store

import (
	"context"
	"database/sql"
	"fmt"
)

// CommunityLink is the membership of this small master in an access master. Its peer row is the community master
// whose messages the access master relays.
type CommunityLink struct {
	PeerID         string // master ID of the community master, the peer row of the link
	AccessMasterID string
	AccountID      string
	Cert           []byte // DER certificate of this master at the access master
	GraceUntilMs   int64
	JoinedAtMs     int64
}

// CommunityLink returns the link, or ErrNotFound if this master has not joined an access master.
func (s *sqliteStore) CommunityLink(ctx context.Context) (CommunityLink, error) {
	var l CommunityLink
	err := s.r.QueryRowContext(ctx, `SELECT peer_id, access_master_id, account_id, cert, grace_until_ms, joined_at_ms
		FROM community_link WHERE id = 1`).Scan(&l.PeerID, &l.AccessMasterID, &l.AccountID, &l.Cert,
		&l.GraceUntilMs, &l.JoinedAtMs)
	return l, notFound(err)
}

// PutCommunityLink adds the peer row and the link in one transaction, with the audit event. ErrExists if a peer has
// the master ID or the key, or if a link exists already.
func (s *sqliteStore) PutCommunityLink(ctx context.Context, p Peer, l CommunityLink, audit AuditEvent) error {
	err := s.write(ctx, func(tx *sql.Tx) error {
		if err := insertPeer(ctx, tx, p); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO community_link (id, peer_id, access_master_id, account_id, cert,
			grace_until_ms, joined_at_ms) VALUES (1, ?, ?, ?, ?, ?, ?)`, l.PeerID, l.AccessMasterID, l.AccountID, l.Cert,
			l.GraceUntilMs, l.JoinedAtMs); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, audit)
		return err
	})
	if unique(err) {
		return fmt.Errorf("community link: %w", ErrExists)
	}
	return err
}

// SetCommunityLinkCert stores the certificate of a renewal.
func (s *sqliteStore) SetCommunityLinkCert(ctx context.Context, der []byte) error {
	return updateOne(ctx, s.w, `UPDATE community_link SET cert = ? WHERE id = 1`, der)
}
