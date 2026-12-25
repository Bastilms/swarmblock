package store

import (
	"bytes"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
)

// Access master (ADR-0014). Identities arrive as keyed hashes; this file never sees an address.

var (
	// ErrBanned means the identity or OIDC subject is on the ban list and no approval was given.
	ErrBanned = errors.New("identity is banned")
	// ErrLimit means a per-account or table limit is reached.
	ErrLimit = errors.New("limit reached")
	// ErrConflict means the key changed under the caller; the caller may try again.
	ErrConflict = errors.New("conflicting update")
)

// AccessStatus of an account.
type AccessStatus string

const (
	AccessActive    AccessStatus = "active"
	AccessSuspended AccessStatus = "suspended"
	AccessRemoved   AccessStatus = "removed"
)

// AccessAccount is one account of a small setup. Hashes are nil when not set (and always after removal).
type AccessAccount struct {
	ID           string
	IdentityHash []byte
	OIDCHash     []byte
	Masked       string
	Status       AccessStatus
	Trust        float64
	CreatedAtMs  int64
	UpdatedAtMs  int64
}

// AccessStatRow is the statistics of one account as the admin API shows them.
type AccessStatRow struct {
	Accepted       int64
	Decisions      int64
	LastAcceptedMs int64
	Rejected       map[string]int64
}

// AccessKey is a key of a small master. GraceUntilMs is the end of the waiting period for new keys.
type AccessKey struct {
	KeyID        []byte
	AccountID    string
	PublicKey    []byte
	CertSerial   []byte
	RegisteredMs int64
	GraceUntilMs int64
	RevokedMs    int64
	// PrevCertSerial is the serial before the last renewal; CertRenewedMs is the time of that renewal.
	PrevCertSerial []byte
	CertRenewedMs  int64
}

// AccessBan blocks a login identity and, if known, the OIDC subject of the removed account.
// ExpiresMs 0 means without limit.
type AccessBan struct {
	IdentityHash []byte
	OIDCHash     []byte
	ExpiresMs    int64
}

// AccessEvent is one entry of the owner's event list.
type AccessEvent struct {
	AtMs      int64
	Kind      string
	ActorKind string
}

// AccessVoteRecord keeps the votes behind an issued decision until it expires (JSON as written by access).
type AccessVoteRecord struct {
	DecisionID []byte
	Target     string // counting key of the decision, indexed
	ExpiresMs  int64
	Votes      json.RawMessage
}

// DownstreamEntry is one community message for the small masters, with its cursor.
type DownstreamEntry struct {
	ID   int64
	Body json.RawMessage
}

// AccessStore is the part of Store the access master uses. Every change that is audited writes its audit
// event in the same transaction; an error rolls everything back.
type AccessStore interface {
	// CreateAccessAccount inserts an account. A banned identity or subject needs approveBanned.
	// ErrExists if the identity or subject already belongs to a live account.
	CreateAccessAccount(ctx context.Context, a AccessAccount, approveBanned bool, audit AuditEvent) error
	AccessAccount(ctx context.Context, id string) (AccessAccount, error)
	// AccessAccountByIdentity and AccessAccountByOIDC return the live (not removed) account of a hash.
	AccessAccountByIdentity(ctx context.Context, hash []byte) (AccessAccount, error)
	AccessAccountByOIDC(ctx context.Context, hash []byte) (AccessAccount, error)
	SetAccessStatus(ctx context.Context, id string, status AccessStatus, nowMs int64, audit AuditEvent) error
	SetAccessTrust(ctx context.Context, id string, trust float64) error
	// SetAccessIdentity sets the login identity of an account that has none (ErrBanned, ErrExists possible).
	SetAccessIdentity(ctx context.Context, id string, hash []byte, masked string, sealed []byte, nowMs int64, audit AuditEvent) error
	// SetAccessOIDC binds an OIDC subject to an account that has none.
	SetAccessOIDC(ctx context.Context, id string, hash []byte, nowMs int64, audit AuditEvent) error
	// SetAccessContact replaces the sealed delivery address (nil clears it).
	SetAccessContact(ctx context.Context, id string, sealed []byte) error
	// AccessContact returns the sealed delivery address of an account (nil if none).
	AccessContact(ctx context.Context, id string) ([]byte, error)

	// CreateAccessToken stores an enrollment token; ErrLimit if the account has maxOpen open ones.
	CreateAccessToken(ctx context.Context, hash []byte, accountID string, expiresMs int64, maxOpen int, nowMs int64, audit AuditEvent) error
	// AccessTokenAccount returns the account of a usable token of an active account (ErrTokenInvalid otherwise).
	AccessTokenAccount(ctx context.Context, hash []byte, nowMs int64) (string, error)
	InvalidateAccessTokens(ctx context.Context, accountID string, nowMs int64, audit AuditEvent) (int64, error)
	// RedeemAccessToken uses the token and registers key in one transaction. ErrTokenInvalid, ErrLimit (the
	// account has maxKeys live keys) or ErrExists (key already known).
	RedeemAccessToken(ctx context.Context, hash []byte, key AccessKey, nowMs int64, maxKeys int, audit AuditEvent) error
	AccessKey(ctx context.Context, keyID []byte) (AccessKey, error)
	// AccessKeyByCertSerial returns the key whose certificate has the serial (ErrNotFound if none).
	AccessKeyByCertSerial(ctx context.Context, serial []byte) (AccessKey, error)
	AccessKeyByPrevCertSerial(ctx context.Context, serial []byte, sinceMs int64) (AccessKey, error)
	AccessAccountsPage(ctx context.Context, after string, limit int) ([]AccessAccount, error)
	// RecordAccessOutcomes counts the outcomes of one batch of an account in one write.
	RecordAccessOutcomes(ctx context.Context, accountID string, outcomes map[string]int, nowMs int64) error
	AddAccessDecision(ctx context.Context, accountID string, nowMs int64) error
	AccessStatsOf(ctx context.Context, accountID string) (AccessStatRow, error)
	RenewAccessKeyCert(ctx context.Context, keyID, expected, serial []byte, nowMs, minIntervalMs int64, audit AuditEvent) error
	// RetryAccessKeyCert replaces only the current serial after a renewal whose answer was lost: presented must still
	// be the previous serial and its renewal at or after sinceMs. The previous serial and cert_renewed_ms stay.
	RetryAccessKeyCert(ctx context.Context, keyID, presented, serial []byte, sinceMs, maxRetries int64, audit AuditEvent) error
	AccessKeys(ctx context.Context, accountID string) ([]AccessKey, error)
	RevokeAccessKey(ctx context.Context, keyID []byte, nowMs int64, audit AuditEvent) error
	// RemoveAccessAccount revokes all keys, closes tokens and links, deletes events and sealed data, stores the
	// ban (if any) and marks the account removed: one transaction.
	RemoveAccessAccount(ctx context.Context, accountID string, ban *AccessBan, nowMs int64, audit AuditEvent) error

	AccessBanned(ctx context.Context, identityHash, oidcHash []byte, nowMs int64) (bool, error)
	RemoveAccessBan(ctx context.Context, identityHash []byte, audit AuditEvent) error
	PutAccessCooldown(ctx context.Context, hash []byte, nowMs, untilMs int64) error
	AccessCooldownActive(ctx context.Context, hash []byte, nowMs int64) (bool, error)

	// PutAccessLink stores a sign-in link. Evicts expired links, then the oldest of the address (perEmail) and of
	// the table (maxOpen) instead of refusing.
	PutAccessLink(ctx context.Context, tokenHash, emailHash, sealed []byte, nowMs, expiresMs int64, perEmail, maxOpen int) error
	// ConsumeAccessLink deletes a live link and returns its sealed address (ErrTokenInvalid otherwise).
	ConsumeAccessLink(ctx context.Context, tokenHash []byte, nowMs int64) ([]byte, error)
	// PruneAccessLinks, bans, cooldowns, tokens and votes past their time.
	PruneAccess(ctx context.Context, nowMs int64) (int64, error)

	// AppendAudit writes an audit event of the portal (refused sign-ins).
	AppendAudit(ctx context.Context, ev AuditEvent) (int64, error)
	AddAccessEvent(ctx context.Context, accountID, kind, actorKind string, nowMs int64) error
	AccessEvents(ctx context.Context, accountID string, limit int) ([]AccessEvent, error)

	PutAccessVotes(ctx context.Context, v AccessVoteRecord) error
	AccessVoteRecords(ctx context.Context, nowMs int64) ([]AccessVoteRecord, error)
	// AccessVoteRecordsFor returns the live records of one counting key.
	AccessVoteRecordsFor(ctx context.Context, target string, nowMs int64) ([]AccessVoteRecord, error)
	DeleteAccessVotes(ctx context.Context, decisionID []byte) error

	// AppendDownstream queues a community message for the small masters; Downstream reads after a cursor.
	AppendDownstream(ctx context.Context, body json.RawMessage, nowMs int64) (int64, error)
	Downstream(ctx context.Context, after int64, limit int) ([]DownstreamEntry, error)
}

const (
	accessEventsKept = 50
	accessMaxPage    = 1000
)

const accountCols = `account_id, identity_hash, oidc_hash, identity_masked, status, trust, created_at_ms, updated_at_ms`

func scanAccessAccount(sc rowScanner) (AccessAccount, error) {
	var a AccessAccount
	var status string
	err := sc.Scan(&a.ID, &a.IdentityHash, &a.OIDCHash, &a.Masked, &status, &a.Trust, &a.CreatedAtMs, &a.UpdatedAtMs)
	a.Status = AccessStatus(status)
	return a, notFound(err)
}

func (s *sqlStore) CreateAccessAccount(ctx context.Context, a AccessAccount, approveBanned bool, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if !approveBanned {
			banned, err := accessBanned(ctx, tx, a.IdentityHash, a.OIDCHash, a.CreatedAtMs)
			if err != nil {
				return err
			}
			if banned {
				return ErrBanned
			}
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO access_accounts (`+accountCols+`)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, a.ID, nullBlob(a.IdentityHash), nullBlob(a.OIDCHash), a.Masked,
			string(a.Status), a.Trust, a.CreatedAtMs, a.CreatedAtMs)
		if err != nil {
			if unique(err) {
				return ErrExists
			}
			return err
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

// nullBlob maps an empty hash to NULL, so that UNIQUE applies only to set hashes.
func nullBlob(b []byte) any {
	if len(b) == 0 {
		return nil
	}
	return b
}

func (s *sqlStore) AccessAccount(ctx context.Context, id string) (AccessAccount, error) {
	return scanAccessAccount(s.rq().QueryRowContext(ctx, `SELECT `+accountCols+` FROM access_accounts WHERE account_id = ?`, id))
}

func (s *sqlStore) AccessAccountByIdentity(ctx context.Context, hash []byte) (AccessAccount, error) {
	return scanAccessAccount(s.rq().QueryRowContext(ctx, `SELECT `+accountCols+` FROM access_accounts
		WHERE identity_hash = ? AND status <> 'removed'`, hash))
}

func (s *sqlStore) AccessAccountByOIDC(ctx context.Context, hash []byte) (AccessAccount, error) {
	return scanAccessAccount(s.rq().QueryRowContext(ctx, `SELECT `+accountCols+` FROM access_accounts
		WHERE oidc_hash = ? AND status <> 'removed'`, hash))
}

func (s *sqlStore) SetAccessStatus(ctx context.Context, id string, status AccessStatus, nowMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE access_accounts SET status = ?, updated_at_ms = ?
			WHERE account_id = ? AND status <> 'removed'`, string(status), nowMs, id); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) SetAccessTrust(ctx context.Context, id string, trust float64) error {
	return updateOne(ctx, s.wq(), `UPDATE access_accounts SET trust = ? WHERE account_id = ?`, trust, id)
}

func (s *sqlStore) SetAccessIdentity(ctx context.Context, id string, hash []byte, masked string, sealed []byte, nowMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		banned, err := accessBanned(ctx, tx, hash, nil, nowMs)
		if err != nil {
			return err
		}
		if banned {
			return ErrBanned
		}
		err = updateOne(ctx, tx, `UPDATE access_accounts SET identity_hash = ?, identity_masked = ?, contact_sealed = ?,
			updated_at_ms = ? WHERE account_id = ? AND identity_hash IS NULL AND status <> 'removed'`,
			hash, masked, sealed, nowMs, id)
		if unique(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) SetAccessOIDC(ctx context.Context, id string, hash []byte, nowMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		err := updateOne(ctx, tx, `UPDATE access_accounts SET oidc_hash = ?, updated_at_ms = ?
			WHERE account_id = ? AND oidc_hash IS NULL AND status <> 'removed'`, hash, nowMs, id)
		if unique(err) {
			return ErrExists
		}
		if err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) AccessContact(ctx context.Context, id string) ([]byte, error) {
	var sealed []byte
	err := s.rq().QueryRowContext(ctx, `SELECT contact_sealed FROM access_accounts WHERE account_id = ?`, id).Scan(&sealed)
	return sealed, notFound(err)
}

func (s *sqlStore) SetAccessContact(ctx context.Context, id string, sealed []byte) error {
	return updateOne(ctx, s.wq(), `UPDATE access_accounts SET contact_sealed = ? WHERE account_id = ?`, nullBlob(sealed), id)
}

func (s *sqlStore) CreateAccessToken(ctx context.Context, hash []byte, accountID string, expiresMs int64, maxOpen int, nowMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		var open int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_tokens
			WHERE account_id = ? AND used = 0 AND expires_at_ms > ?`, accountID, nowMs).Scan(&open); err != nil {
			return err
		}
		if open >= maxOpen {
			return ErrLimit
		}
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_tokens (token_hash, account_id, expires_at_ms, created_at_ms)
			VALUES (?, ?, ?, ?)`, hash, accountID, expiresMs, nowMs); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) AccessTokenAccount(ctx context.Context, hash []byte, nowMs int64) (string, error) {
	var id string
	err := s.rq().QueryRowContext(ctx, `SELECT t.account_id FROM access_tokens t
		JOIN access_accounts a ON a.account_id = t.account_id
		WHERE t.token_hash = ? AND t.used = 0 AND t.expires_at_ms > ? AND a.status = 'active'`, hash, nowMs).Scan(&id)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrTokenInvalid
	}
	return id, err
}

func (s *sqlStore) InvalidateAccessTokens(ctx context.Context, accountID string, nowMs int64, ev AuditEvent) (int64, error) {
	var n int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE access_tokens SET used = 1 WHERE account_id = ? AND used = 0`, accountID)
		if err != nil {
			return err
		}
		if n, err = res.RowsAffected(); err != nil {
			return err
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
	return n, err
}

func (s *sqlStore) RedeemAccessToken(ctx context.Context, hash []byte, key AccessKey, nowMs int64, maxKeys int, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE access_tokens SET used = 1
			WHERE token_hash = ? AND used = 0 AND expires_at_ms > ? AND account_id = ?`,
			hash, nowMs, key.AccountID); errors.Is(err, ErrNotFound) {
			return ErrTokenInvalid
		} else if err != nil {
			return err
		}
		var live int
		if err := tx.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_keys
			WHERE account_id = ? AND revoked_at_ms = 0 AND key_id <> ?`, key.AccountID, key.KeyID).Scan(&live); err != nil {
			return err
		}
		if live >= maxKeys {
			return ErrLimit
		}
		// A key that re-joins with a token of its own account gets the new certificate; grace stays.
		res, err := tx.ExecContext(ctx, `INSERT INTO access_keys (key_id, account_id, public_key, cert_serial,
			registered_at_ms, grace_until_ms, cert_renewed_ms) VALUES (?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT (key_id) DO UPDATE SET cert_serial = excluded.cert_serial, prev_cert_serial = NULL,
			cert_renewed_ms = excluded.cert_renewed_ms
			WHERE access_keys.account_id = excluded.account_id AND access_keys.revoked_at_ms = 0`,
			key.KeyID, key.AccountID, key.PublicKey, key.CertSerial, key.RegisteredMs, key.GraceUntilMs, key.RegisteredMs)
		if err != nil {
			return err
		}
		if n, err := res.RowsAffected(); err != nil {
			return err
		} else if n == 0 {
			return ErrExists
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

const keyCols = `key_id, account_id, public_key, cert_serial, registered_at_ms, grace_until_ms, revoked_at_ms,
	prev_cert_serial, cert_renewed_ms`

func scanAccessKey(sc rowScanner) (AccessKey, error) {
	var k AccessKey
	err := sc.Scan(&k.KeyID, &k.AccountID, &k.PublicKey, &k.CertSerial, &k.RegisteredMs, &k.GraceUntilMs, &k.RevokedMs,
		&k.PrevCertSerial, &k.CertRenewedMs)
	return k, notFound(err)
}

func (s *sqlStore) AccessKey(ctx context.Context, keyID []byte) (AccessKey, error) {
	return scanAccessKey(s.rq().QueryRowContext(ctx, `SELECT `+keyCols+` FROM access_keys WHERE key_id = ?`, keyID))
}

func (s *sqlStore) AccessKeyByCertSerial(ctx context.Context, serial []byte) (AccessKey, error) {
	return scanAccessKey(s.rq().QueryRowContext(ctx, `SELECT `+keyCols+` FROM access_keys WHERE cert_serial = ?`, serial))
}

// AccessKeyByPrevCertSerial returns the key whose serial before its last renewal is serial, if that renewal
// happened at or after sinceMs.
func (s *sqlStore) AccessKeyByPrevCertSerial(ctx context.Context, serial []byte, sinceMs int64) (AccessKey, error) {
	return scanAccessKey(s.rq().QueryRowContext(ctx, `SELECT `+keyCols+` FROM access_keys
		WHERE prev_cert_serial = ? AND cert_renewed_ms >= ?`, serial, sinceMs))
}

// RenewAccessKeyCert makes serial the certificate of the key if expected still is one, the key is not revoked
// and the last renewal is at least minIntervalMs ago. The former serial stays the previous one. ErrConflict
// if the certificate changed or the key is revoked, ErrLimit if the interval is not over.
func (s *sqlStore) RenewAccessKeyCert(ctx context.Context, keyID, expected, serial []byte, nowMs, minIntervalMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE access_keys SET prev_cert_serial = cert_serial, cert_serial = ?,
			cert_renewed_ms = ?, prev_retries = 0 WHERE key_id = ? AND cert_serial = ? AND revoked_at_ms = 0 AND ? - cert_renewed_ms >= ?`,
			serial, nowMs, keyID, expected, nowMs, minIntervalMs)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			k, err := scanAccessKey(tx.QueryRowContext(ctx, `SELECT `+keyCols+` FROM access_keys WHERE key_id = ?`, keyID))
			switch {
			case errors.Is(err, ErrNotFound), k.RevokedMs != 0, !bytes.Equal(k.CertSerial, expected):
				return ErrConflict
			case err != nil:
				return err
			}
			return ErrLimit
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

// RetryAccessKeyCert is RenewAccessKeyCert for a retry with the previous serial. Only the current serial changes;
// the previous serial and its renewal time stay, so retries never extend the grace. ErrLimit once maxRetries
// retries since the last renewal are used, ErrConflict if presented is no longer a previous serial in its grace.
func (s *sqlStore) RetryAccessKeyCert(ctx context.Context, keyID, presented, serial []byte, sinceMs, maxRetries int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		res, err := tx.ExecContext(ctx, `UPDATE access_keys SET cert_serial = ?, prev_retries = prev_retries + 1
			WHERE key_id = ? AND prev_cert_serial = ? AND cert_renewed_ms >= ? AND revoked_at_ms = 0 AND prev_retries < ?`,
			serial, keyID, presented, sinceMs, maxRetries)
		if err != nil {
			return err
		}
		n, err := res.RowsAffected()
		if err != nil {
			return err
		}
		if n == 0 {
			k, err := scanAccessKey(tx.QueryRowContext(ctx, `SELECT `+keyCols+` FROM access_keys WHERE key_id = ?`, keyID))
			switch {
			case errors.Is(err, ErrNotFound), k.RevokedMs != 0, !bytes.Equal(k.PrevCertSerial, presented), k.CertRenewedMs < sinceMs:
				return ErrConflict
			case err != nil:
				return err
			}
			return ErrLimit
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) AccessKeys(ctx context.Context, accountID string) ([]AccessKey, error) {
	rows, err := s.rq().QueryContext(ctx, `SELECT `+keyCols+` FROM access_keys WHERE account_id = ? ORDER BY registered_at_ms`, accountID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessKey
	for rows.Next() {
		k, err := scanAccessKey(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (s *sqlStore) RevokeAccessKey(ctx context.Context, keyID []byte, nowMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `UPDATE access_keys SET revoked_at_ms = ? WHERE key_id = ? AND revoked_at_ms = 0`,
			nowMs, keyID); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) RemoveAccessAccount(ctx context.Context, accountID string, ban *AccessBan, nowMs int64, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		a, err := scanAccessAccount(tx.QueryRowContext(ctx, `SELECT `+accountCols+` FROM access_accounts WHERE account_id = ?`, accountID))
		if err != nil {
			return err
		}
		if a.Status == AccessRemoved {
			return ErrInvalid
		}
		if ban != nil {
			if _, err := tx.ExecContext(ctx, `INSERT INTO access_bans (identity_hash, created_at_ms, expires_at_ms)
				VALUES (?, ?, ?) ON CONFLICT (identity_hash) DO UPDATE SET
				created_at_ms = excluded.created_at_ms, expires_at_ms = excluded.expires_at_ms`,
				ban.IdentityHash, nowMs, ban.ExpiresMs); err != nil {
				return err
			}
			if ban.OIDCHash != nil {
				if _, err := tx.ExecContext(ctx, `INSERT INTO access_ban_subjects (identity_hash, oidc_hash)
					VALUES (?, ?) ON CONFLICT DO NOTHING`, ban.IdentityHash, ban.OIDCHash); err != nil {
					return err
				}
			}
		}
		stmts := []struct {
			q    string
			args []any
		}{
			{`UPDATE access_keys SET revoked_at_ms = ? WHERE account_id = ? AND revoked_at_ms = 0`, []any{nowMs, accountID}},
			{`UPDATE access_tokens SET used = 1 WHERE account_id = ? AND used = 0`, []any{accountID}},
			{`DELETE FROM access_links WHERE email_hash = ?`, []any{a.IdentityHash}},
			{`DELETE FROM access_events WHERE account_id = ?`, []any{accountID}},
			{`UPDATE access_accounts SET status = 'removed', identity_hash = NULL, oidc_hash = NULL,
				identity_masked = '', contact_sealed = NULL, updated_at_ms = ? WHERE account_id = ?`, []any{nowMs, accountID}},
		}
		for _, st := range stmts {
			if _, err := tx.ExecContext(ctx, st.q, st.args...); err != nil {
				return fmt.Errorf("remove access account: %w", err)
			}
		}
		_, err = appendAudit(ctx, tx, ev)
		return err
	})
}

// accessBanned checks identity and OIDC subject of a ban; nil hashes match nothing.
func accessBanned(ctx context.Context, q querier, identity, oidc []byte, nowMs int64) (bool, error) {
	var n int
	err := q.QueryRowContext(ctx, `SELECT COUNT(*) FROM access_bans b
		WHERE (b.identity_hash = ?1 OR b.identity_hash IN
			(SELECT identity_hash FROM access_ban_subjects WHERE oidc_hash = ?2))
		AND (b.expires_at_ms = 0 OR b.expires_at_ms > ?3)`, nullBlob(identity), nullBlob(oidc), nowMs).Scan(&n)
	return n > 0, err
}

func (s *sqlStore) AccessBanned(ctx context.Context, identityHash, oidcHash []byte, nowMs int64) (bool, error) {
	return accessBanned(ctx, s.rq(), identityHash, oidcHash, nowMs)
}

func (s *sqlStore) RemoveAccessBan(ctx context.Context, identityHash []byte, ev AuditEvent) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if err := updateOne(ctx, tx, `DELETE FROM access_bans WHERE identity_hash = ?`, identityHash); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM access_ban_subjects WHERE identity_hash = ?`, identityHash); err != nil {
			return err
		}
		_, err := appendAudit(ctx, tx, ev)
		return err
	})
}

func (s *sqlStore) PutAccessCooldown(ctx context.Context, hash []byte, nowMs, untilMs int64) error {
	_, err := s.exec(ctx, `INSERT INTO access_cooldowns (identity_hash, created_at_ms, until_ms) VALUES (?, ?, ?)
		ON CONFLICT (identity_hash) DO UPDATE SET created_at_ms = excluded.created_at_ms, until_ms = excluded.until_ms`,
		hash, nowMs, untilMs)
	return err
}

func (s *sqlStore) AccessCooldownActive(ctx context.Context, hash []byte, nowMs int64) (bool, error) {
	var n int
	err := s.rq().QueryRowContext(ctx, `SELECT COUNT(*) FROM access_cooldowns WHERE identity_hash = ? AND until_ms > ?`,
		hash, nowMs).Scan(&n)
	return n > 0, err
}

func (s *sqlStore) PutAccessLink(ctx context.Context, tokenHash, emailHash, sealed []byte, nowMs, expiresMs int64, perEmail, maxOpen int) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `DELETE FROM access_links WHERE expires_at_ms <= ?`, nowMs); err != nil {
			return err
		}
		// Keep room for the new link: the oldest links of the address, then of the table, give way.
		if _, err := tx.ExecContext(ctx, `DELETE FROM access_links WHERE token_hash IN (
			SELECT token_hash FROM access_links WHERE email_hash = ? ORDER BY created_at_ms LIMIT
			max(0, (SELECT COUNT(*) FROM access_links WHERE email_hash = ?) - ? + 1))`,
			emailHash, emailHash, perEmail); err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, `DELETE FROM access_links WHERE token_hash IN (
			SELECT token_hash FROM access_links ORDER BY created_at_ms LIMIT
			max(0, (SELECT COUNT(*) FROM access_links) - ? + 1))`, maxOpen); err != nil {
			return err
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO access_links (token_hash, email_hash, email_sealed, created_at_ms,
			expires_at_ms) VALUES (?, ?, ?, ?, ?)`, tokenHash, emailHash, sealed, nowMs, expiresMs)
		if unique(err) {
			return ErrExists
		}
		return err
	})
}

func (s *sqlStore) ConsumeAccessLink(ctx context.Context, tokenHash []byte, nowMs int64) ([]byte, error) {
	var sealed []byte
	err := s.write(ctx, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT email_sealed FROM access_links WHERE token_hash = ? AND expires_at_ms > ?`,
			tokenHash, nowMs).Scan(&sealed)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrTokenInvalid
		}
		if err != nil {
			return err
		}
		_, err = tx.ExecContext(ctx, `DELETE FROM access_links WHERE token_hash = ?`, tokenHash)
		return err
	})
	return sealed, err
}

func (s *sqlStore) PruneAccess(ctx context.Context, nowMs int64) (int64, error) {
	var total int64
	for _, q := range []string{
		`DELETE FROM access_links WHERE expires_at_ms <= ?1`,
		`DELETE FROM access_cooldowns WHERE until_ms <= ?1`,
		`DELETE FROM access_ban_subjects WHERE identity_hash IN
			(SELECT identity_hash FROM access_bans WHERE expires_at_ms > 0 AND expires_at_ms <= ?1)`,
		`DELETE FROM access_bans WHERE expires_at_ms > 0 AND expires_at_ms <= ?1`,
		`DELETE FROM access_tokens WHERE expires_at_ms <= ?1`,
		`DELETE FROM access_votes WHERE expires_at_ms <= ?1`,
	} {
		n, err := execCount(ctx, s.wq(), q, nowMs)
		if err != nil {
			return total, err
		}
		total += n
	}
	return total, nil
}

func (s *sqlStore) AddAccessEvent(ctx context.Context, accountID, kind, actorKind string, nowMs int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, `INSERT INTO access_events (account_id, at_ms, kind, actor_kind) VALUES (?, ?, ?, ?)`,
			accountID, nowMs, kind, actorKind); err != nil {
			return err
		}
		// Keep the newest events of the account only.
		_, err := tx.ExecContext(ctx, `DELETE FROM access_events WHERE account_id = ? AND id <= (
			SELECT id FROM access_events WHERE account_id = ? ORDER BY id DESC LIMIT 1 OFFSET ?)`,
			accountID, accountID, accessEventsKept-1)
		return err
	})
}

func (s *sqlStore) AccessEvents(ctx context.Context, accountID string, limit int) ([]AccessEvent, error) {
	if limit < 1 || limit > accessEventsKept {
		limit = accessEventsKept
	}
	rows, err := s.rq().QueryContext(ctx, `SELECT at_ms, kind, actor_kind FROM access_events
		WHERE account_id = ? ORDER BY id DESC LIMIT ?`, accountID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessEvent
	for rows.Next() {
		var e AccessEvent
		if err := rows.Scan(&e.AtMs, &e.Kind, &e.ActorKind); err != nil {
			return nil, err
		}
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *sqlStore) PutAccessVotes(ctx context.Context, v AccessVoteRecord) error {
	_, err := s.exec(ctx, `INSERT INTO access_votes (decision_id, target, expires_at_ms, votes) VALUES (?, ?, ?, ?)
		ON CONFLICT (decision_id) DO UPDATE SET target = excluded.target, expires_at_ms = excluded.expires_at_ms,
		votes = excluded.votes`,
		v.DecisionID, v.Target, v.ExpiresMs, string(v.Votes))
	return err
}

func (s *sqlStore) AccessVoteRecords(ctx context.Context, nowMs int64) ([]AccessVoteRecord, error) {
	return s.accessVotes(ctx, `SELECT decision_id, target, expires_at_ms, votes FROM access_votes WHERE expires_at_ms > ?`, nowMs)
}

func (s *sqlStore) AccessVoteRecordsFor(ctx context.Context, target string, nowMs int64) ([]AccessVoteRecord, error) {
	return s.accessVotes(ctx, `SELECT decision_id, target, expires_at_ms, votes FROM access_votes WHERE target = ? AND expires_at_ms > ?`,
		target, nowMs)
}

func (s *sqlStore) accessVotes(ctx context.Context, query string, args ...any) ([]AccessVoteRecord, error) {
	rows, err := s.rq().QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessVoteRecord
	for rows.Next() {
		var v AccessVoteRecord
		var votes string
		if err := rows.Scan(&v.DecisionID, &v.Target, &v.ExpiresMs, &votes); err != nil {
			return nil, err
		}
		v.Votes = json.RawMessage(votes)
		out = append(out, v)
	}
	return out, rows.Err()
}

func (s *sqlStore) DeleteAccessVotes(ctx context.Context, decisionID []byte) error {
	_, err := s.exec(ctx, `DELETE FROM access_votes WHERE decision_id = ?`, decisionID)
	return err
}

func (s *sqlStore) AppendDownstream(ctx context.Context, body json.RawMessage, nowMs int64) (int64, error) {
	var id int64
	err := s.write(ctx, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `INSERT INTO access_downstream (body, created_at_ms) VALUES (?, ?) RETURNING id`,
			string(body), nowMs)
		if err != nil {
			return err
		}
		defer rows.Close()
		if !rows.Next() {
			return rows.Err()
		}
		return rows.Scan(&id)
	})
	return id, err
}

func (s *sqlStore) Downstream(ctx context.Context, after int64, limit int) ([]DownstreamEntry, error) {
	if limit < 1 || limit > accessMaxPage {
		limit = accessMaxPage
	}
	rows, err := s.rq().QueryContext(ctx, `SELECT id, body FROM access_downstream WHERE id > ? ORDER BY id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []DownstreamEntry
	for rows.Next() {
		var e DownstreamEntry
		var body string
		if err := rows.Scan(&e.ID, &body); err != nil {
			return nil, err
		}
		e.Body = json.RawMessage(body)
		out = append(out, e)
	}
	return out, rows.Err()
}

// AccessAccountsPage returns up to limit accounts after the ID after, in ID order (all states).
func (s *sqlStore) AccessAccountsPage(ctx context.Context, after string, limit int) ([]AccessAccount, error) {
	rows, err := s.rq().QueryContext(ctx, `SELECT `+accountCols+` FROM access_accounts WHERE account_id > ?
		ORDER BY account_id LIMIT ?`, after, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []AccessAccount
	for rows.Next() {
		a, err := scanAccessAccount(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, a)
	}
	return out, rows.Err()
}

// RecordAccessOutcomes counts the outcomes of one batch of an account in a single transaction: accepted messages
// set the last acceptance time, others are counted under their reason.
func (s *sqlStore) RecordAccessOutcomes(ctx context.Context, accountID string, outcomes map[string]int, nowMs int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		accepted := 0
		for outcome, n := range outcomes {
			switch outcome {
			case "applied", "pending", "covered":
				accepted += n
			default:
				if _, err := tx.ExecContext(ctx, `INSERT INTO access_stat_rejects (account_id, reason, count) VALUES (?, ?, ?)
					ON CONFLICT (account_id, reason) DO UPDATE SET count = access_stat_rejects.count + excluded.count`, accountID, outcome, n); err != nil {
					return err
				}
			}
		}
		if accepted == 0 {
			return nil
		}
		_, err := tx.ExecContext(ctx, `INSERT INTO access_stats (account_id, accepted, last_accepted_ms) VALUES (?, ?, ?)
			ON CONFLICT (account_id) DO UPDATE SET accepted = access_stats.accepted + excluded.accepted, last_accepted_ms = excluded.last_accepted_ms`,
			accountID, accepted, nowMs)
		return err
	})
}

// AddAccessDecision counts one decision that an account's contributions took part in.
func (s *sqlStore) AddAccessDecision(ctx context.Context, accountID string, nowMs int64) error {
	return s.write(ctx, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO access_stats (account_id, decisions, last_accepted_ms) VALUES (?, 1, 0)
			ON CONFLICT (account_id) DO UPDATE SET decisions = access_stats.decisions + 1`, accountID)
		return err
	})
}

// AccessStatsOf returns the statistics of an account; zero values if none were recorded.
func (s *sqlStore) AccessStatsOf(ctx context.Context, accountID string) (AccessStatRow, error) {
	st := AccessStatRow{Rejected: map[string]int64{}}
	err := s.rq().QueryRowContext(ctx, `SELECT accepted, decisions, last_accepted_ms FROM access_stats WHERE account_id = ?`,
		accountID).Scan(&st.Accepted, &st.Decisions, &st.LastAcceptedMs)
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return st, err
	}
	rows, err := s.rq().QueryContext(ctx, `SELECT reason, count FROM access_stat_rejects WHERE account_id = ?`, accountID)
	if err != nil {
		return st, err
	}
	defer rows.Close()
	for rows.Next() {
		var reason string
		var n int64
		if err := rows.Scan(&reason, &n); err != nil {
			return st, err
		}
		st.Rejected[reason] = n
	}
	return st, rows.Err()
}
