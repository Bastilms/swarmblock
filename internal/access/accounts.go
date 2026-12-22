package access

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Errors of the account operations. Store errors (ErrNotFound, ErrExists, ErrBanned, ErrLimit,
// ErrTokenInvalid) pass through unchanged.
var (
	ErrState  = errors.New("invalid state for this change")
	ErrInput  = errors.New("invalid input")
	ErrDenied = errors.New("denied")
)

// Member is a key of an account that may speak for it: the account is active, the key is not revoked.
type Member struct {
	Account store.AccessAccount
	Key     store.AccessKey
	// Graced is true during the waiting period of a new key; its votes carry at most GraceWeight.
	Graced bool
}

// Detail is the admin and owner view of an account.
type Detail struct {
	Account store.AccessAccount
	Keys    []store.AccessKey
	Events  []store.AccessEvent
}

// CreateAccount creates an account. login may be empty; the identity can be set later (SetIdentity). A
// banned identity needs approveBanned.
func (s *Service) CreateAccount(ctx context.Context, actor Actor, login string, approveBanned bool) (store.AccessAccount, error) {
	id, err := newID(8)
	if err != nil {
		return store.AccessAccount{}, err
	}
	a := store.AccessAccount{
		ID: "a-" + id, Status: store.AccessActive, Trust: s.cfg.InitialTrust,
		CreatedAtMs: s.nowMs(), UpdatedAtMs: s.nowMs(),
	}
	var delivery []byte
	if login != "" {
		p, ok := ParseEmail(login, s.cfg.Rules)
		if !ok {
			return a, ErrInput
		}
		a.IdentityHash = s.keys.IdentityHash(p.Canonical)
		a.Masked = Mask(p.Canonical)
		if delivery, err = s.keys.Seal([]byte(p.Delivery), "contact"); err != nil {
			return a, err
		}
	}
	ev := s.auditBy(actor, "access.account_created", a.ID, map[string]any{
		"identity": a.Masked, "ban_override": approveBanned,
	})
	if err := s.st.CreateAccessAccount(ctx, a, approveBanned, ev); err != nil {
		return a, err
	}
	if delivery != nil {
		if err := s.st.SetAccessContact(ctx, a.ID, delivery); err != nil {
			return a, err
		}
	}
	return s.st.AccessAccount(ctx, a.ID)
}

// IssueToken issues a one-time enrollment token for an active account. The text is returned once.
func (s *Service) IssueToken(ctx context.Context, actor Actor, accountID string) (string, time.Time, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return "", time.Time{}, err
	}
	if a.Status != store.AccessActive {
		return "", time.Time{}, ErrState
	}
	secret, err := randomBytes(32)
	if err != nil {
		return "", time.Time{}, err
	}
	ca := pki.Fingerprint(s.id.CA.DER())
	tok := Token{
		Version: tokenVersion, Secret: secret, CAFinger: ca[:], AccessKeyID: s.id.Signing.KeyID(),
		CommunityKey: s.id.Community.Key.KeyID(), Endpoint: s.cfg.Endpoint,
	}
	hash := tokenHash(secret)
	expires := s.now().Add(s.cfg.TokenTTL)
	ev := s.auditBy(actor, "access.token_issued", accountID, map[string]any{
		"expires_at_ms": expires.UnixMilli(), "token_ref": hashOf(hash),
	})
	if err := s.st.CreateAccessToken(ctx, hash, accountID, expires.UnixMilli(), s.cfg.MaxOpenTokens, s.nowMs(), ev); err != nil {
		return "", time.Time{}, err
	}
	s.event(ctx, accountID, "token_issued", actor)
	return tok.Encode(), expires, nil
}

// InvalidateTokens makes all open tokens of an account unusable and returns their number.
func (s *Service) InvalidateTokens(ctx context.Context, actor Actor, accountID string) (int64, error) {
	if _, err := s.st.AccessAccount(ctx, accountID); err != nil {
		return 0, err
	}
	n, err := s.st.InvalidateAccessTokens(ctx, accountID, s.nowMs(),
		s.auditBy(actor, "access.tokens_invalidated", accountID, nil))
	if err != nil {
		return 0, err
	}
	s.event(ctx, accountID, "tokens_invalidated", actor)
	return n, nil
}

// Suspend ends the connections of an account and withdraws its votes. Its portal sessions end too.
func (s *Service) Suspend(ctx context.Context, actor Actor, accountID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return err
	}
	if a.Status != store.AccessActive {
		return ErrState
	}
	if err := s.st.SetAccessStatus(ctx, accountID, store.AccessSuspended, s.nowMs(),
		s.auditBy(actor, "access.account_suspended", accountID, nil)); err != nil {
		return err
	}
	return s.bar(ctx, accountID, "account_suspended")
}

// Resume reactivates a suspended account; its votes count again.
func (s *Service) Resume(ctx context.Context, actor Actor, accountID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return err
	}
	if a.Status != store.AccessSuspended {
		return ErrState
	}
	if err := s.st.SetAccessStatus(ctx, accountID, store.AccessActive, s.nowMs(),
		s.auditBy(actor, "access.account_resumed", accountID, nil)); err != nil {
		return err
	}
	delete(s.barred, accountID)
	return nil
}

// RevokeKey revokes one key. An account without a live key loses its votes until it has one again.
func (s *Service) RevokeKey(ctx context.Context, actor Actor, accountID string, keyID []byte) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	k, err := s.st.AccessKey(ctx, keyID)
	if err != nil {
		return err
	}
	if k.AccountID != accountID {
		return store.ErrNotFound
	}
	if k.RevokedMs != 0 {
		return ErrState
	}
	if err := s.st.RevokeAccessKey(ctx, keyID, s.nowMs(), s.auditBy(actor, "access.key_revoked", accountID,
		map[string]any{"key_id": hex.EncodeToString(keyID)})); err != nil {
		return err
	}
	keys, err := s.st.AccessKeys(ctx, accountID)
	if err != nil {
		return err
	}
	live := false
	for _, x := range keys {
		live = live || x.RevokedMs == 0
	}
	if !live {
		// bar ends the sessions of the account
		if err := s.bar(ctx, accountID, "account_without_key"); err != nil {
			return err
		}
	} else if actor.Kind == "admin" {
		s.end(accountID) // the owner signs in again and sees the notice; the owner's own revocation keeps it
	}
	s.event(ctx, accountID, "key_revoked", actor)
	return nil
}

// Remove removes an account: its keys are revoked, tokens and sealed data go, and with ban its identity is
// blocked (the retention of the ban is configured).
func (s *Service) Remove(ctx context.Context, actor Actor, accountID string, ban bool) error {
	return s.RemoveWithIdentity(ctx, actor, accountID, "", ban)
}

// RemoveWithIdentity is Remove for an account whose identity is not stored (its hash is nil): the ban then needs
// the login identity, given by the administrator. A stored identity is never replaced by a given one.
func (s *Service) RemoveWithIdentity(ctx context.Context, actor Actor, accountID, login string, ban bool) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return err
	}
	if a.Status == store.AccessRemoved {
		return ErrState
	}
	var b *store.AccessBan
	if ban {
		hash := a.IdentityHash
		if login != "" {
			p, ok := ParseEmail(login, s.cfg.Rules)
			if !ok {
				return ErrInput
			}
			given := s.keys.IdentityHash(p.Canonical)
			if hash != nil && !bytes.Equal(hash, given) {
				return ErrInput
			}
			hash = given
		}
		if hash == nil {
			return ErrInput
		}
		b = &store.AccessBan{IdentityHash: hash, OIDCHash: a.OIDCHash, ExpiresMs: s.banExpiry()}
	}
	ev := s.auditBy(actor, "access.account_removed", accountID, map[string]any{
		"ban": ban, "identity_ref": hashOf(a.IdentityHash),
	})
	return s.remove(ctx, a, b, actor, ev)
}

// SelfDelete is the owner's removal. A cooldown keeps the identity from registering again for a while.
func (s *Service) SelfDelete(ctx context.Context, accountID string) error {
	s.lock.Lock()
	defer s.lock.Unlock()
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return err
	}
	switch a.Status {
	case store.AccessRemoved:
		return ErrState
	case store.AccessSuspended:
		return ErrState
	}
	actor := Actor{Name: "owner:" + accountID, Kind: "owner"}
	now := s.now()
	until := now.Add(s.cfg.ReregisterCooldown)
	ev := s.auditBy(actor, "access.account_self_deleted", accountID, map[string]any{
		"cooldown_until_ms": until.UnixMilli(), "identity_ref": hashOf(a.IdentityHash),
	})
	if s.cfg.ReregisterCooldown > 0 {
		for _, h := range [][]byte{a.IdentityHash, a.OIDCHash} {
			if h != nil {
				if err := s.st.PutAccessCooldown(ctx, h, now.UnixMilli(), until.UnixMilli()); err != nil {
					return err
				}
			}
		}
	}
	return s.remove(ctx, a, nil, actor, ev)
}

// SetIdentity gives an account without login identity one. A banned identity needs a new account.
func (s *Service) SetIdentity(ctx context.Context, actor Actor, accountID, login string) (store.AccessAccount, error) {
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return a, err
	}
	if a.Status == store.AccessRemoved || a.IdentityHash != nil {
		return a, ErrState
	}
	p, ok := ParseEmail(login, s.cfg.Rules)
	if !ok {
		return a, ErrInput
	}
	sealed, err := s.keys.Seal([]byte(p.Delivery), "contact")
	if err != nil {
		return a, err
	}
	ev := s.auditBy(actor, "access.identity_set", accountID, map[string]any{"identity": Mask(p.Canonical)})
	if err := s.st.SetAccessIdentity(ctx, accountID, s.keys.IdentityHash(p.Canonical), Mask(p.Canonical), sealed, s.nowMs(), ev); err != nil {
		return a, err
	}
	return s.st.AccessAccount(ctx, accountID)
}

// Unban lifts the ban of a login identity; only the hash prefix goes into the audit log.
func (s *Service) Unban(ctx context.Context, actor Actor, login string) error {
	p, ok := ParseEmail(login, s.cfg.Rules)
	if !ok {
		return ErrInput
	}
	h := s.keys.IdentityHash(p.Canonical)
	return s.st.RemoveAccessBan(ctx, h, s.auditBy(actor, "access.ban_removed", "ban:"+hashOf(h),
		map[string]any{"identity_ref": hashOf(h)}))
}

// Detail returns the account with its keys and the latest owner events.
func (s *Service) Detail(ctx context.Context, accountID string) (Detail, error) {
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		return Detail{}, err
	}
	keys, err := s.st.AccessKeys(ctx, accountID)
	if err != nil {
		return Detail{}, err
	}
	events, err := s.st.AccessEvents(ctx, accountID, 20)
	if err != nil {
		return Detail{}, err
	}
	return Detail{Account: a, Keys: keys, Events: events}, nil
}

// OIDCHash is the keyed hash of a provider subject, for OIDC accounts.
func (s *Service) OIDCHash(issuer, sub string) []byte { return s.keys.OIDCHash(issuer, sub) }

// IdentityHash is the keyed hash of a canonical login identity.
func (s *Service) IdentityHash(canonical string) []byte { return s.keys.IdentityHash(canonical) }

// Rules returns the canonicalisation rules of the portal and admin API.
func (s *Service) Rules() Rules { return s.cfg.Rules }

// BindOIDC binds an OIDC subject to an account that has none.
func (s *Service) BindOIDC(ctx context.Context, actor Actor, accountID string, oidcHash []byte) error {
	err := s.st.SetAccessOIDC(ctx, accountID, oidcHash, s.nowMs(), s.auditBy(actor, "access.oidc_bound", accountID, nil))
	if err != nil {
		return err
	}
	s.event(ctx, accountID, "oidc_bound", actor)
	return nil
}

// Authorize returns the member of a key of accountID, for the data path. The key must belong to the account,
// must not be revoked, and the account must be active and not barred.
func (s *Service) Authorize(ctx context.Context, accountID string, keyID []byte) (Member, error) {
	s.lock.Lock()
	defer s.lock.Unlock()
	k, err := s.st.AccessKey(ctx, keyID)
	if errors.Is(err, store.ErrNotFound) {
		return Member{}, ErrDenied
	}
	if err != nil {
		return Member{}, err
	}
	if k.AccountID != accountID || k.RevokedMs != 0 {
		return Member{}, ErrDenied
	}
	a, err := s.st.AccessAccount(ctx, accountID)
	if errors.Is(err, store.ErrNotFound) {
		return Member{}, ErrDenied
	}
	if err != nil {
		return Member{}, err
	}
	if a.Status != store.AccessActive || s.barred[accountID] {
		return Member{}, ErrDenied
	}
	return Member{Account: a, Key: k, Graced: s.now().UnixMilli() < k.GraceUntilMs}, nil
}

// AuthorizeCert returns the member whose certificate has the serial, for the data path: the transport checks
// the client certificate, then calls this with its serial.
func (s *Service) AuthorizeCert(ctx context.Context, serial []byte) (Member, error) {
	k, err := s.st.AccessKeyByCertSerial(ctx, serial)
	if errors.Is(err, store.ErrNotFound) {
		return Member{}, ErrDenied
	}
	if err != nil {
		return Member{}, err
	}
	return s.Authorize(ctx, k.AccountID, k.KeyID)
}

func (s *Service) banExpiry() int64 {
	if s.cfg.BanRetention <= 0 {
		return 0
	}
	return s.now().Add(s.cfg.BanRetention).UnixMilli()
}

// remove runs the removal of an account with the lock held.
func (s *Service) remove(ctx context.Context, a store.AccessAccount, ban *store.AccessBan, actor Actor, ev store.AuditEvent) error {
	if err := s.st.RemoveAccessAccount(ctx, a.ID, ban, s.nowMs(), ev); err != nil {
		return err
	}
	s.end(a.ID)
	return s.bar(ctx, a.ID, "account_removed")
}

// bar stops the votes of an account and withdraws the decisions that it held up.
func (s *Service) bar(ctx context.Context, accountID, reason string) error {
	s.barred[accountID] = true
	s.dropVotes(accountID)
	s.end(accountID)
	return s.withdraw(ctx, accountID, reason)
}

// end ends the portal sessions of an account.
func (s *Service) end(accountID string) {
	if s.hooks.EndSessions != nil {
		s.hooks.EndSessions(accountID)
	}
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	_, err := rand.Read(b)
	return b, err
}
