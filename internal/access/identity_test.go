package access

import (
	"errors"
	"net/netip"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func TestRevokingTheLastKeyWithdrawsAndAnotherKeyKeepsTheAccount(t *testing.T) {
	f := newFixture(t, nil)
	alice, a := f.enroll("alice@example.com")
	tok, _, err := f.svc.IssueToken(f.ctx, admin, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := sign.GenerateKeyPair()
	if _, err := f.join(tok, b); err != nil {
		t.Fatal(err)
	}
	m, _ := f.svc.Authorize(f.ctx, alice.ID, keyIDOf(t, a))
	if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.10"),
		wire.PeerBatch{Messages: []wire.PeerMessage{report(t, a, newID32(51), "203.0.113.60/32", f.now)}}); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.issued) != 1 {
		t.Fatalf("issued %d, want 1", len(f.issuer.issued))
	}
	if err := f.svc.RevokeKey(f.ctx, admin, alice.ID, keyIDOf(t, a)); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.withdrawn) != 0 {
		t.Fatal("decision withdrawn while another key of the account is live")
	}
	if err := f.svc.RevokeKey(f.ctx, admin, alice.ID, keyIDOf(t, b)); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.withdrawn) != 1 {
		t.Fatalf("withdrawn %d after the last key, want 1", len(f.issuer.withdrawn))
	}
	if _, err := f.svc.Authorize(f.ctx, alice.ID, keyIDOf(t, b)); !errors.Is(err, ErrDenied) {
		t.Fatalf("account without keys authorized: %v", err)
	}
}

func TestBanRetentionExpiresAndIsPruned(t *testing.T) {
	f := newFixture(t, func(c *Config) { c.BanRetention = 24 * time.Hour })
	alice, _ := f.enroll("alice@example.com")
	if err := f.svc.Remove(f.ctx, admin, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	p, ok := ParseEmail("alice@example.com", f.svc.Rules())
	if !ok {
		t.Fatal("address not parsed")
	}
	hash := f.svc.IdentityHash(p.Canonical)
	if banned, _ := f.st.AccessBanned(f.ctx, hash, nil, f.now.UnixMilli()); !banned {
		t.Fatal("removed identity not banned")
	}
	later := f.now.Add(25 * time.Hour)
	if _, err := f.st.PruneAccess(f.ctx, later.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if banned, _ := f.st.AccessBanned(f.ctx, hash, nil, later.UnixMilli()); banned {
		t.Fatal("ban still in force after its retention")
	}
}

func TestBanWithoutRetentionLastsWithoutLimit(t *testing.T) {
	f := newFixture(t, nil)
	alice, _ := f.enroll("alice@example.com")
	if err := f.svc.Remove(f.ctx, admin, alice.ID, true); err != nil {
		t.Fatal(err)
	}
	p, _ := ParseEmail("alice@example.com", f.svc.Rules())
	much := f.now.Add(10 * 365 * 24 * time.Hour)
	if _, err := f.st.PruneAccess(f.ctx, much.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if banned, _ := f.st.AccessBanned(f.ctx, f.svc.IdentityHash(p.Canonical), nil, much.UnixMilli()); !banned {
		t.Fatal("unlimited ban expired")
	}
}

func TestConcurrentRedemptionsRedeemATokenOnce(t *testing.T) {
	f := newFixture(t, nil)
	acc, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	const n = 8
	reqs := make([]wire.JoinRequest, n)
	for i := range reqs {
		kp, _ := sign.GenerateKeyPair()
		reqs[i] = joinRequest(t, tok, kp)
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	ok := 0
	for i := range reqs {
		wg.Add(1)
		go func(req wire.JoinRequest) {
			defer wg.Done()
			if _, err := f.svc.Join(f.ctx, netip.MustParseAddr("192.0.2.1"), req); err == nil {
				mu.Lock()
				ok++
				mu.Unlock()
			} else if !errors.Is(err, ErrDenied) && !errors.Is(err, ErrBusy) && !errors.Is(err, ErrRateLimited) {
				t.Errorf("unexpected error: %v", err)
			}
		}(reqs[i])
	}
	wg.Wait()
	if ok != 1 {
		t.Fatalf("%d joins with one token succeeded, want 1", ok)
	}
	if _, err := f.st.AccessTokenAccount(f.ctx, tokenHash(mustToken(t, tok).Secret), f.now.UnixMilli()); !errors.Is(err, store.ErrTokenInvalid) {
		t.Fatalf("token still redeemable: %v", err)
	}
}

// joinRequest builds the join request of kp for a token, with a fresh CSR key.
func joinRequest(t *testing.T, tok string, kp *sign.KeyPair) wire.JoinRequest {
	t.Helper()
	csr := newCSR(t)
	parsed := mustToken(t, tok)
	proof, err := kp.Sign(sign.ContextJoin, proofFor(parsed.Secret, csr))
	if err != nil {
		t.Fatal(err)
	}
	return wire.JoinRequest{Token: tok, CSR: csr, PublicKey: kp.Public().Bytes(), Proof: proof}
}

func mustToken(t *testing.T, tok string) Token {
	t.Helper()
	p, err := ParseToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	return p
}
