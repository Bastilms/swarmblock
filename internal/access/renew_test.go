package access

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// serialOf returns the serial of a DER certificate as the store keeps it.
func serialOf(t *testing.T, der []byte) []byte {
	t.Helper()
	c, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return c.SerialNumber.Bytes()
}

// newCSR returns a CSR for a fresh ML-DSA-65 key.
func newCSR(t *testing.T) []byte {
	t.Helper()
	k, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(k)
	if err != nil {
		t.Fatal(err)
	}
	return csr
}

// joined returns the serial of the certificate the key of kp got at its join.
func joined(t *testing.T, f *fixture, kp *sign.KeyPair) []byte {
	t.Helper()
	k, err := f.st.AccessKey(f.ctx, keyIDOf(t, kp))
	if err != nil {
		t.Fatal(err)
	}
	return k.CertSerial
}

func TestRenewalNeedsTheIntervalAndKeepsThePreviousSerialForARetry(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)

	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("renewal before the interval: %v, want rate limit", err)
	}
	f.now = f.now.Add(renewMinInterval)
	der1, err := f.svc.Renew(f.ctx, c0, newCSR(t))
	if err != nil {
		t.Fatalf("renewal: %v", err)
	}
	c1 := serialOf(t, der1)
	if bytes.Equal(c0, c1) || !bytes.Equal(joined(t, f, kp), c1) {
		t.Fatal("renewal did not replace the certificate")
	}
	// The answer was lost: the client retries with the previous serial, at once.
	der2, err := f.svc.Renew(f.ctx, c0, newCSR(t))
	if err != nil {
		t.Fatalf("retry with previous serial: %v", err)
	}
	c2 := serialOf(t, der2)
	if !bytes.Equal(joined(t, f, kp), c2) {
		t.Fatal("retry did not install the new certificate")
	}
	// The retry replaced only the current serial: c1 is superseded, c0 stays the previous serial.
	if _, err := f.svc.Renew(f.ctx, c1, newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("superseded serial renewed: %v", err)
	}
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); err != nil {
		t.Fatalf("previous serial after the retry: %v", err)
	}
}

// failStore fails the lookups of keys like a broken database.
type failStore struct {
	store.Store
	err error
}

func (f failStore) AccessKeyByCertSerial(context.Context, []byte) (store.AccessKey, error) {
	return store.AccessKey{}, f.err
}

func (f failStore) AccessKey(context.Context, []byte) (store.AccessKey, error) {
	return store.AccessKey{}, f.err
}

func TestAuthorizeKeepsDatabaseErrorsApartFromDenial(t *testing.T) {
	f := newFixture(t, nil)
	acc, kp := f.enroll("alice@example.com")
	dbErr := errors.New("database is locked")
	f.svc.st = failStore{Store: f.st, err: dbErr}
	if _, err := f.svc.Authorize(f.ctx, acc.ID, keyIDOf(t, kp)); !errors.Is(err, dbErr) {
		t.Fatalf("Authorize with a database error: %v, want the database error", err)
	}
	f.svc.st = f.st
	if _, err := f.svc.Authorize(f.ctx, acc.ID, []byte{1, 2, 3}); !errors.Is(err, ErrDenied) {
		t.Fatalf("Authorize of an unknown key: %v, want denied", err)
	}
}

func TestLostAnswersKeepThePreviousCertificateUntilItsGrace(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)
	f.now = f.now.Add(renewMinInterval)
	lost, err := f.svc.Renew(f.ctx, c0, newCSR(t))
	if err != nil {
		t.Fatal(err)
	}
	// Two more answers are lost in a row; the third retry with the old serial is delivered.
	var got []byte
	for i := range 3 {
		f.now = f.now.Add(time.Minute)
		der, err := f.svc.Renew(f.ctx, c0, newCSR(t))
		if err != nil {
			t.Fatalf("retry %d: %v", i+1, err)
		}
		got = serialOf(t, der)
		if i < 2 {
			lost = der
		}
	}
	if !bytes.Equal(joined(t, f, kp), got) {
		t.Fatal("the delivered retry is not the current certificate")
	}
	if _, err := f.svc.Renew(f.ctx, serialOf(t, lost), newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("a superseded answer renewed: %v", err)
	}
}

func TestRetriesDoNotExtendTheGraceOfThePreviousCertificate(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)
	f.now = f.now.Add(renewMinInterval)
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	// A retry late in the grace must not move the grace start.
	f.now = f.now.Add(prevCertGrace - time.Hour)
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); err != nil {
		t.Fatalf("retry inside the grace: %v", err)
	}
	f.now = f.now.Add(2 * time.Hour)
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("previous serial after the grace despite a retry: %v, want denied", err)
	}
}

func TestRetriesWithThePreviousSerialAreLimited(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)
	f.now = f.now.Add(renewMinInterval)
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	// The design allows three retries after a lost answer; the number is pinned here, not read from the constant.
	for i := 1; i <= 3; i++ {
		if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); err != nil {
			t.Fatalf("retry %d of 3: %v", i, err)
		}
	}
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); !errors.Is(err, ErrRateLimited) {
		t.Fatalf("retry beyond the limit: %v, want rate limit", err)
	}
	// A renewal with the current certificate starts a new count of retries.
	f.now = f.now.Add(renewMinInterval)
	cur := joined(t, f, kp)
	if _, err := f.svc.Renew(f.ctx, cur, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	// The new previous serial is the one renewed just now: its retries are available again.
	if _, err := f.svc.Renew(f.ctx, cur, newCSR(t)); err != nil {
		t.Fatalf("retry after the reset: %v", err)
	}
}

func TestStoreErrorsStayTemporary(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)
	f.now = f.now.Add(renewMinInterval)
	dbErr := errors.New("database is locked")
	f.svc.st = failStore{Store: f.st, err: dbErr}
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); !errors.Is(err, dbErr) {
		t.Fatalf("store error: %v, want the store error (not denied)", err)
	}
	if _, err := f.svc.AuthorizeCert(f.ctx, c0); !errors.Is(err, dbErr) {
		t.Fatalf("AuthorizeCert with a store error: %v, want the store error", err)
	}
}

func TestRenewalRefusesRevokedSuspendedAndExpiredSerials(t *testing.T) {
	f := newFixture(t, nil)
	alice, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)
	f.now = f.now.Add(renewMinInterval)
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); err != nil {
		t.Fatal(err)
	}
	// The previous serial is only good for the grace after the renewal.
	f.now = f.now.Add(prevCertGrace + time.Minute)
	if _, err := f.svc.Renew(f.ctx, c0, newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("previous serial after the grace: %v", err)
	}
	if _, err := f.svc.Renew(f.ctx, []byte{1, 2, 3}, newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("unknown serial: %v", err)
	}
	if err := f.svc.Suspend(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	cur := joined(t, f, kp)
	if _, err := f.svc.Renew(f.ctx, cur, newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("suspended account renewed: %v", err)
	}
	if err := f.svc.Resume(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	f.now = f.now.Add(renewMinInterval)
	if err := f.svc.RevokeKey(f.ctx, admin, alice.ID, keyIDOf(t, kp)); err != nil {
		t.Fatal(err)
	}
	if _, err := f.svc.Renew(f.ctx, cur, newCSR(t)); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked key renewed: %v", err)
	}
}

func TestRenewalRefusesAMalformedCSR(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	f.now = f.now.Add(renewMinInterval)
	if _, err := f.svc.Renew(f.ctx, joined(t, f, kp), make([]byte, maxCSRBytes+1)); !errors.Is(err, ErrInput) {
		t.Fatalf("oversized CSR: %v, want input error", err)
	}
	if _, err := f.svc.Renew(f.ctx, joined(t, f, kp), []byte("not a csr")); !errors.Is(err, ErrInput) {
		t.Fatalf("broken CSR: %v, want input error", err)
	}
}

func TestRejoinWithTheSameKeyOnlyIntoItsOwnAccount(t *testing.T) {
	f := newFixture(t, nil)
	alice, kp := f.enroll("alice@example.com")
	bob, err := f.svc.CreateAccount(f.ctx, admin, "bob@example.org", false)
	if err != nil {
		t.Fatal(err)
	}
	// A key that left the community joins again with a new token of its own account.
	tok, _, err := f.svc.IssueToken(f.ctx, admin, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	before := joined(t, f, kp)
	resp, err := f.join(tok, kp)
	if err != nil {
		t.Fatalf("rejoin of own key: %v", err)
	}
	if bytes.Equal(before, serialOf(t, resp.Cert)) || !bytes.Equal(joined(t, f, kp), serialOf(t, resp.Cert)) {
		t.Fatal("rejoin did not install the new certificate")
	}
	// The same key with a token of another account is refused, and the token stays usable.
	other, _, err := f.svc.IssueToken(f.ctx, admin, bob.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.join(other, kp); !errors.Is(err, ErrDenied) {
		t.Fatalf("key of another account joined: %v", err)
	}
	// A revoked key does not come back, even with its own token.
	if err := f.svc.RevokeKey(f.ctx, admin, alice.ID, keyIDOf(t, kp)); err != nil {
		t.Fatal(err)
	}
	tok2, _, err := f.svc.IssueToken(f.ctx, admin, alice.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.join(tok2, kp); !errors.Is(err, ErrDenied) {
		t.Fatalf("revoked key rejoined: %v", err)
	}
}

func TestParallelJoinIsRefusedAndTheTokenStaysUsable(t *testing.T) {
	f := newFixture(t, nil)
	acc, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := sign.GenerateKeyPair()
	if !f.svc.startJoin(kp.Public().KeyID()) {
		t.Fatal("slot taken before the test started")
	}
	if _, err := f.join(tok, kp); !errors.Is(err, ErrBusy) {
		t.Fatalf("parallel join: %v, want busy", err)
	}
	f.svc.endJoin(kp.Public().KeyID())
	if _, err := f.join(tok, kp); err != nil {
		t.Fatalf("token lost after a refused parallel join: %v", err)
	}
}

func TestFailedJoinKeepsTheToken(t *testing.T) {
	f := newFixture(t, nil)
	acc, err := f.svc.CreateAccount(f.ctx, admin, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	kp, _ := sign.GenerateKeyPair()
	parsed, err := ParseToken(tok)
	if err != nil {
		t.Fatal(err)
	}
	bad := []byte("broken")
	proof, err := kp.Sign(sign.ContextJoin, proofFor(parsed.Secret, bad))
	if err != nil {
		t.Fatal(err)
	}
	_, err = f.svc.Join(f.ctx, netip.MustParseAddr("192.0.2.1"), wire.JoinRequest{
		Token: tok, CSR: bad, PublicKey: kp.Public().Bytes(), Proof: proof,
	})
	if !errors.Is(err, ErrInput) {
		t.Fatalf("broken CSR: %v, want input error", err)
	}
	if _, err := f.join(tok, kp); err != nil {
		t.Fatalf("token burnt by a failed join: %v", err)
	}
}

func TestMaintainSweepsExpiredVotesAndIssuedMarkers(t *testing.T) {
	f := newFixture(t, nil)
	_, a := f.enroll("alice@example.com")
	m, _ := f.svc.Authorize(f.ctx, accountOf(t, f, a), keyIDOf(t, a))
	if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.10"),
		wire.PeerBatch{Messages: []wire.PeerMessage{report(t, a, newID32(21), "203.0.113.30/32", f.now)}}); err != nil {
		t.Fatal(err)
	}
	if len(f.svc.votes) == 0 || len(f.svc.issued) == 0 {
		t.Fatal("no vote or issued marker recorded")
	}
	f.now = f.now.Add(f.svc.cfg.DecisionTTL + time.Minute)
	f.svc.Maintain()
	if len(f.svc.votes) != 0 || len(f.svc.issued) != 0 {
		t.Fatalf("after maintenance: %d targets, %d markers left", len(f.svc.votes), len(f.svc.issued))
	}
}

func TestWithdrawnTargetCanBeDecidedAgain(t *testing.T) {
	f := newFixture(t, nil)
	alice, a := f.enroll("alice@example.com")
	recv := func(id int) {
		t.Helper()
		m, err := f.svc.Authorize(f.ctx, alice.ID, keyIDOf(t, a))
		if err != nil {
			t.Fatal(err)
		}
		if _, err := f.svc.Receive(f.ctx, m, netip.MustParseAddr("192.0.2.10"),
			wire.PeerBatch{Messages: []wire.PeerMessage{report(t, a, newID32(id), "203.0.113.40/32", f.now)}}); err != nil {
			t.Fatal(err)
		}
	}
	recv(31)
	if len(f.issuer.issued) != 1 {
		t.Fatalf("issued %d, want 1", len(f.issuer.issued))
	}
	if err := f.svc.Suspend(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	if len(f.issuer.withdrawn) != 1 {
		t.Fatalf("withdrawn %d, want 1", len(f.issuer.withdrawn))
	}
	if err := f.svc.Resume(f.ctx, admin, alice.ID); err != nil {
		t.Fatal(err)
	}
	recv(32)
	if len(f.issuer.issued) != 2 {
		t.Fatalf("after withdrawal the target was not decided again: issued %d", len(f.issuer.issued))
	}
}

func TestRenewHandlerAnswersAStoreErrorWith5xxAndUnknownMembersWithDenied(t *testing.T) {
	f := newFixture(t, nil)
	_, kp := f.enroll("alice@example.com")
	c0 := joined(t, f, kp)
	f.now = f.now.Add(renewMinInterval)
	body, err := json.Marshal(wire.RenewRequest{CSR: newCSR(t)})
	if err != nil {
		t.Fatal(err)
	}
	call := func(serial []byte) int {
		t.Helper()
		r := httptest.NewRequest(http.MethodPost, wire.PathRenew, bytes.NewReader(body))
		r.TLS = &tls.ConnectionState{PeerCertificates: []*x509.Certificate{{SerialNumber: new(big.Int).SetBytes(serial)}}}
		w := httptest.NewRecorder()
		f.svc.RenewHandler().ServeHTTP(w, r)
		return w.Code
	}
	f.svc.st = failStore{Store: f.st, err: errors.New("database is locked")}
	if code := call(c0); code != http.StatusInternalServerError {
		t.Fatalf("store error: status %d, want 500 (temporary, not denied)", code)
	}
	f.svc.st = f.st
	if code := call([]byte{1, 2, 3}); code != http.StatusForbidden {
		t.Fatalf("unknown serial: status %d, want 403", code)
	}
}
