package access

import (
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// Revoking the last key bars the account; a permitted new join lifts the bar without a restart.
func TestNewJoinLiftsTheBarOfTheLastRevokedKey(t *testing.T) {
	f := newFixture(t, nil)
	acc, kp := f.enroll("alice@example.com")
	if err := f.svc.RevokeKey(f.ctx, admin, acc.ID, keyIDOf(t, kp)); err != nil {
		t.Fatal(err)
	}
	tok, _, err := f.svc.IssueToken(f.ctx, admin, acc.ID)
	if err != nil {
		t.Fatal(err)
	}
	kp2, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.join(tok, kp2); err != nil {
		t.Fatalf("join after revocation: %v", err)
	}
	if _, err := f.svc.Authorize(f.ctx, acc.ID, keyIDOf(t, kp2)); err != nil {
		t.Fatalf("new key refused after join: %v", err)
	}
}
