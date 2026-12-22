package master

import (
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// The previous certificate serial works for the grace period after a renewal, and not after it, and not once the
// current serial is revoked. Unknown serials never work.
func TestSerialAcceptedRules(t *testing.T) {
	e := newEnv(t)
	renewedAt := e.m.Now()
	c := store.Client{CertSerial: []byte("new"), PrevCertSerial: []byte("old"), CertRenewedMs: renewedAt}
	tests := []struct {
		name   string
		serial string
		nowMs  int64
		revoke bool
		want   bool
	}{
		{"current serial", "new", renewedAt, false, true},
		{"previous within grace", "old", renewedAt + (23 * time.Hour).Milliseconds(), false, true},
		{"previous after grace", "old", renewedAt + (25 * time.Hour).Milliseconds(), false, false},
		{"previous, current revoked", "old", renewedAt, true, false},
		{"unknown serial", "other", renewedAt, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if tt.revoke {
				if err := e.m.st.Revoke(e.ctx, store.Revocation{Kind: store.RevokeCertSerial, Value: c.CertSerial,
					Reason: "test", RevokedAtMs: renewedAt}); err != nil {
					t.Fatal(err)
				}
			}
			got, err := serialAccepted(e.ctx, e.m.st, c, []byte(tt.serial), tt.nowMs)
			if err != nil {
				t.Fatal(err)
			}
			if got != tt.want {
				t.Fatalf("accepted = %v, want %v", got, tt.want)
			}
		})
	}
}
