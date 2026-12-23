package access

import (
	"crypto/mldsa"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// TestVerifyMemberCert: the join and the renewal accept only a small master certificate of the pinned CA, for the
// key, the access master and the account it names.
func TestVerifyMemberCert(t *testing.T) {
	ca, err := pki.NewCA("access1")
	if err != nil {
		t.Fatal(err)
	}
	other, err := pki.NewCA("access1")
	if err != nil {
		t.Fatal(err)
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	stranger, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	csr, err := pki.NewCSR(key)
	if err != nil {
		t.Fatal(err)
	}
	issue := func(c *pki.CA, id pki.Identity) []byte {
		der, err := c.IssueLeaf(csr, id, time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		return der
	}
	member := pki.Identity{Master: "access1", Role: pki.RoleSmallMaster, Zone: "-", ID: "acct1"}
	now := time.Now()
	for _, tc := range []struct {
		name   string
		der    []byte
		pub    *mldsa.PublicKey
		access string
		acct   string
		at     time.Time
		ok     bool
	}{
		{"matching certificate", issue(ca, member), key.PublicKey(), "access1", "acct1", now, true},
		{"other key", issue(ca, member), stranger.PublicKey(), "access1", "acct1", now, false},
		{"other CA", issue(other, member), key.PublicKey(), "access1", "acct1", now, false},
		{"other account", issue(ca, member), key.PublicKey(), "access1", "acct2", now, false},
		{"other access master", issue(ca, member), key.PublicKey(), "access2", "acct1", now, false},
		{"other role", issue(ca, pki.Identity{Master: "access1", Role: pki.RoleClient, Zone: "-", ID: "acct1"}),
			key.PublicKey(), "access1", "acct1", now, false},
		{"expired", issue(ca, member), key.PublicKey(), "access1", "acct1", now.Add(2 * time.Hour), false},
	} {
		err := VerifyMemberCert(tc.der, tc.pub, ca.DER(), tc.access, tc.acct, tc.at)
		if (err == nil) != tc.ok {
			t.Errorf("%s: err %v, want ok=%v", tc.name, err, tc.ok)
		}
	}
}
