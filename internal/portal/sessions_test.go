package portal

import (
	"fmt"
	"testing"
	"time"
)

func TestSessionsAreBoundedPerAccountAndInTotal(t *testing.T) {
	s := newSessions(8, 10*time.Second, 2*time.Second)
	t0 := time.Now()
	first, _, err := s.create("a-1", t0)
	if err != nil {
		t.Fatal(err)
	}
	for i := 1; i <= 5; i++ {
		if _, _, err := s.create("a-1", t0.Add(time.Duration(i)*time.Millisecond)); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok := s.get(first, t0.Add(6*time.Millisecond)); ok {
		t.Fatal("the oldest session of the account survived")
	}
	if len(s.m) != maxSessionsPerAccount {
		t.Fatalf("account holds %d sessions, want %d", len(s.m), maxSessionsPerAccount)
	}
	// Other accounts displace the oldest sessions when the total is reached; the new login is never refused.
	for n := 0; n < 20; n++ {
		if _, _, err := s.create(fmt.Sprintf("a-%dx", n), t0.Add(time.Duration(10+n)*time.Millisecond)); err != nil {
			t.Fatalf("login %d refused: %v", n, err)
		}
	}
	if len(s.m) > 8 {
		t.Fatalf("total %d sessions, want at most 8", len(s.m))
	}
	s.endAccount("a-1")
	for _, v := range s.m {
		if v.accountID == "a-1" {
			t.Fatal("session of a removed account kept")
		}
	}
}
