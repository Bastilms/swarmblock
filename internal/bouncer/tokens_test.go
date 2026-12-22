package bouncer

import (
	"fmt"
	"net/netip"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

// Concurrent creations keep every record: the read-modify-write holds the records lock.
func TestConcurrentPullTokenCreationKeepsEveryRecord(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pull-tokens.json")
	const n = 20
	var wg sync.WaitGroup
	errs := make(chan error, n)
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := CreatePullToken(path, fmt.Sprintf("p%d", i), "z1", []string{"192.0.2.0/24"}, time.Hour, time.Now())
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	recs, err := loadRecords[PullToken](path)
	if err != nil || len(recs) != n {
		t.Fatalf("records = %d, err %v; want %d", len(recs), err, n)
	}
}

// An agent token is single use: of concurrent claims with the same secret, exactly one succeeds.
func TestAgentTokenIsClaimedOnce(t *testing.T) {
	s := &agentStore{path: filepath.Join(t.TempDir(), "agent-tokens.json")}
	secret, err := s.CreateAgentToken("a1", "z1", time.Hour, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	const n = 10
	var wg sync.WaitGroup
	results := make(chan error, n)
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := s.ClaimAgent(secret, "k1", time.Now())
			results <- err
		}()
	}
	wg.Wait()
	close(results)
	ok := 0
	for err := range results {
		if err == nil {
			ok++
		}
	}
	if ok != 1 {
		t.Fatalf("%d claims succeeded, want exactly 1", ok)
	}
}

// A second holder of the records lock waits until the first one releases it.
func TestRecordsLockExcludesOtherHolders(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pull-tokens.json")
	first, err := lockRecords(path)
	if err != nil {
		t.Fatal(err)
	}
	acquired := make(chan func(), 1)
	go func() {
		unlock, err := lockRecords(path)
		if err == nil {
			acquired <- unlock
		}
	}()
	select {
	case <-acquired:
		t.Fatal("second holder got the lock while the first holds it")
	case <-time.After(100 * time.Millisecond):
	}
	first()
	select {
	case unlock := <-acquired:
		unlock()
	case <-time.After(5 * time.Second):
		t.Fatal("lock not granted after release")
	}
}

// A revoked pull token is refused at once, also for a request that carries the right secret.
func TestRevokedPullTokenIsRefused(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pull-tokens.json")
	now := time.Now()
	peer := netip.MustParseAddr("192.0.2.5")
	secret, err := CreatePullToken(path, "proxy", "z1", []string{"192.0.2.0/24"}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticatePull(path, secret, "z1", peer, now); err != nil {
		t.Fatalf("fresh token refused: %v", err)
	}
	if n, err := RevokePullToken(path, "proxy"); err != nil || n != 1 {
		t.Fatalf("revoke: n=%d err=%v", n, err)
	}
	if _, err := AuthenticatePull(path, secret, "z1", peer, now); err == nil {
		t.Fatal("revoked token accepted")
	}
}
