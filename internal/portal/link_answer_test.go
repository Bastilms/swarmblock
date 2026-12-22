package portal

import (
	"context"
	"fmt"
	"net/url"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// blockingAccess holds the address checks until release is closed.
type blockingAccess struct {
	store.AccessStore
	release chan struct{}
}

func (b blockingAccess) AccessBanned(ctx context.Context, identityHash, oidcHash []byte, nowMs int64) (bool, error) {
	select {
	case <-b.release:
	case <-ctx.Done():
	}
	return b.AccessStore.AccessBanned(ctx, identityHash, oidcHash, nowMs)
}

// The answer to a sign-in request does not wait for the work on its address: a slow check cannot tell a
// banned or limited address from a normal one by the time of the answer.
func TestSignInAnswerDoesNotWaitForTheLinkWork(t *testing.T) {
	release := make(chan struct{})
	f := newFixtureWith(t, nil, func(s store.AccessStore) store.AccessStore {
		return blockingAccess{AccessStore: s, release: release}
	})
	t.Cleanup(func() { close(release) })
	done := make(chan struct{})
	go func() {
		defer close(done)
		f.do("POST", "/login", url.Values{"email": {"slow@example.com"}}, "")
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("the answer waited for the store")
	}
}

// One source cannot fill the queue of the link worker: its limit applies before the queue.
func TestOneSourceCannotFillTheLinkQueue(t *testing.T) {
	release := make(chan struct{})
	f := newFixtureWith(t, nil, func(s store.AccessStore) store.AccessStore {
		return blockingAccess{AccessStore: s, release: release}
	})
	t.Cleanup(func() { close(release) })
	for i := range 2 * cap(f.p.linkJobs) {
		f.do("POST", "/login", url.Values{"email": {fmt.Sprintf("user%d@example.com", i)}}, "")
	}
	if n := len(f.p.linkJobs); n >= cap(f.p.linkJobs)/2 {
		t.Fatalf("one source holds %d of %d places in the queue", n, cap(f.p.linkJobs))
	}
}
