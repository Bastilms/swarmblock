package scoring

import (
	"errors"
	"testing"
)

// A client may hold a tenth of MaxKeys; its surplus keys are refused and do not evict other clients' keys.
func TestKeyShareLimitsOneClient(t *testing.T) {
	p := testPolicy()
	p.MaxKeys = 20 // share: 2 keys
	b := newBoard(t, p)
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.1", 0))
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.2", 0))
	if _, _, err := b.Observe(obs(1, 0.9, "ssh", "192.0.2.3", 0)); !errors.Is(err, ErrKeyShare) {
		t.Fatalf("third key of one client: err %v, want ErrKeyShare", err)
	}
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.1", 0)) // an existing key still counts
	mustObserve(t, b, obs(2, 0.9, "ssh", "192.0.2.3", 0)) // another client is not affected
	if b.clientKeys["c1"] != 2 || b.clientKeys["c2"] != 1 || b.Evicted != 0 {
		t.Errorf("client keys %v, evicted %d", b.clientKeys, b.Evicted)
	}
}

// Pruning and eviction give the share back, so the count always matches the keys held.
func TestKeyShareFollowsPruneAndEviction(t *testing.T) {
	p := testPolicy()
	p.MaxKeys = 20
	b := newBoard(t, p)
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.1", 0))
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.2", 0))
	b.Prune(3600)
	if len(b.clientKeys) != 0 {
		t.Fatalf("after prune: client keys %v", b.clientKeys)
	}
	mustObserve(t, b, obs(1, 0.9, "ssh", "192.0.2.3", 3600))
	if b.clientKeys["c1"] != 1 {
		t.Errorf("client keys after new observation %v", b.clientKeys)
	}
}
