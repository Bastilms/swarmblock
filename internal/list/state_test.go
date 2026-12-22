package list

import (
	"errors"
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

func TestRestoreKeepsFloorAndNeedsSnapshot(t *testing.T) {
	const now = 1_000
	allow := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	r := NewReceiver("z", 10)
	r.Restore(State{Version: 5, ValidUntilMs: now + 100, Allowlist: allow})

	if err := r.Apply(wire.List{Zone: "z", Version: 4, ValidUntilMs: now + 100}, now); !errors.Is(err, ErrRollback) {
		t.Fatalf("older snapshot after restore: %v, want ErrRollback", err)
	}
	if err := r.Apply(wire.List{Zone: "z", From: 5, Version: 6, ValidUntilMs: now + 100}, now); !errors.Is(err, ErrNeedSnap) {
		t.Fatalf("delta after restore: %v, want ErrNeedSnap", err)
	}
	if st := r.Export(now); st.Version != 5 || st.ValidUntilMs != now+100 || len(st.Allowlist) != 1 {
		t.Fatalf("export after restore = %+v", st)
	}
	if err := r.Apply(wire.List{Zone: "z", Version: 5, ValidUntilMs: now + 100}, now); err != nil {
		t.Fatalf("snapshot at the floor: %v", err)
	}
}
