package liststore

import (
	"path/filepath"
	"testing"
)

// The control frame's master time is part of the floor: it survives a restart.
func TestFloorKeepsTheControlMasterTime(t *testing.T) {
	s := New(filepath.Join(t.TempDir(), "state.json"), 10)
	if err := s.SaveFloor(Floor{Zone: "z1", ControlVersion: 3, ControlMasterTimeMs: 777}); err != nil {
		t.Fatal(err)
	}
	r, err := s.Load("z1")
	if err != nil || !r.HaveFloor {
		t.Fatalf("load: %+v, %v", r, err)
	}
	if r.Floor.ControlVersion != 3 || r.Floor.ControlMasterTimeMs != 777 {
		t.Fatalf("floor = %+v", r.Floor)
	}
}
