package bouncer

import (
	"context"
	"fmt"
	"path/filepath"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/session"
)

// FilePins keeps the pinned values of the enrollment and the stream cursor, one file per name, in a private
// directory (ADR-0025 files are not needed here: the values are small and written atomically).
type FilePins struct{ Dir string }

var _ session.Pins = FilePins{}

// Pinned reads a pinned value; ok is false if it was never set.
func (p FilePins) Pinned(_ context.Context, name string) ([]byte, bool, error) {
	b, err := fsutil.ReadLimited(filepath.Join(p.Dir, name), 1<<20, fsutil.ForbidTrust)
	if isNotExist(err) {
		return nil, false, nil
	}
	if err != nil {
		return nil, false, fmt.Errorf("pinned %s: %w", name, err)
	}
	return b, true, nil
}

// SetPinned writes a pinned value atomically.
func (p FilePins) SetPinned(_ context.Context, name string, value []byte) error {
	if err := fsutil.EnsurePrivateDir(p.Dir); err != nil {
		return err
	}
	return fsutil.WriteAtomic(filepath.Join(p.Dir, name), value, 0o600)
}
