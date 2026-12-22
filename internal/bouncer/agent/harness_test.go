//go:build unix

package agent

import (
	"context"
	"net/netip"
	"path/filepath"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const testZone = "z1"

// harness is one apply process: a master key, an engine with a state file, and a target that stays in memory
// across restarts (the firewall keeps its entries when the agent restarts).
type harness struct {
	t      *testing.T
	kp     *sign.KeyPair
	cfg    Config
	state  string
	target *fakeTarget
	a      *applier
}

func newHarness(t *testing.T, cfg Config) *harness {
	t.Helper()
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Zone == "" {
		cfg.Zone = testZone
	}
	cfg.applyDefaults()
	h := &harness{t: t, kp: kp, cfg: cfg, state: filepath.Join(t.TempDir(), "state.json"),
		target: &fakeTarget{set: map[netip.Prefix]bool{}}}
	h.restart()
	return h
}

// restart starts a new apply process on the same state file and the same target, as after a reboot.
func (h *harness) restart() {
	h.t.Helper()
	if err := h.restartErr(); err != nil {
		h.t.Fatal(err)
	}
}

// restartErr is restart, but returns the error of the start (a corrupt state file stops it).
func (h *harness) restartErr() error {
	eng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: h.cfg.Zone, BouncerID: "a1", Master: h.kp.Public(),
		LocalDry: h.cfg.DryRun, MaxParts: 1000, MaxWide: 4, StateFile: h.state, Base: staticProtection(h.cfg),
		MaxEntries: 1000})
	if err != nil {
		return err
	}
	h.a = &applier{cfg: h.cfg, eng: eng, backend: h.target, kick: make(chan struct{}, 1),
		readGW: func(context.Context) ([]netip.Addr, error) { return nil, nil }}
	return nil
}

// sync runs one reconcile of the apply process and returns the target's entries.
func (h *harness) sync() []string {
	h.t.Helper()
	h.a.reconcile(context.Background())
	return h.target.addrs()
}

// signed returns a list of the master for the zone; from 0 makes a snapshot.
func (h *harness) signed(from, version uint64, validUntil time.Time, upserts ...wire.Decision) wire.Signed {
	h.t.Helper()
	return h.signedZone(testZone, from, version, validUntil, nil, upserts...)
}

func (h *harness) signedZone(zone string, from, version uint64, validUntil time.Time, allow []netip.Prefix,
	upserts ...wire.Decision) wire.Signed {
	h.t.Helper()
	now := time.Now()
	s, err := h.kp.Sign(sign.ContextList, wire.List{Zone: zone, From: from, Version: version,
		ValidUntilMs: validUntil.UnixMilli(), MasterTimeMs: now.UnixMilli(), Upserts: upserts, Allowlist: allow})
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

// control is a dry-run control frame of the master for this bouncer.
func (h *harness) control(version uint64, mutate func(*wire.Control)) wire.Signed {
	h.t.Helper()
	now := time.Now()
	c := wire.Control{Zone: testZone, Target: "a1", Version: version,
		ValidUntilMs: now.Add(time.Hour).UnixMilli(), MasterTimeMs: now.UnixMilli()}
	mutate(&c)
	s, err := h.kp.Sign(sign.ContextControl, c)
	if err != nil {
		h.t.Fatal(err)
	}
	return s
}

// live sends the master's control frame with dry run off. Without one the fail-safe dry run applies (ADR-0017),
// so every test that expects blocks to be set starts with it.
func (h *harness) live() {
	h.t.Helper()
	if _, err := h.deliver(wire.SyncMessage{Control: ptr(h.control(1, func(*wire.Control) {}))}); err != nil {
		h.t.Fatal(err)
	}
}

// deliver hands one signed message to the apply process in process, as the socket does.
func (h *harness) deliver(m wire.SyncMessage) (reply, error) {
	return h.a.send(context.Background(), request{Op: opMessage, Message: &m})
}

func block(id byte, target string, expires time.Time) wire.Decision {
	now := time.Now()
	return wire.Decision{ID: fmtID(id), Zone: testZone, Target: netip.MustParsePrefix(target),
		Action: wire.Block, Source: wire.Local, Score: 1, Confidence: 0.5,
		CreatedAtMs: now.UnixMilli(), ExpiresAtMs: expires.UnixMilli(), Origin: "master-1"}
}

// stateEntriesPath is the file of the blocks next to the floor file.
func (h *harness) stateEntriesPath() string { return h.state + ".entries" }
