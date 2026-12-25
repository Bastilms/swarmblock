package e2e

import (
	"context"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const settle = 1500 * time.Millisecond // time for a change to reach a client that should not get it

// approved returns a client of zone that the operator approved, once it has its first stream.
func approved(t *testing.T, w *world, zone, name string) *proc {
	t.Helper()
	p := w.newClient(zone, name)
	eventually(t, 10*time.Second, name+" connects", func() bool {
		c, err := w.m.Client(context.Background(), zone, p.id)
		return err == nil && c.LastAddr != ""
	})
	if _, err := w.m.ApproveClient(context.Background(), operator, zone, p.id, nil, nil); err != nil {
		t.Fatal(err)
	}
	return p
}

// A pending client gets nothing; approval delivers the blocks.
func TestPendingClientGetsNothingUntilApproved(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.1.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	p := w.newClient("z1", "a")
	time.Sleep(settle)
	if n := len(p.fw.snapshot()); n != 0 {
		t.Fatalf("pending client has %d entries: %s", n, describe(p.fw))
	}
	if _, err := w.m.ApproveClient(ctx, operator, "z1", p.id, nil, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "block after approval", func() bool { return p.fw.has(prefix("185.10.1.0/24")) })
}

// Manual blocks, allowlist changes and removals arrive at the firewall.
func TestManualBlockAllowlistAndRemovalArrive(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	p := approved(t, w, "z1", "a")
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.2.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "manual block", func() bool { return p.fw.has(prefix("185.10.2.0/24")) })

	if _, err := w.m.SetAllowlist(ctx, operator, "z1", []string{"185.10.2.128/25"}, ""); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "allowlist cuts the block", func() bool {
		return p.fw.has(prefix("185.10.2.0/25")) && !p.fw.has(prefix("185.10.2.0/24"))
	})
	if p.fw.has(prefix("185.10.2.128/25")) {
		t.Fatalf("allowed part blocked: %s", describe(p.fw))
	}

	// Removing the allowlist does not lift the cut: the removed part comes back only as a new block.
	if _, err := w.m.SetAllowlist(ctx, operator, "z1", nil, ""); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.2.128/25"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "block of the former allowlist entry arrives", func() bool {
		return p.fw.has(prefix("185.10.2.128/25"))
	})

	ds, err := w.m.ListDecisions(ctx, operator, "z1", store.DecisionFilter{}, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	var id string
	for _, d := range ds {
		if d.Target == prefix("185.10.2.0/25") {
			id = d.ID
		}
	}
	if id == "" {
		t.Fatal("decision of the manual block not listed")
	}
	if err := w.m.RemoveDecision(ctx, operator, "z1", id); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "removal arrives", func() bool { return !p.fw.has(prefix("185.10.2.0/25")) })
}

// Suspension ends the stream; unsuspending needs a new approval before data flows again.
func TestSuspendEndsStreamAndUnsuspendNeedsApproval(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	p := approved(t, w, "z1", "a")
	if err := w.m.SuspendClient(ctx, operator, "z1", p.id); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.3.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(settle)
	if p.fw.has(prefix("185.10.3.0/24")) {
		t.Fatal("suspended client received a block")
	}
	if err := w.m.UnsuspendClient(ctx, operator, "z1", p.id); err != nil {
		t.Fatal(err)
	}
	time.Sleep(settle)
	if p.fw.has(prefix("185.10.3.0/24")) {
		t.Fatal("unsuspended client received data before approval")
	}
	if _, err := w.m.ApproveClient(ctx, operator, "z1", p.id, nil, nil); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "block after the new approval", func() bool {
		return p.fw.has(prefix("185.10.3.0/24"))
	})
}

// The master stops: the blocks stay at the client. A list changed meanwhile reaches the client when it returns.
func TestMasterRestartKeepsBlocksAndCatchesUp(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	p := approved(t, w, "z1", "a")
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.1.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "first block", func() bool { return p.fw.has(prefix("185.10.1.0/24")) })

	w.stop()
	time.Sleep(settle)
	if !p.fw.has(prefix("185.10.1.0/24")) {
		t.Fatal("block lost while the master is down")
	}
	// The change is made by a second instance on the same database while the first one is stopped.
	m2, err := master.Open(ctx, w.cfg, w.pass, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := m2.ManualBlock(ctx, operator, "z1", prefix("185.10.3.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if err := m2.Close(); err != nil {
		t.Fatal(err)
	}
	w.start()
	eventually(t, 20*time.Second, "change made while down arrives", func() bool {
		return p.fw.has(prefix("185.10.3.0/24")) && p.fw.has(prefix("185.10.1.0/24"))
	})
}

// A client of zone z1 never sees the blocks of zone z2.
func TestClientOfOneZoneNeverSeesAnother(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	a := approved(t, w, "z1", "a")
	b := approved(t, w, "z2", "b")
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.1.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.ManualBlock(ctx, operator, "z2", prefix("185.10.3.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "z1 block at a", func() bool { return a.fw.has(prefix("185.10.1.0/24")) })
	eventually(t, 15*time.Second, "z2 block at b", func() bool { return b.fw.has(prefix("185.10.3.0/24")) })
	if a.fw.has(prefix("185.10.3.0/24")) || b.fw.has(prefix("185.10.1.0/24")) {
		t.Fatalf("zone leak: a=%s b=%s", describe(a.fw), describe(b.fw))
	}
}

// A zone dry run sets nothing new at the firewall; switching it off sets the pending block.
func TestZoneDryRunSetsNothing(t *testing.T) {
	w := newWorld(t)
	ctx := context.Background()
	p := approved(t, w, "z1", "a")
	if err := w.m.SetZoneDryRun(ctx, operator, "z1", wire.DryRun{Enabled: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := w.m.ManualBlock(ctx, operator, "z1", prefix("185.10.4.0/24"), "e2e", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(settle)
	if p.fw.has(prefix("185.10.4.0/24")) {
		t.Fatal("dry run set a block")
	}
	if err := w.m.SetZoneDryRun(ctx, operator, "z1", wire.DryRun{}); err != nil {
		t.Fatal(err)
	}
	eventually(t, 15*time.Second, "block after the dry run ends", func() bool { return p.fw.has(prefix("185.10.4.0/24")) })
}

// The certificate of a client is renewed before it expires; the serial changes.
func TestCertificateRenewal(t *testing.T) {
	w := newWorldWith(t, func(c *master.Config) { c.CertValidity = master.Duration(6 * time.Second) })
	ctx := context.Background()
	p := approved(t, w, "z1", "a")
	before, err := w.m.Client(ctx, "z1", p.id)
	if err != nil {
		t.Fatal(err)
	}
	eventually(t, 20*time.Second, "renewed serial", func() bool {
		c, err := w.m.Client(ctx, "z1", p.id)
		return err == nil && string(c.CertSerial) != string(before.CertSerial)
	})
}
