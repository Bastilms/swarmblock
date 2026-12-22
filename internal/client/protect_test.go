package client

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
)

// The enforcer protects the master's session address and the configured IP literals only: a name is not resolved,
// so a forged DNS answer cannot exempt other addresses.
func TestMasterProtectionUsesSessionAddressAndLiterals(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "run", "enforcer.sock")
	srv, err := ipc.Listen(sock, uint32(os.Getuid()), maxFrame)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	got := make(chan []netip.Addr, 8)
	go func() {
		_ = srv.Serve(ctx, func(_ context.Context, req ipc.Request) ipc.Response {
			got <- req.Addrs
			return ipc.Response{Outcome: ipc.Applied}
		})
	}()
	d := &daemon{cfg: Config{EnforcerSocket: sock}, protectKick: make(chan struct{}, 1)}

	name, err := masterLiterals("master.example.org:7443")
	if err != nil || len(name) != 0 {
		t.Fatalf("host name taken as literal: %v %v", name, err)
	}
	if d.protectOnce(ctx, name) {
		t.Fatal("protected with neither a literal nor a session address")
	}

	session := netip.MustParseAddr("198.51.100.9")
	d.masterConnected(session)
	if !d.protectOnce(ctx, name) {
		t.Fatal("session address not accepted")
	}
	if addrs := <-got; !slices.Equal(addrs, []netip.Addr{session}) {
		t.Fatalf("protected %v, want only the session address", addrs)
	}

	lit, err := masterLiterals("203.0.113.7:7443")
	if err != nil {
		t.Fatal(err)
	}
	if !d.protectOnce(ctx, lit) {
		t.Fatal("literal and session address not accepted")
	}
	want := []netip.Addr{netip.MustParseAddr("203.0.113.7"), session}
	if addrs := <-got; !slices.Equal(addrs, want) {
		t.Fatalf("protected %v, want %v", addrs, want)
	}
}
