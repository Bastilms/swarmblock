package master

import (
	"context"
	"net/netip"
	"slices"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// dnsAnswer is the resolver of the test: every host name resolves to the addresses set last.
type dnsAnswer struct{ ips []netip.Addr }

func (d *dnsAnswer) set(t *testing.T, ips ...string) {
	t.Helper()
	d.ips = d.ips[:0]
	for _, s := range ips {
		d.ips = append(d.ips, netip.MustParseAddr(s))
	}
}

func (d *dnsAnswer) lookup(_ context.Context, _ string) ([]netip.Addr, error) {
	return slices.Clone(d.ips), nil
}

// hostPeer returns a master with the peer alpha, whose endpoint is set by the test, and the resolver of the test.
func hostPeer(t *testing.T) (*fedNode, *dnsAnswer) {
	t.Helper()
	r, _ := recvNode(t, "recv")
	a := newFedNode(t, "alpha", false)
	addPeer(t, r, a, "none", recvAccept)
	dns := &dnsAnswer{}
	r.m.resolve = dns.lookup
	return r, dns
}

// setEndpoint sets the endpoint of alpha, as an administrator does, and refreshes the peer addresses once.
func setEndpoint(t *testing.T, r *fedNode, endpoint string) {
	t.Helper()
	if _, err := r.m.UpdatePeer(context.Background(), admin(), "alpha", PeerChange{Endpoint: &endpoint}); err != nil {
		t.Fatal(err)
	}
}

// activeBlocksAt counts the active block decisions of zone1 for target.
func activeBlocksAt(t *testing.T, r *fedNode, target string) int {
	t.Helper()
	blocks, err := r.m.activeBlocks(context.Background(), "zone1")
	if err != nil {
		t.Fatal(err)
	}
	n := 0
	for _, d := range blocks {
		if d.Target == netip.MustParsePrefix(target) {
			n++
		}
	}
	return n
}

// confirmedOf returns the addresses an administrator confirmed for alpha, as stored.
func confirmedOf(t *testing.T, r *fedNode) []netip.Addr {
	t.Helper()
	p, err := r.m.st.Peer(context.Background(), "alpha")
	if err != nil {
		t.Fatal(err)
	}
	addrs, err := storedAddrs(p.ConfirmedAddrs)
	if err != nil {
		t.Fatal(err)
	}
	return addrs
}

// alarmsOf counts the audit events of one alarm.
func alarmsOf(t *testing.T, r *fedNode, name string) int {
	t.Helper()
	evs, err := r.m.st.AuditEvents(context.Background(), store.AuditFilter{Action: "alarm." + name}, 100, 0)
	if err != nil {
		t.Fatal(err)
	}
	return len(evs)
}

// The first confirmed resolution of a host name after the endpoint was set adjusts the existing blocks, and it
// survives in the store (the confirmed list of the peer).
func TestHostNameConfirmedOnceAdjustsExistingBlocks(t *testing.T) {
	ctx := context.Background()
	r, dns := hostPeer(t)
	putDecision(t, r, "91.198.174.7/32", true, false)
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	if n := activeBlocksAt(t, r, "91.198.174.7/32"); n != 1 {
		t.Fatalf("one answer confirmed the address: %d blocks left, want 1", n)
	}
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	if n := activeBlocksAt(t, r, "91.198.174.7/32"); n != 0 {
		t.Fatal("confirmed address does not protect the existing block")
	}
	if want := []netip.Addr{netip.MustParseAddr("91.198.174.7")}; !slices.Equal(confirmedOf(t, r), want) {
		t.Fatalf("stored confirmed addresses %v, want %v", confirmedOf(t, r), want)
	}
}

// A later confirmed resolution that differs protects new blocks only, and raises one alarm for the change.
func TestChangedAddressProtectsNewBlocksOnlyAndAlarmsOnce(t *testing.T) {
	ctx := context.Background()
	r, dns := hostPeer(t)
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	putDecision(t, r, "91.198.174.9/32", true, false)
	dns.set(t, "91.198.174.9")
	for range 3 {
		if err := r.m.refreshPeerAddrs(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if n := activeBlocksAt(t, r, "91.198.174.9/32"); n != 1 {
		t.Fatal("changed address adjusted an existing block")
	}
	if _, ok, err := r.m.Protection(ctx, "zone1", netip.MustParsePrefix("91.198.174.9/32"), true); err != nil || !ok {
		t.Fatalf("changed address does not protect new blocks: ok %v, err %v", ok, err)
	}
	if _, ok, err := r.m.Protection(ctx, "zone1", netip.MustParsePrefix("91.198.174.9/32"), false); err != nil || ok {
		t.Fatalf("changed address protects existing blocks: ok %v, err %v", ok, err)
	}
	if n := alarmsOf(t, r, "peer_address_changed"); n != 1 {
		t.Fatalf("%d alarms for one change, want 1", n)
	}
}

// More than maxPeerAddrs addresses for one name: the answer is ignored, what was confirmed stays, and it alarms.
func TestTooManyAddressesIgnoredAndAlarmed(t *testing.T) {
	ctx := context.Background()
	r, dns := hostPeer(t)
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	var many []string
	for i := range maxPeerAddrs + 1 {
		many = append(many, netip.AddrFrom4([4]byte{91, 198, 174, byte(i + 1)}).String())
	}
	dns.set(t, many...)
	for range 2 {
		if err := r.m.refreshPeerAddrs(ctx); err != nil {
			t.Fatal(err)
		}
	}
	if want := []netip.Addr{netip.MustParseAddr("91.198.174.7")}; !slices.Equal(confirmedOf(t, r), want) {
		t.Fatalf("confirmed addresses %v, want %v", confirmedOf(t, r), want)
	}
	if n := alarmsOf(t, r, "peer_addresses_too_many"); n != 1 {
		t.Fatalf("%d alarms for too many addresses, want 1", n)
	}
}

// Setting the endpoint again, also to the same value, clears the confirmation: the next two answers confirm anew.
func TestSettingEndpointAgainClearsConfirmation(t *testing.T) {
	ctx := context.Background()
	r, dns := hostPeer(t)
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	// The answer of the UpdatePeer that sets the endpoint is the first one after it.
	setEndpoint(t, r, "alpha:7443")
	if got := confirmedOf(t, r); len(got) != 0 {
		t.Fatalf("confirmation survived setting the endpoint: %v", got)
	}
	if err := r.m.refreshPeerAddrs(ctx); err != nil {
		t.Fatal(err)
	}
	if len(confirmedOf(t, r)) != 1 {
		t.Fatal("two answers after the endpoint was set did not confirm")
	}
}

// A literal address in the endpoint protects at once, as before.
func TestLiteralEndpointProtectsAtOnce(t *testing.T) {
	ctx := context.Background()
	r, _ := hostPeer(t)
	setEndpoint(t, r, "91.198.174.44:7443")
	if _, ok, err := r.m.Protection(ctx, "zone1", netip.MustParsePrefix("91.198.174.44/32"), false); err != nil || !ok {
		t.Fatalf("literal address not protected: ok %v, err %v", ok, err)
	}
}

// Two peers behind one host name are both confirmed, although only the first of them sees the set become confirmed.
func TestTwoPeersWithOneHostNameAreBothConfirmed(t *testing.T) {
	ctx := context.Background()
	r, dns := hostPeer(t)
	b := newFedNode(t, "beta", false)
	addPeer(t, r, b, "apply", recvAccept)
	dns.set(t, "91.198.174.7")
	setEndpoint(t, r, "alpha:7443")
	raw := "alpha:7444"
	if _, err := r.m.UpdatePeer(ctx, admin(), "beta", PeerChange{Endpoint: &raw}); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := r.m.refreshPeerAddrs(ctx); err != nil {
			t.Fatal(err)
		}
	}
	for _, id := range []string{"alpha", "beta"} {
		p, err := r.m.st.Peer(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		if addrs, err := storedAddrs(p.ConfirmedAddrs); err != nil || len(addrs) != 1 {
			t.Fatalf("%s: confirmed %v, %v", id, addrs, err)
		}
	}
}
