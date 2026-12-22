package master

import (
	"net/netip"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// vote is a test vote of voter whose origin and delivering master have the given identity keys.
func vote(voter, originKey, senderKey string, weight float64, single bool, seen int64) store.Report {
	return store.Report{Voter: voter, OriginKey: originKey, SenderKey: senderKey, Weight: weight, Single: single,
		SeenMs: seen, ExpiresMs: 1 << 40}
}

func TestPeerVerdict(t *testing.T) {
	pol := scoring.PeerPolicy{KPeer: 2, TPeer: 1}
	cases := []struct {
		name    string
		reports []store.Report
		want    bool
	}{
		{"two independent voters", []store.Report{
			vote("op:a", "id:a", "id:a", 0.5, false, 1), vote("op:b", "id:b", "id:b", 0.5, false, 1)}, true},
		{"one voter is not enough", []store.Report{vote("op:a", "id:a", "id:a", 2, false, 1)}, false},
		{"weight below t_peer", []store.Report{
			vote("op:a", "id:a", "id:a", 0.4, false, 1), vote("op:b", "id:b", "id:b", 0.4, false, 1)}, false},
		{"single sources never count as voters", []store.Report{
			vote("op:a", "id:a", "id:a", 0.1, true, 1), vote("op:b", "id:b", "id:b", 0.1, true, 1)}, false},
		{"a single source adds to a real voter", []store.Report{
			vote("op:a", "id:a", "id:a", 0.6, false, 1), vote("op:b", "id:b", "id:b", 0.1, true, 1)}, false},
		{"single source with a second voter", []store.Report{
			vote("op:a", "id:a", "id:a", 0.6, false, 1), vote("op:b", "id:b", "id:b", 0.6, false, 1),
			vote("op:c", "id:c", "id:c", 0.1, true, 1)}, true},
		{"one origin operator under two voters is one vote", []store.Report{
			vote("op:a", "op:x", "id:s1", 0.6, false, 1), vote("op:b", "op:x", "id:s2", 0.6, false, 1)}, false},
		{"relayed copy shares the sender with the origin's own vote", []store.Report{
			vote("id:a", "id:a", "id:c", 0.6, false, 1), vote("id:c", "id:c", "id:c", 0.6, false, 1)}, false},
		{"origin reporting itself is independent of its relayed vote", []store.Report{
			vote("id:c", "id:c", "id:c", 0.6, false, 1), vote("id:a", "id:a", "id:a", 0.6, false, 1)}, true},
	}
	for _, c := range cases {
		if _, got := peerVerdict(c.reports, pol); got != c.want {
			t.Errorf("%s: quorum = %v, want %v", c.name, got, c.want)
		}
	}
	// A single source never counts towards k_peer, even when the weight sum reaches t_peer.
	low := scoring.PeerPolicy{KPeer: 2, TPeer: 0.5}
	if _, ok := peerVerdict([]store.Report{
		vote("op:a", "id:a", "id:a", 0.6, false, 1), vote("op:b", "id:b", "id:b", 0.1, true, 1)}, low); ok {
		t.Error("a single source counted as the second voter at t_peer")
	}
}

// The lead is the strongest vote that is not a single source, then the newest: its decision is adopted.
func TestPeerVerdictLeadIsStrongestThenNewest(t *testing.T) {
	pol := scoring.PeerPolicy{KPeer: 1, TPeer: 0.5}
	reports := []store.Report{
		vote("op:a", "id:a", "id:a", 0.6, false, 5),
		vote("op:b", "id:b", "id:b", 1, false, 3),
		vote("op:c", "id:c", "id:c", 1, false, 4),
		vote("op:d", "id:d", "id:d", 2, true, 9),
	}
	lead, ok := peerVerdict(reports, pol)
	if !ok || lead.Voter != "op:c" {
		t.Fatalf("lead = %+v, %v; want the newest of the strongest non-single votes, op:c", lead, ok)
	}
}

func TestPeerExternalIsCappedAndIgnoresExpired(t *testing.T) {
	m := &Master{fed: newFederation(newMetrics())}
	pol := scoring.DefaultPolicy()
	z := &zoneRT{id: "zone1", policy: pol}
	key := netip.MustParsePrefix("91.198.174.0/24")
	now := int64(1_000)
	f := m.fed
	f.agg["zone1"] = map[netip.Prefix]map[string]aggEntry{key: {
		"alpha": {count: 10, trust: 1, expires: now + 1},
		"beta":  {count: 10, trust: 1, expires: now + 1},
	}}
	// Two full counts at weight 0.5 make 1.0, the cap of the default policy.
	if got := m.peerExternal(z, key, now); got != pol.Peer.AggregateMaxScore {
		t.Fatalf("external = %g, want the cap %g", got, pol.Peer.AggregateMaxScore)
	}
	f.agg["zone1"][key]["gamma"] = aggEntry{count: 10, trust: 1, expires: now + 1}
	if got := m.peerExternal(z, key, now); got != pol.Peer.AggregateMaxScore {
		t.Fatalf("a third peer raised the capped score to %g", got)
	}
	if got := m.peerExternal(z, key, now+5); got != 0 {
		t.Fatalf("expired aggregates still count: %g", got)
	}
	for _, c := range []struct {
		count int
		want  float64
	}{{0, 0}, {5, 0.5}, {20, 1}} {
		if got := countFactor(c.count); got != c.want {
			t.Errorf("countFactor(%d) = %g, want %g", c.count, got, c.want)
		}
	}
}
