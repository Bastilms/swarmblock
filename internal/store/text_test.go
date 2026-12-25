package store

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// specialScenarios are legal names with quotes, a backslash, umlauts and an emoji. They must survive the JSON
// queries of the database.
var specialScenarios = []string{`ssh "brute" force`, `back\slash`, "Überprüfung-日本", "emoji-🚨"}

func TestValidText(t *testing.T) {
	for _, tc := range []struct {
		name string
		s    string
		want bool
	}{
		{"ascii", "ssh-bruteforce", true},
		{"special characters", specialScenarios[0] + specialScenarios[1] + specialScenarios[2] + specialScenarios[3], true},
		{"NUL", "ssh\x00", false},
		{"newline", "ssh\nbrute", false},
		{"DEL", "ssh\x7f", false},
		{"invalid UTF-8", "ssh\xff", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ValidText(tc.s); got != tc.want {
				t.Fatalf("ValidText(%q) = %v, want %v", tc.s, got, tc.want)
			}
		})
	}
}

func TestCheckRelayJSONRefusesNUL(t *testing.T) {
	for _, tc := range []struct {
		name string
		raw  string
		bad  bool
	}{
		{"object", `{"hops":[{"key_id":"ab"}]}`, false},
		{"special characters", `{"hops":[{"key_id":"\"\\ü😀"}]}`, false},
		{"NUL escape", `{"hops":[{"key_id":"a\u0000"}]}`, true},
		{"raw NUL byte", "{\"hops\":\"a\x00\"}", true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := checkRelayJSON([]byte(tc.raw))
			if tc.bad != errors.Is(err, ErrInvalid) {
				t.Fatalf("checkRelayJSON = %v, want refused: %v", err, tc.bad)
			}
		})
	}
}

func TestPrepareRefusesNUL(t *testing.T) {
	for _, tc := range []struct {
		name string
		edit func(*wire.Decision)
	}{
		{"origin", func(d *wire.Decision) { d.Origin = "m\x001" }},
		{"scenario", func(d *wire.Decision) { d.Scenarios = []string{"ssh\x00"} }},
		{"second scenario", func(d *wire.Decision) { d.Scenarios = []string{"ssh", "x\x00"} }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			d := dec(1, "203.0.113.7/32", wire.Block, 1<<40)
			d.Scenarios = []string{"ssh"}
			tc.edit(&d)
			if _, err := prepare("zone1", d); !errors.Is(err, ErrInvalid) {
				t.Fatalf("prepare: %v, want ErrInvalid", err)
			}
			st := openStore(t)
			newZone(t, st, "zone1")
			if _, err := st.PutDecision(context.Background(), "zone1", d, nil, nil); !errors.Is(err, ErrInvalid) {
				t.Fatalf("PutDecision: %v, want ErrInvalid", err)
			}
		})
	}
}

func TestPrepareKeepsSpecialCharacters(t *testing.T) {
	d := dec(1, "203.0.113.7/32", wire.Block, 1<<40)
	d.Scenarios = specialScenarios
	if _, err := prepare("zone1", d); err != nil {
		t.Fatalf("prepare: %v", err)
	}
}

func TestStartRxRunRefusesControlCharacters(t *testing.T) {
	st := openStore(t)
	if err := st.StartRxRun(context.Background(), "beta", "run\x00"); !errors.Is(err, ErrInvalid) {
		t.Fatalf("StartRxRun: %v, want ErrInvalid", err)
	}
}

// A decision with special characters in its scenarios is stored, read by the JSON queries, withdrawn and resynced.
func TestSpecialScenarioNamesSurviveJSONQueries(t *testing.T) {
	ctx := context.Background()
	st := openStore(t)
	newZone(t, st, "zone1")
	d := dec(1, "203.0.113.7/32", wire.Block, now+3_600_000)
	d.Shareable = true
	d.Scenarios = specialScenarios
	put(t, st, "zone1", d)

	var origin, shareable string
	if err := st.(*sqlStore).r.QueryRowContext(ctx,
		`SELECT json_extract(body, '$.origin'), json_type(body, '$.shareable') FROM decisions WHERE zone = ?`,
		"zone1").Scan(&origin, &shareable); err != nil {
		t.Fatal(err)
	}
	if origin != "m1" || shareable != "true" {
		t.Fatalf("json_extract/json_type = %q, %q", origin, shareable)
	}
	shared, err := st.ShareableAfter(ctx, "zone1", "", now, 10)
	if err != nil || len(shared) != 1 {
		t.Fatalf("ShareableAfter: %v, %d rows", err, len(shared))
	}
	var got wire.Decision
	if err := json.Unmarshal(shared[0].Body, &got); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got.Scenarios, specialScenarios) {
		t.Fatalf("scenarios = %q, want %q", got.Scenarios, specialScenarios)
	}

	if _, err := st.RemoveDecision(ctx, "zone1", d.ID, now+1, nil); err != nil {
		t.Fatal(err)
	}
	entries, err := st.Outbox(ctx, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	removed := false
	for _, e := range entries {
		removed = removed || (e.Kind == OutboxRemove && e.DecisionID == d.ID)
	}
	if !removed {
		t.Fatal("withdrawal not in the outbox")
	}

	ev := AuditEvent{AtMs: 1, Actor: "t", Action: "a", Details: json.RawMessage("{}")}
	if err := st.PutPeer(ctx, testPeer("beta"), ev); err != nil {
		t.Fatal(err)
	}
	pd := wire.Decision{ID: peerDecisionID, Target: prefixOf("203.0.113.8/32"), Action: wire.Block,
		Source: wire.Peer, CreatedAtMs: 1, ExpiresAtMs: 1 << 40, Origin: "alpha", Scenarios: specialScenarios}
	if ok, err := st.AdoptPeerDecision(ctx, "zone1", pd, "beta", []byte(`{}`), ev); err != nil || !ok {
		t.Fatalf("adopt: %v, %v", ok, err)
	}
	if err := st.StartRxRun(ctx, "beta", "run1"); err != nil {
		t.Fatal(err)
	}
	if refs, err := st.ActiveFromUnlisted(ctx, "beta"); err != nil || len(refs) != 1 {
		t.Fatalf("resync: %v, %v, want the unlisted decision", refs, err)
	}
}
