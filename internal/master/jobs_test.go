package master

import (
	"crypto/sha256"
	"encoding/base64"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Expiry removes a block at its own expiry; the stream learns it from its cursor as a removal.
func TestExpiryIsSeenAsRemovalByDelta(t *testing.T) {
	e := newEnv(t)
	target := netip.MustParsePrefix("93.184.216.0/24")
	if _, err := e.m.ManualBlock(e.ctx, admin(), "z1", target, "r", time.Hour, false); err != nil {
		t.Fatal(err)
	}
	before, err := e.m.st.Snapshot(e.ctx, "z1", e.m.Now())
	if err != nil {
		t.Fatal(err)
	}
	e.clock.Add(2 * time.Hour)
	if err := e.m.expireJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	d, err := e.m.st.ChangesSince(e.ctx, "z1", before.Version)
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Changes) != 1 || d.Changes[0].Decision != nil {
		t.Fatalf("changes after expiry = %+v, want one removal", d.Changes)
	}
}

// A list refresh gives the zone a new version without a change, so the lists get a new valid_until.
func TestListRefreshBumpsVersion(t *testing.T) {
	e := newEnv(t)
	before, err := e.m.st.Zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if err := e.m.refreshListsJob(e.ctx); err != nil {
		t.Fatal(err)
	}
	after, err := e.m.st.Zone(e.ctx, "z1")
	if err != nil {
		t.Fatal(err)
	}
	if after.Version <= before.Version {
		t.Fatalf("version %d after refresh, was %d", after.Version, before.Version)
	}
}

// The scenario package is signed by the master key and verifies only against it.
func TestScenarioPackageSignsAndVerifies(t *testing.T) {
	e := newEnv(t)
	src := readRepoFile(t, "../../scenarios/default.toml")
	signed, err := SignScenarioSource(e.keys, src, 3, e.m.Now())
	if err != nil {
		t.Fatal(err)
	}
	set, err := VerifyScenarioPackage(e.keys.Public(), signed)
	if err != nil {
		t.Fatal(err)
	}
	if set.Version != 3 || len(set.Scenarios) == 0 {
		t.Fatalf("set = version %d, %d scenarios", set.Version, len(set.Scenarios))
	}
	other, err := newEnvKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyScenarioPackage(other.Public(), signed); err == nil {
		t.Fatal("package verified against another master key")
	}
}

// Tokens of the admin API are stored as hashes; the secret is returned once.
func TestAdminTokenIsStoredAsRole(t *testing.T) {
	e := newEnv(t)
	secret, err := CreateAdminToken(e.ctx, e.m.st, "first", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(secret, ".")
	if len(parts) != 3 || parts[0] != "swbt1" {
		t.Fatalf("token %q is not swbt1.<id>.<secret>", secret)
	}
	toks, err := e.m.st.APITokens(e.ctx)
	if err != nil || len(toks) != 1 || toks[0].Role != store.RoleAdmin || toks[0].ID != parts[1] {
		t.Fatalf("tokens = %+v, %v", toks, err)
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(raw) != 32 || sha256.Sum256(raw) != toks[0].Hash {
		t.Fatalf("secret does not match the stored hash: %v", err)
	}
}
