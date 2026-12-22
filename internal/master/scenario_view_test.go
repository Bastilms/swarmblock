package master

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// defaultScenarios is the standard source of the repository: a valid package for every test here.
func defaultScenarios(t *testing.T) []byte {
	t.Helper()
	return readRepoFile(t, "../../scenarios/default.toml")
}

func TestSetScenariosStoresAndReportsThePackage(t *testing.T) {
	e := newEnv(t)
	if err := e.m.SetScenarios(e.ctx, admin(), defaultScenarios(t)); err != nil {
		t.Fatal(err)
	}
	p, err := e.m.CurrentScenarios()
	if err != nil {
		t.Fatal(err)
	}
	if p.Version != uint64(e.m.Now()/1000) || p.IssuedAtMs == 0 || len(p.Names) == 0 {
		t.Fatalf("package in force %+v", p)
	}
	if err := e.m.SetScenarios(e.ctx, admin(), defaultScenarios(t)); err != nil {
		t.Fatal(err)
	}
	if p2, _ := e.m.CurrentScenarios(); p2.Version != p.Version+1 {
		t.Fatalf("second package has version %d, want %d", p2.Version, p.Version+1)
	}
}

func TestInvalidScenarioSourceKeepsThePackageInForce(t *testing.T) {
	e := newEnv(t)
	if err := e.m.SetScenarios(e.ctx, admin(), defaultScenarios(t)); err != nil {
		t.Fatal(err)
	}
	before, _ := e.m.CurrentScenarios()
	for name, src := range map[string]string{
		"malformed":   "[[scenario",
		"unknown key": "[[scenario]]\nname = \"x\"\nnot_a_key = 1\n",
	} {
		err := e.m.SetScenarios(e.ctx, admin(), []byte(src))
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v, want ErrInvalid", name, err)
		}
		if p, _ := e.m.CurrentScenarios(); p.Version != before.Version || strings.Join(p.Names, ",") != strings.Join(before.Names, ",") {
			t.Errorf("%s changed the package in force: %+v", name, p)
		}
	}
	if e.auditCount(t, "scenarios.set") != 1 {
		t.Error("rejected sources must not be audited as changes")
	}
}

func TestScenarioSetIsAdminOnlyAndAudited(t *testing.T) {
	e := newEnv(t)
	if err := e.m.SetScenarios(e.ctx, operator(), defaultScenarios(t)); !errors.Is(err, ErrForbidden) {
		t.Fatalf("operator: %v, want ErrForbidden", err)
	}
	if p, _ := e.m.CurrentScenarios(); p.Version != 0 {
		t.Fatalf("refused change stored version %d", p.Version)
	}
	if err := e.m.SetScenarios(e.ctx, admin(), defaultScenarios(t)); err != nil {
		t.Fatal(err)
	}
	evs, err := e.m.st.AuditEvents(e.ctx, store.AuditFilter{Action: "scenarios.set"}, 10, 0)
	if err != nil || len(evs) != 1 {
		t.Fatalf("audit events %d, %v", len(evs), err)
	}
	var d map[string]any
	if err := json.Unmarshal(evs[0].Details, &d); err != nil {
		t.Fatal(err)
	}
	if d["actor_role"] != "admin" || d["version"] != float64(e.m.Now()/1000) {
		t.Fatalf("audit details %v", d)
	}
}

// TestScenarioPackageReachesConnectedClient: a client on its stream receives the signed package of the master.
func TestScenarioPackageReachesConnectedClient(t *testing.T) {
	e := newEnv(t)
	if err := e.m.SetScenarios(e.ctx, admin(), defaultScenarios(t)); err != nil {
		t.Fatal(err)
	}
	c := e.enroll("z1", store.KindClient)
	ch, stop, err := e.stream(c, "0")
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	for range 5 {
		msg := nextMsg(t, ch)
		if msg.Scenarios == nil {
			continue
		}
		var payload json.RawMessage
		if err := (sign.KeySet{e.keys.Public().KeyID(): e.keys.Public()}).Verify(sign.ContextScenarios,
			*msg.Scenarios, wire.MaxPackageBytes, &payload); err != nil {
			t.Fatalf("package signature: %v", err)
		}
		set, err := scenario.Decode(payload)
		if err != nil || set.Version != uint64(e.m.Now()/1000) || len(set.Scenarios) == 0 {
			t.Fatalf("package %+v: %v", set.Version, err)
		}
		return
	}
	t.Fatal("no scenario package on the stream")
}
