package master

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// blockReadFails is the store with the decision listing broken: the clients can still be read.
type blockReadFails struct {
	store.Store
}

func (blockReadFails) ListDecisions(context.Context, string, store.DecisionFilter, int64, uint64, int) ([]wire.Decision, error) {
	return nil, errors.New("disk on fire")
}

// A failed count of covering blocks does not hide the clients from the operator: the list comes out, without counts.
func TestClientAddressesSurviveFailedBlockCount(t *testing.T) {
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	if err := e.m.st.SetClientLastAddr(e.ctx, "z1", c.id, "93.184.216.9"); err != nil {
		t.Fatal(err)
	}
	if _, err := e.m.ManualBlock(e.ctx, operator(), "z1", netip.MustParsePrefix("93.184.216.0/24"), "test",
		time.Hour, false); err != nil {
		t.Fatal(err)
	}
	e.m.st = blockReadFails{e.m.st}
	as, err := e.m.ClientAddresses(e.ctx, operator(), "z1")
	if err != nil {
		t.Fatalf("list failed with the block count: %v", err)
	}
	if len(as) != 1 || as[0].ID != c.id || as[0].CoveringKnown || as[0].LastAddr != "93.184.216.9" {
		t.Fatalf("clients = %+v, want the client without a count", as)
	}
}
