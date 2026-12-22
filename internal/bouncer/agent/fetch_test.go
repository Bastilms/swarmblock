package agent

import (
	"context"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// The wait after failed rounds grows from the interval to 16 intervals, with jitter of up to a quarter.
func TestBackoffGrowsAndCaps(t *testing.T) {
	iv := 30 * time.Second
	cases := []struct {
		name     string
		failures int
		u        float64
		want     time.Duration
	}{
		{"first failure waits the interval", 1, 0, iv},
		{"second failure doubles", 2, 0, 2 * iv},
		{"fourth failure", 4, 0, 8 * iv},
		{"capped at 16 intervals", 9, 0, 16 * iv},
		{"capped stays capped", 100, 0, 16 * iv},
		{"jitter adds up to a quarter", 2, 1, 2*iv + 2*iv/4},
		{"jitter zero", 3, 0, 4 * iv},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := backoff(iv, c.failures, c.u); got != c.want {
				t.Fatalf("backoff = %v, want %v", got, c.want)
			}
		})
	}
}

// newTestEngine is an engine of zone z1 with a fresh master key and no state file.
func newTestEngine(t *testing.T) *bouncer.Engine {
	t.Helper()
	kp, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	eng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: "z1", BouncerID: "a1", Master: kp.Public(), MaxParts: 100, MaxWide: 4})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

// The in-process send (Windows, no peer credentials) answers like the socket: errors come back as errors.
func TestInProcessSendRefusesBadRequests(t *testing.T) {
	a := &applier{eng: newTestEngine(t), kick: make(chan struct{}, 1)}
	for _, req := range []request{{Op: "bogus"}, {Op: opMessage}} {
		if _, err := a.send(context.Background(), req); err == nil {
			t.Fatalf("request %+v accepted", req)
		}
	}
	if rep, err := a.send(context.Background(), request{Op: opVersion}); err != nil || rep.Version != 0 {
		t.Fatalf("version request: %+v, %v", rep, err)
	}
}
