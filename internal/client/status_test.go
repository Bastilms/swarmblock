package client

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// TestStatusTextShowsAlarmsFirst: each alarm line appears only while its condition holds, and the counters are in
// the JSON form only.
func TestStatusTextShowsAlarmsFirst(t *testing.T) {
	s := &ipc.Status{
		EnforcerReport: wire.EnforcerReport{Backend: "nft\x1b[31m", DryRun: true, ListVersion: 7,
			DrySources: []wire.DrySource{wire.DryLocal, wire.DryZone}, Fallback: true,
			Counters: map[string]int64{"sync_errors": 2, "forwards_accepted": 5}},
		ControlExpired: true, ListState: "expired", MasterReachable: false,
		Extra: []string{"203.0.113.5", "bad\nline"},
	}
	text, err := renderStatus(s, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"backend: nft\\u{1b}[31m\n",
		"dry run: active\n",
		"dry run sources: local, zone\n",
		"alarms:\n  - dry-run control information expired (master unreachable)\n" +
			"  - fallback: the most recent valid state is enforced\n" +
			"  - blocklist expired\n" +
			"  - master unreachable: no valid signed message within the silence limit\n" +
			"  - enforcer had sync errors\n",
		"blocklist state: expired\n",
		"blocklist version: 7\n",
		"additionally protected master addresses:\n  - 203.0.113.5\n  - bad\\u{a}line\n",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
	if strings.Contains(text, "maximum duration") || strings.Contains(text, "forwards_accepted") {
		t.Errorf("inactive alarm or counter in the text:\n%s", text)
	}
	if strings.Contains(text, "\x1b") {
		t.Errorf("control character not escaped:\n%s", text)
	}
}

// TestStatusWithoutAlarms: a healthy enforcer shows no alarm and says so.
func TestStatusWithoutAlarms(t *testing.T) {
	s := &ipc.Status{EnforcerReport: wire.EnforcerReport{Backend: "nft"}, ListState: "valid", MasterReachable: true}
	text, err := renderStatus(s, false)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"alarms: none\n", "dry run sources: none\n", "additionally protected master addresses: none\n"} {
		if !strings.Contains(text, want) {
			t.Errorf("text lacks %q:\n%s", want, text)
		}
	}
}

// TestStatusJSONHasCountersAndReachability: the JSON form is one object with every counter and the alarm inputs.
func TestStatusJSONHasCountersAndReachability(t *testing.T) {
	s := &ipc.Status{EnforcerReport: wire.EnforcerReport{Backend: "nft",
		Counters: map[string]int64{"sync_errors": 1, "receiver_evicted": 3}}, MasterReachable: true}
	out, err := renderStatus(s, true)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(out, "\n") != 1 {
		t.Fatalf("JSON is not one line: %q", out)
	}
	var v struct {
		MasterReachable bool             `json:"master_reachable"`
		Counters        map[string]int64 `json:"counters"`
	}
	if err := json.Unmarshal([]byte(out), &v); err != nil {
		t.Fatal(err)
	}
	if !v.MasterReachable || v.Counters["receiver_evicted"] != 3 || v.Counters["sync_errors"] != 1 {
		t.Fatalf("JSON fields: %+v", v)
	}
}

// TestStatusErrorsNameTheServiceUser: an unreachable enforcer and a refusal are errors; the refusal detail is
// escaped, and the unreachable case names the user to run the command as.
func TestStatusErrorsNameTheServiceUser(t *testing.T) {
	cfg := Config{EnforcerSocket: filepath.Join(t.TempDir(), "missing.sock"), ServiceUser: "swarmblock"}
	if _, err := Status(context.Background(), cfg, false); err == nil || !strings.Contains(err.Error(), "run as swarmblock") {
		t.Fatalf("unreachable enforcer: %v", err)
	}

	sock := filepath.Join(t.TempDir(), "run", "e.sock")
	srv, err := ipc.Listen(sock, uint32(os.Getuid()), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = srv.Serve(ctx, func(context.Context, ipc.Request) ipc.Response {
			return ipc.Response{Outcome: ipc.RejectedInvalid, Detail: "bad\x07detail"}
		})
	}()
	cfg.EnforcerSocket = sock
	_, err = Status(ctx, cfg, false)
	if err == nil || !strings.Contains(err.Error(), "refused") || !strings.Contains(err.Error(), `bad\u{7}detail`) {
		t.Fatalf("refusal: %v", err)
	}
}
