package ctl

import (
	"encoding/json"
	"strings"
	"testing"
)

// TestScenarioSetSendsTheSourceAndShowReadsThePackage checks the request of scenario set and the output of show.
func TestScenarioSetSendsTheSourceAndShowReadsThePackage(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	const src = "[[scenario]]\nname = \"ssh-bruteforce\"\n"
	path := fixture(t, "scen.toml", src, 0o600)
	f.reply = `{"version":3,"issued_at_ms":1700000000000,"scenarios":["ssh-bruteforce"]}`
	if code, _, errw := f.run(t, "", "scenario", "set", path, "--yes"); code != 0 {
		t.Fatalf("scenario set: %d %s", code, errw)
	}
	r := f.wantRequest(t, "PUT", "/api/v1/scenarios")
	var body struct {
		Source string `json:"source"`
	}
	if err := json.Unmarshal([]byte(r.body), &body); err != nil || body.Source != src {
		t.Fatalf("body %q: %v", r.body, err)
	}

	f.reply = `{"version":3,"issued_at_ms":1700000000000,"scenarios":["ssh-bruteforce","http-auth-flood"]}`
	code, out, _ := f.run(t, "", "scenario", "show")
	if code != 0 || !strings.Contains(out, "version: 3") || !strings.Contains(out, "scenarios: ssh-bruteforce, http-auth-flood") {
		t.Fatalf("scenario show: %d %q", code, out)
	}
	f.wantRequest(t, "GET", "/api/v1/scenarios")
}

// TestScenarioSetShowsRefusals checks that a source the master refuses is a failed command.
func TestScenarioSetShowsRefusals(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	path := fixture(t, "bad.toml", "[[scenario", 0o600)
	f.code, f.reply = 422, `{"error":"unprocessable","message":"malformed: toml"}`
	if code, _, errw := f.run(t, "", "scenario", "set", path, "--yes"); code == 0 || !strings.Contains(errw, "malformed") {
		t.Fatalf("refusal: code %d, stderr %q", code, errw)
	}
}
