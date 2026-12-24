package ctl

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// fixture writes a file of the test with the given mode.
func fixture(t *testing.T, name, content string, mode os.FileMode) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), mode); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClientShowTakesZoneAndID(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `[{"client_id":"c1","kind":"client","status":"active","trust":1.5,"dry_run":false,"last_seen_ms":null,"last_addr":"192.0.2.7","address_alarm_open":false,"enforcer_report":null,"enforcer_unreachable":null}]`
	code, out, _ := f.run(t, "", "client", "show", "--zone", "z1", "c1")
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	f.wantRequest(t, "GET", "/api/v1/zones/z1/clients")
	if !strings.Contains(out, "client:      c1") {
		t.Fatalf("output %q", out)
	}
	if code, _, _ := f.run(t, "", "client", "show", "c1"); code != ExitUsage {
		t.Fatalf("without --zone: code %d", code)
	}
	if code, _, errw := f.run(t, "", "client", "show", "--zone", "z1", "nope"); code != ExitError || !strings.Contains(errw, "not found") {
		t.Fatalf("unknown client: code %d, %q", code, errw)
	}
}

func TestApproveTrustIsOptionalAndValidated(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 200, `{"cut":0,"lifted":0,"kept":0,"failed":0}`
	if code, _, _ := f.run(t, "", "client", "approve", "--zone", "z1", "c1"); code != 0 {
		t.Fatalf("plain approve: %d", code)
	}
	if r := f.wantRequest(t, "POST", "/api/v1/zones/z1/clients/c1/approve"); r.body != "{}" {
		t.Fatalf("body %q", r.body)
	}
	if code, _, _ := f.run(t, "", "client", "approve", "--zone", "z1", "--trust", "0.5", "c1"); code != 0 {
		t.Fatalf("trust 0.5: %d", code)
	}
	if r := f.last(t); r.body != `{"trust":0.5}` {
		t.Fatalf("body %q", r.body)
	}
	n := len(f.reqs)
	for _, bad := range []string{"0", "-0.1", "NaN", "inf", "abc", ""} {
		if code, _, _ := f.run(t, "", "client", "approve", "--zone", "z1", "--trust", bad, "c1"); code != ExitUsage {
			t.Errorf("trust %q: code %d", bad, code)
		}
	}
	if len(f.reqs) != n {
		t.Fatal("a refused trust reached the API")
	}
}

func TestApproveTakesAnExpectedAddress(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 200, `{"cut":1,"lifted":0,"kept":0,"failed":0}`
	if code, _, _ := f.run(t, "", "client", "approve", "--zone", "z1", "--expect-address", "203.0.113.7", "c1"); code != 0 {
		t.Fatalf("code %d", code)
	}
	if r := f.last(t); r.body != `{"expected_address":"203.0.113.7"}` {
		t.Fatalf("body %q", r.body)
	}
	if code, _, _ := f.run(t, "", "client", "approve", "--zone", "z1", "--expect-address", "nope", "c1"); code != ExitUsage {
		t.Fatalf("bad address: code %d", code)
	}
}

func TestProtectAddressRequiresAValidAddress(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	if code, _, _ := f.run(t, "", "client", "protect-address", "--zone", "z1", "--address", " 2001:DB8::0:1 ", "c1"); code != 0 {
		t.Fatalf("code %d", code)
	}
	if r := f.wantRequest(t, "POST", "/api/v1/zones/z1/clients/c1/protect-address"); r.body != `{"address":"2001:db8::1"}` {
		t.Fatalf("body %q", r.body)
	}
	for _, bad := range []string{"", "203.0.113", "203.0.113.7/32", "example.test", "1.2.3.4:80"} {
		if code, _, _ := f.run(t, "", "client", "protect-address", "--zone", "z1", "--address", bad, "c1"); code != ExitUsage {
			t.Errorf("address %q: code %d", bad, code)
		}
	}
	if code, _, _ := f.run(t, "", "client", "protect-address", "--zone", "z1", "c1"); code != ExitUsage {
		t.Fatalf("without --address: code %d", code)
	}
}

func TestDryRunSendsStateAndExpiry(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 204, ""
	if code, _, _ := f.run(t, "", "zone", "dry-run", "z1", "on", "--until", "2h"); code != 0 {
		t.Fatalf("code %d", code)
	}
	var body struct {
		Enabled bool  `json:"enabled"`
		UntilMs int64 `json:"until_ms"`
	}
	if err := json.Unmarshal([]byte(f.wantRequest(t, "PUT", "/api/v1/zones/z1/dry-run").body), &body); err != nil {
		t.Fatal(err)
	}
	if !body.Enabled || body.UntilMs <= 0 {
		t.Fatalf("body %+v", body)
	}
	if code, _, _ := f.run(t, "", "zone", "dry-run", "z1", "off"); code != 0 {
		t.Fatalf("off: %d", code)
	}
	if r := f.last(t); r.body != `{"enabled":false,"until_ms":null}` {
		t.Fatalf("off body %q", r.body)
	}
	if code, _, _ := f.run(t, "", "zone", "dry-run", "z1", "off", "--until", "2h"); code != ExitUsage {
		t.Fatalf("--until with off: code %d", code)
	}
}

func TestParsesRepresentativeCommands(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = "{}"
	valid := [][]string{
		{"zone", "list"},
		{"zone", "dry-run", "z", "on", "--until", "2h"},
		{"decision", "block", "--zone", "z", "1.2.3.4", "--ttl", "1h", "--reason", "x"},
		{"token", "create", "--zone", "z", "--kind", "bouncer", "--ttl", "15m"},
		{"api-token", "create", "--name", "ci", "--role", "viewer", "--scope", "master", "--ttl", "7d"},
		{"allowlist", "set", "--zone", "z", "f.txt"},
		{"master", "dry-run", "off"},
		{"stats", "--zone", "z"},
		{"audit", "--limit", "5"},
		{"user", "create", "--name", "a", "--role", "admin", "--scope", "master", "--password-file", "-"},
		{"user", "list"}, {"user", "delete", "a"}, {"user", "disable", "a"}, {"user", "enable", "a"},
		{"user", "totp-reset", "a"},
		{"known-service", "confirm", "cloudflare", "--hash", "abc"},
	}
	for _, args := range valid {
		if code, _, _ := f.run(t, "", append(args, "--yes")...); code == ExitUsage {
			t.Errorf("%v refused as usage", args)
		}
	}
	invalid := [][]string{
		{"--token", "swbt1.x.y", "zone", "list"},
		{"zone", "dry-run", "z", "maybe"},
		{"decision", "block", "--zone", "z", "1.2.3.4"},
		{"token", "create", "--zone", "z", "--kind", "x", "--ttl", "1h"},
		{"user", "create", "--name", "a", "--role", "admin", "--scope", "master"},
		{"user", "create", "--name", "a", "--role", "admin", "--scope", "master", "--password", "x"},
		{"zone", "frobnicate"},
		{"allowlist", "set"},
	}
	for _, args := range invalid {
		if code, _, _ := f.run(t, "", args...); code != ExitUsage {
			t.Errorf("%v: code %d, want usage", args, code)
		}
	}
	if code, _, _ := cli(t, ""); code != ExitUsage {
		t.Fatalf("no arguments: code %d", code)
	}
}

func TestParsesPeerCommands(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	offer := fixture(t, "offer.txt", "offer", 0o600)
	valid := [][]string{
		{"peer", "add", offer, "--role", "upstream_community", "--trust-level", "trusted", "--send-enabled", "true",
			"--receive-mode", "observe", "--operator-id", "op1", "--disabled"},
		{"peer", "list"}, {"peer", "show", "m2"}, {"peer", "remove", "m2"}, {"peer", "remove", "m2", "--keep-key"},
		{"peer", "disable", "m2"}, {"peer", "enable", "m2"}, {"peer", "withdraw", "m2"},
		{"peer", "update", "m2", "--canary", "true"}, {"community", "status"},
		{"peer", "update", "m2", "--receive-mode", "none", "--trust-score", "0.5"},
		{"peer", "update", "m2", "--endpoint", "h:7445"},
	}
	for _, args := range valid {
		if code, _, _ := f.run(t, "offer", append(args, "--yes")...); code == ExitUsage {
			t.Errorf("%v refused as usage", args)
		}
	}
	invalid := [][]string{
		{"peer", "add"}, {"peer", "show"}, {"peer", "add", offer, "--role", "boss"},
		{"peer", "add", offer, "--receive-mode", "maybe"}, {"peer", "update", "m2", "--send-enabled", "x"},
	}
	for _, args := range invalid {
		if code, _, _ := f.run(t, "", args...); code != ExitUsage {
			t.Errorf("%v: code %d, want usage", args, code)
		}
	}
}

func TestPeerRemoveKeepKeyFlag(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 204, ""
	f.run(t, "", "peer", "remove", "m2", "--yes")
	f.wantRequest(t, "DELETE", "/api/v1/peers/m2")
	f.run(t, "", "peer", "remove", "m2", "--keep-key", "--yes")
	f.wantRequest(t, "DELETE", "/api/v1/peers/m2?keep_key=true")
}

func TestAccessCreateTakesIdentityOnlyFromFileOrStdin(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 201, `{"account_id":"a-1"}`
	if code, out, _ := f.run(t, "a@b.example\n", "access", "create", "--identity-file", "-"); code != 0 || out != "a-1\n" {
		t.Fatalf("code %d, out %q", code, out)
	}
	if r := f.wantRequest(t, "POST", "/api/v1/access/accounts"); strings.Contains(r.body, "a@b.example") == false {
		t.Fatalf("identity not sent: %q", r.body)
	}
	if code, _, _ := f.run(t, "", "access", "create"); code != 0 {
		t.Fatalf("without identity: %d", code)
	}
	if code, _, _ := f.run(t, "", "access", "create", "--login-identity", "x@y.example"); code != ExitUsage {
		t.Fatalf("identity as argument: code %d", code)
	}
}

func TestTheIdentityOfABanOrLegacyAccountComesOnlyFromAFile(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 204, ""
	if code, _, _ := f.run(t, "a@b.example", "access", "remove", "a-1", "--ban", "--identity-file", "-", "--yes"); code != 0 {
		t.Fatalf("remove with ban: %d", code)
	}
	if r := f.wantRequest(t, "DELETE", "/api/v1/access/accounts/a-1?ban=true"); r.body != `{"login_identity":"a@b.example"}` {
		t.Fatalf("body %q", r.body)
	}
	if code, _, _ := f.run(t, "", "access", "remove", "a-1", "--identity-file", "-", "--yes"); code != ExitUsage {
		t.Fatalf("identity without ban: code %d", code)
	}
	if code, _, _ := f.run(t, "a@b.example", "access", "set-identity", "a-1", "-"); code != 0 {
		t.Fatalf("set-identity: %d", code)
	}
	f.wantRequest(t, "POST", "/api/v1/access/accounts/a-1/identity")
	if code, _, _ := f.run(t, "", "access", "set-identity", "a-1", "--identity", "a@b.example"); code != ExitUsage {
		t.Fatalf("identity flag: code %d", code)
	}
}

func TestAccessUnbanTakesIdentityOnlyFromFileOrStdin(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 204, ""
	if code, _, _ := f.run(t, "a@b.example\n", "access", "unban", "-", "--yes"); code != 0 {
		t.Fatalf("unban stdin: %d", code)
	}
	if r := f.wantRequest(t, "POST", "/api/v1/access/bans/unban"); r.body != `{"login_identity":"a@b.example"}` {
		t.Fatalf("body %q", r.body)
	}
	if code, _, _ := f.run(t, "", "access", "unban", "--yes"); code != ExitUsage {
		t.Fatalf("missing file: code %d", code)
	}
	if code, _, _ := f.run(t, "", "access", "unban", "--login-identity", "a@b.example", "--yes"); code != ExitUsage {
		t.Fatalf("identity flag: code %d", code)
	}
}

func TestCommunityJoinTakesTokenOnlyFromFileOrStdin(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 200, `{"account_id":"a-1","access_master_id":"am","community_master_id":"cm","grace_until_ms":1700000000000}`
	if code, _, _ := f.run(t, "swba1.secret\n", "community", "join", "--token-file", "-", "--send", "--receive-mode", "observe"); code != 0 {
		t.Fatalf("join: %d", code)
	}
	r := f.wantRequest(t, "POST", "/api/v1/community/join")
	var body map[string]any
	if err := json.Unmarshal([]byte(r.body), &body); err != nil {
		t.Fatal(err)
	}
	if body["token"] != "swba1.secret" || body["send_enabled"] != true || body["receive_mode"] != "observe" {
		t.Fatalf("body %v", body)
	}
	if code, _, _ := f.run(t, "", "community", "join", "swba1.abc"); code != ExitUsage {
		t.Fatalf("token as argument: code %d", code)
	}
	if code, _, _ := f.run(t, "", "community", "join"); code != ExitUsage {
		t.Fatalf("no token: code %d", code)
	}
}

func TestRejectsBadTokenFilePermissions(t *testing.T) {
	isolate(t)
	t.Setenv(tokenEnv, "")
	path := fixture(t, "token", testToken, 0o644)
	f := newFakeAPI(t)
	if code, _, _ := f.run(t, "", "--token-file", path, "zone", "list"); code != ExitError {
		t.Fatalf("group-readable token file: code %d", code)
	}
	if len(f.reqs) != 0 {
		t.Fatal("request sent with a token file that is readable by others")
	}
}

func TestDestructiveCommandsAskFirst(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 204, ""
	if code, _, errw := f.run(t, "n\n", "client", "remove", "--zone", "z", "c1"); code != ExitError || !strings.Contains(errw, "[y/N]") {
		t.Fatalf("refused answer: code %d, %q", code, errw)
	}
	if len(f.reqs) != 0 {
		t.Fatal("request sent after a refusal")
	}
	if code, _, _ := f.run(t, "y\n", "client", "remove", "--zone", "z", "c1"); code != 0 {
		t.Fatalf("yes: %d", code)
	}
	f.wantRequest(t, "DELETE", "/api/v1/zones/z/clients/c1")
	if code, _, _ := f.run(t, "", "client", "remove", "--zone", "z", "c1"); code != ExitError {
		t.Fatalf("no answer on stdin: code %d", code)
	}
	if code, _, _ := f.run(t, "", "client", "remove", "--zone", "z", "c2", "--yes"); code != 0 {
		t.Fatalf("--yes: %d", code)
	}
	f.wantRequest(t, "DELETE", "/api/v1/zones/z/clients/c2")
}

func TestPolicySetSendsTheFile(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 200, `{}`
	path := fixture(t, "policy.json", `{"max_trust":3}`, 0o600)
	if code, _, _ := f.run(t, "", "zone", "policy", "set", "z", path, "--yes"); code != 0 {
		t.Fatalf("code %d", code)
	}
	if r := f.wantRequest(t, "PUT", "/api/v1/zones/z/policy"); r.body != `{"max_trust":3}` {
		t.Fatalf("body %q", r.body)
	}
	bad := fixture(t, "bad.json", `{`, 0o600)
	if code, _, _ := f.run(t, "", "zone", "policy", "set", "z", bad, "--yes"); code != ExitError {
		t.Fatalf("invalid JSON: code %d", code)
	}
}

func TestZoneCreateSendsTheDefaultPolicyAsNull(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 201, `{"zone_id":"kunde-a"}`
	if code, out, _ := f.run(t, "", "zone", "create", "kunde-a"); code != 0 || out != "zone 'kunde-a' created\n" {
		t.Fatalf("code %d, %q", code, out)
	}
	if r := f.wantRequest(t, "POST", "/api/v1/zones"); r.body != `{"policy":null,"zone_id":"kunde-a"}` {
		t.Fatalf("body %q", r.body)
	}
}

func TestAllowlistSetSendsEntriesAndReason(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `{"entries":["192.0.2.0/24"],"adjust":{"cut":1,"lifted":0,"kept":0,"failed":0}}`
	path := fixture(t, "allow.txt", "# office\n192.0.2.0/24 # VPN\n\n", 0o600)
	if code, _, errw := f.run(t, "", "allowlist", "set", "--zone", "z", "--reason", "VPN", path, "--yes"); code != 0 {
		t.Fatalf("code %d", code)
	} else if !strings.Contains(errw, "cut 1") {
		t.Fatalf("no adjustment note: %q", errw)
	}
	if r := f.wantRequest(t, "PUT", "/api/v1/zones/z/allowlist"); r.body != `{"entries":["192.0.2.0/24"],"reason":"VPN"}` {
		t.Fatalf("body %q", r.body)
	}
	empty := fixture(t, "empty.txt", "# nothing\n", 0o600)
	f.run(t, "", "allowlist", "set", empty, "--yes")
	if r := f.last(t); r.body != `{"entries":[]}` {
		t.Fatalf("empty list body %q", r.body)
	}
	if code, _, _ := f.run(t, "", "allowlist", "get", "--zone", "z"); code != 0 {
		t.Fatal("get failed")
	}
	f.wantRequest(t, "GET", "/api/v1/zones/z/allowlist")
	f.run(t, "", "allowlist", "get")
	f.wantRequest(t, "GET", "/api/v1/allowlist/global")
}

func TestUserCreatePrintsTheSecretOnce(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 201, `{"user":{"name":"alice"},"totp_uri":"otpauth://totp/x","totp_secret":"BASE32SECRET"}`
	pw := fixture(t, "pw", "correct horse battery\n", 0o600)
	code, out, errw := f.run(t, "", "user", "create", "--name", "alice", "--role", "admin", "--scope", "master", "--password-file", pw)
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	if !strings.Contains(out, "totp_secret: BASE32SECRET") || !strings.Contains(errw, "shown only once") {
		t.Fatalf("out %q err %q", out, errw)
	}
	if r := f.wantRequest(t, "POST", "/api/v1/users"); !strings.Contains(r.body, `"password":"correct horse battery"`) {
		t.Fatalf("password not sent: %q", r.body)
	}
	if strings.Contains(out+errw, "correct horse") {
		t.Fatal("password printed")
	}
	f.reply = `{"totp_uri":"otpauth://totp/x","totp_secret":"NEW"}`
	f.code = 200
	if code, out, _ := f.run(t, "", "user", "totp-reset", "alice", "--yes"); code != 0 || !strings.Contains(out, "NEW") {
		t.Fatalf("totp-reset: %d %q", code, out)
	}
	f.wantRequest(t, "POST", "/api/v1/users/alice/totp-reset")
	if code, _, _ := f.run(t, "", "user", "create", "--name", "..", "--role", "admin", "--scope", "master", "--password-file", pw); code != ExitUsage {
		t.Fatalf("bad name: %d", code)
	}
}

func TestDecisionListPagesAndTableOutput(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `{"decisions":[{"decision_id":"d1","target":"203.0.113.5","action":"block","source":"local","origin":"m1","score":4.25,"expires_at_ms":1700000000000}],"next_after_version":7}`
	code, out, errw := f.run(t, "", "decision", "list", "--zone", "z", "--limit", "1", "--target", "203.0.113.5")
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	f.wantRequest(t, "GET", "/api/v1/zones/z/decisions?limit=1&target=203.0.113.5")
	if !strings.Contains(out, "d1") || !strings.Contains(out, "4.2") && !strings.Contains(out, "4.3") {
		t.Fatalf("table %q", out)
	}
	if !strings.Contains(errw, "--after-version 7") {
		t.Fatalf("no cursor: %q", errw)
	}
}

func TestServerTextIsEscapedInTables(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `{"decisions":[{"decision_id":"d1","target":"a\u001b[2Jb","action":"block"}]}`
	_, out, _ := f.run(t, "", "decision", "list", "--zone", "z")
	if strings.ContainsRune(out, 0x1b) || !strings.Contains(out, `\u001b`) {
		t.Fatalf("control character reached the terminal: %q", out)
	}
}

func TestJsonOutputIsTheRawAnswer(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `[{"zone_id":"z","dry_run":false,"version":3}]`
	code, out, _ := f.run(t, "", "--json", "zone", "list")
	if code != 0 || !strings.Contains(out, "\"zone_id\": \"z\"") {
		t.Fatalf("code %d, %q", code, out)
	}
	code, out, _ = f.run(t, "", "zone", "list", "--json")
	if code != 0 || !strings.Contains(out, "\"version\": 3") {
		t.Fatalf("option after the command: code %d, %q", code, out)
	}
}

func TestKnownServiceListShowsThePendingState(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `[{"name":"cloudflare","scope":"global","entries":10,"last_success_ms":1700000000000,"pending":{"hash":"abc","entries":12,"added":["192.0.2.0/24"],"removed":[],"ipv4_before":10,"ipv4_after":12}}]`
	code, out, _ := f.run(t, "", "known-service", "list")
	if code != 0 {
		t.Fatalf("code %d", code)
	}
	for _, want := range []string{"12 entries, +1 -0, hash abc", "cloudflare: IPv4 addresses 10 -> 12", "  added 192.0.2.0/24"} {
		if !strings.Contains(out, want) {
			t.Errorf("missing %q in %q", want, out)
		}
	}
}

func TestClientShowPrintsTheReportCountersStateAndCases(t *testing.T) {
	var c obj
	if err := json.Unmarshal([]byte(`{"client_id":"c1","kind":"client","status":"active","trust":1.5,"dry_run":false,
		"address_alarm_open":true,"confirmed_address":"192.0.2.7","covering_blocks":2,
		"enforcer_report":{"time_ms":1700000000000,"received_at_ms":1700000001000,"backend":"nftables","dry_run":true,
		"list_version":9,"fallback":false,"list_expired":true,"counters":{"immediate_blocked":4,"rejected_entries":2},
		"cases":[{"kind":"rejected_budget","target":"198.51.100.0/24","decision_id":"0909","time_ms":1700000000000}]}}`), &c); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := writeClientShow(&b, c); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"client:      c1", "alarm open", "backend nftables", "dry-run true", "list-version 9",
		"list-expired true", "immediate_blocked", "rejected_entries", "cases (1, oldest first):", "198.51.100.0/24"} {
		if !strings.Contains(b.String(), want) {
			t.Errorf("missing %q in:\n%s", want, b.String())
		}
	}
}

func TestClientShowWithoutReportSaysWhy(t *testing.T) {
	var c obj
	if err := json.Unmarshal([]byte(`{"client_id":"c2","kind":"client","status":"active","trust":1,"dry_run":false,
		"enforcer_report":null,"enforcer_unreachable":true}`), &c); err != nil {
		t.Fatal(err)
	}
	var b strings.Builder
	if err := writeClientShow(&b, c); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(b.String(), "no report") || !strings.Contains(b.String(), "unreachable at the last heartbeat") {
		t.Fatalf("%s", b.String())
	}
	if strings.Contains(b.String(), "cases (") {
		t.Fatal("cases without a report")
	}
}

func TestHelpIsGeneratedFromTheCommandTable(t *testing.T) {
	isolate(t)
	code, out, _ := cli(t, "", "help")
	if code != 0 {
		t.Fatalf("help: %d", code)
	}
	for _, c := range commands {
		if !strings.Contains(out, c.path) {
			t.Errorf("help misses %q", c.path)
		}
	}
	code, out, _ = cli(t, "", "zone", "policy", "set", "--help")
	if code != 0 || !strings.Contains(out, "usage: swarmblockctl zone policy set <zone> <file>") {
		t.Fatalf("command help: %d %q", code, out)
	}
}

func TestUnknownCommandExitsWithUsage(t *testing.T) {
	if code, _, errw := cli(t, "", "frobnicate"); code != ExitUsage || !strings.Contains(errw, "unknown command") {
		t.Fatalf("code %d, %q", code, errw)
	}
}

func TestEveryCommandHasAUniquePath(t *testing.T) {
	seen := map[string]bool{}
	for _, c := range commands {
		if seen[c.path] {
			t.Fatalf("duplicate %q", c.path)
		}
		seen[c.path] = true
		if c.build == nil {
			t.Fatalf("%q has no behaviour", c.path)
		}
	}
}

func TestClientListShowsAddressAlarmAndCoveringBlocks(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.reply = `[{"client_id":"c1","kind":"client","status":"active","trust":1.5,"dry_run":false,"last_seen_ms":null,` +
		`"last_addr":"192.0.2.7","address_alarm_open":true,"covering_blocks":2}]`
	code, out, errw := f.run(t, "", "client", "list", "--zone", "z1")
	if code != 0 {
		t.Fatalf("code %d: %q", code, errw)
	}
	if !strings.Contains(out, "ALARM") || !strings.Contains(out, "COVERING") ||
		!strings.Contains(out, "192.0.2.7  open") || !strings.HasSuffix(strings.TrimSpace(out), "open   2") {
		t.Fatalf("output %q", out)
	}
}

func TestKnownServiceListPrintsEveryPendingNetwork(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	var added []string
	for i := range 60 {
		added = append(added, fmt.Sprintf("%q", fmt.Sprintf("198.51.100.%d/32", i)))
	}
	f.reply = fmt.Sprintf(`[{"name":"a","scope":"zone","entries":1,"pending":{"hash":"h1","entries":60,`+
		`"added":[%s],"removed":[],"ipv4_before":0,"ipv4_after":1}},`+
		`{"name":"b","scope":"zone","entries":1,"pending":{"hash":"h2","entries":1,`+
		`"added":[],"removed":["192.0.2.2/32"],"ipv4_before":1,"ipv4_after":0}}]`, strings.Join(added, ","))
	code, out, errw := f.run(t, "", "known-service", "list")
	if code != 0 {
		t.Fatalf("code %d: %q", code, errw)
	}
	for i := range 60 {
		if want := fmt.Sprintf("  added 198.51.100.%d/32\n", i); !strings.Contains(out, want) {
			t.Fatalf("missing %q in %q", want, out)
		}
	}
	if !strings.Contains(out, "  removed 192.0.2.2/32\n") {
		t.Fatalf("second service missing: %q", out)
	}
}

// The data endpoint the access master chose is shown to the admin.
func TestCommunityJoinShowsDataEndpoint(t *testing.T) {
	isolate(t)
	f := newFakeAPI(t)
	f.code, f.reply = 200, `{"account_id":"a-1","access_master_id":"am","community_master_id":"cm","data_endpoint":"dp.example:7443","grace_until_ms":1700000000000}`
	code, out, _ := f.run(t, "swba1.secret\n", "community", "join", "--token-file", "-")
	if code != 0 {
		t.Fatalf("join: %d", code)
	}
	if !strings.Contains(out, "dp.example:7443") {
		t.Fatalf("output lacks the data endpoint:\n%s", out)
	}
}
