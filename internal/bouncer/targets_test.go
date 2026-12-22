package bouncer

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// fakeAPI records the requests of a test server and answers with the given handler.
type fakeAPI struct {
	mu   sync.Mutex
	reqs []recorded
}

type recorded struct {
	method, path, query, auth, target string
	body                              string
}

func (f *fakeAPI) serve(t *testing.T, h func(r recorded) (int, any)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		rec := recorded{method: r.Method, path: r.URL.Path, query: r.URL.RawQuery,
			auth: r.Header.Get("Authorization"), target: r.Header.Get("X-Amz-Target"), body: string(b)}
		f.mu.Lock()
		f.reqs = append(f.reqs, rec)
		f.mu.Unlock()
		status, out := h(rec)
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_ = json.NewEncoder(w).Encode(out)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func writeFile(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCloudflareListsOwnItemsAndSyncsWithBulkOperations(t *testing.T) {
	api := &fakeAPI{}
	srv := api.serve(t, func(r recorded) (int, any) {
		switch {
		case r.method == http.MethodGet && r.path == "/client/v4/accounts/acc/rules/lists/list/items" && !strings.Contains(r.query, "cursor"):
			return 200, map[string]any{"success": true, "result": []any{
				map[string]any{"id": "i1", "ip": "1.1.1.1", "comment": "swarmblock"},
				map[string]any{"id": "f1", "ip": "9.9.9.9", "comment": "someone else"},
			}, "result_info": map[string]any{"cursors": map[string]any{"after": "c2"}}}
		case r.method == http.MethodGet && strings.Contains(r.query, "cursor=c2"):
			return 200, map[string]any{"success": true, "result": []any{
				map[string]any{"id": "i2", "ip": "2.2.2.0/24", "comment": "swarmblock"},
			}, "result_info": map[string]any{"cursors": map[string]any{}}}
		case r.method == http.MethodDelete || r.method == http.MethodPost:
			return 200, map[string]any{"success": true, "result": map[string]any{"operation_id": "op1"}}
		case strings.HasSuffix(r.path, "/bulk_operations/op1"):
			return 200, map[string]any{"success": true, "result": map[string]any{"status": "completed"}}
		}
		return 404, map[string]any{"success": false, "errors": []any{map[string]any{"message": "no route " + r.path}}}
	})
	tok := writeFile(t, "cf.token", "tok-123\n")
	c, err := NewCloudflare("cf", "acc", "list", tok, 100, NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	c.base = srv.URL + "/client/v4"
	c.poll = 0
	want := prefixes(t, "1.1.1.1", "3.3.3.3")
	r, err := Reconcile(context.Background(), c, want, false)
	if err != nil {
		t.Fatal(err)
	}
	if r.Added != 1 || r.Removed != 1 || c.Foreign() != 1 {
		t.Fatalf("report = %+v foreign = %d", r, c.Foreign())
	}
	var deleted, posted string
	for _, q := range api.reqs {
		if q.method == http.MethodDelete {
			deleted = q.body
		}
		if q.method == http.MethodPost {
			posted = q.body
		}
		if q.auth != "Bearer tok-123" {
			t.Fatalf("authorization = %q", q.auth)
		}
	}
	if !strings.Contains(deleted, `"i2"`) || strings.Contains(deleted, "f1") {
		t.Errorf("delete body = %s: must remove i2 only", deleted)
	}
	if !strings.Contains(posted, `"ip":"3.3.3.3"`) || !strings.Contains(posted, `"comment":"swarmblock"`) {
		t.Errorf("post body = %s", posted)
	}
}

func TestCloudflareFailedBulkOperationIsAnError(t *testing.T) {
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		if r.method == http.MethodPost {
			return 200, map[string]any{"success": true, "result": map[string]any{"operation_id": "op"}}
		}
		return 200, map[string]any{"success": true, "result": map[string]any{"status": "failed", "error": "quota"}}
	})
	c, _ := NewCloudflare("cf", "acc", "list", writeFile(t, "t", "tok"), 100, NewMetrics())
	c.base, c.poll = srv.URL, 0
	if _, err := c.Apply(context.Background(), prefixes(t, "1.1.1.1"), nil); err == nil || !strings.Contains(err.Error(), "quota") {
		t.Fatalf("err = %v", err)
	}
}

func TestCloudflareMissingTokenFileIsReportedWithoutSecret(t *testing.T) {
	c, _ := NewCloudflare("cf", "acc", "list", filepath.Join(t.TempDir(), "none"), 100, NewMetrics())
	if _, err := c.List(context.Background()); err == nil {
		t.Fatal("missing token accepted")
	}
}

func TestAWSSyncsBothSetsWithLockTokensAndSignatures(t *testing.T) {
	api := &fakeAPI{}
	creds := writeFile(t, "aws", "aws_access_key_id = AKID\naws_secret_access_key = secret\n")
	srv := api.serve(t, func(r recorded) (int, any) {
		switch r.target {
		case "AWSWAF_20190729.GetIPSet":
			return 200, map[string]any{"LockToken": "lk1", "IPSet": map[string]any{"Addresses": []string{"1.2.3.4/32"},
				"Description": awsMarker(prefixes(t, "1.2.3.4"))}}
		case "AWSWAF_20190729.UpdateIPSet":
			return 200, map[string]any{"NextLockToken": "lk2"}
		}
		return 400, map[string]any{"__type": "unknown"}
	})
	v4 := &ipSetRef{Name: "v4", ID: "id4"}
	v6 := &ipSetRef{Name: "v6", ID: "id6"}
	a, err := NewAWSWAF("waf", "eu-central-1", "REGIONAL", creds, srv.URL, v4, v6, false, 100, NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	want := prefixes(t, "1.2.3.4", "5.6.7.8", "2001:db8::1")
	if _, err := Reconcile(context.Background(), a, want, false); err != nil {
		t.Fatal(err)
	}
	var updates []string
	for _, q := range api.reqs {
		if q.target == "AWSWAF_20190729.UpdateIPSet" {
			updates = append(updates, q.body)
		}
		if !strings.HasPrefix(q.auth, "AWS4-HMAC-SHA256 Credential=AKID/") {
			t.Fatalf("authorization = %q", q.auth)
		}
	}
	if len(updates) != 2 {
		t.Fatalf("updates = %d, want one per family", len(updates))
	}
	if !strings.Contains(updates[0], `"LockToken":"lk1"`) || !strings.Contains(updates[0], `"5.6.7.8/32"`) {
		t.Errorf("v4 update = %s", updates[0])
	}
	if !strings.Contains(updates[1], `"LockToken":"lk1"`) {
		t.Errorf("v6 update must use its own lock token: %s", updates[1])
	}
}

func TestAWSForeignEntriesNeedOwnership(t *testing.T) {
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		return 200, map[string]any{"LockToken": "lk", "IPSet": map[string]any{"Addresses": []string{"9.9.9.9/32"},
			"Description": "set by someone else"}}
	})
	creds := writeFile(t, "aws", "aws_access_key_id=AKID\naws_secret_access_key=secret\n")
	a, _ := NewAWSWAF("waf", "eu-central-1", "REGIONAL", creds, srv.URL, &ipSetRef{Name: "v4", ID: "1"}, nil, false, 100, NewMetrics())
	if _, err := a.List(context.Background()); err == nil {
		t.Fatal("foreign IP set accepted without take_ownership")
	}
	if a.Foreign() != 1 {
		t.Fatalf("foreign = %d", a.Foreign())
	}
	a.takeOwnership = true
	if _, err := a.List(context.Background()); err != nil {
		t.Fatalf("with take_ownership: %v", err)
	}
}

func TestAWSEmptySetNeedsNoConfirmation(t *testing.T) {
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		return 200, map[string]any{"LockToken": "lk", "IPSet": map[string]any{"Addresses": []string{}, "Description": ""}}
	})
	creds := writeFile(t, "aws", "aws_access_key_id=AKID\naws_secret_access_key=secret\n")
	a, _ := NewAWSWAF("waf", "eu-central-1", "REGIONAL", creds, srv.URL, &ipSetRef{Name: "v4", ID: "1"}, nil, false, 100, NewMetrics())
	if _, err := a.List(context.Background()); err != nil {
		t.Fatalf("empty set refused: %v", err)
	}
}

func TestAWSWithoutV6SetIPv6IsNotAccepted(t *testing.T) {
	a, _ := NewAWSWAF("waf", "eu-central-1", "REGIONAL", "", "http://127.0.0.1:1", &ipSetRef{Name: "v4", ID: "1"}, nil, false, 10, NewMetrics())
	if a.Accepts(prefixes(t, "2001:db8::/64")[0]) || !a.Accepts(prefixes(t, "1.2.3.4")[0]) {
		t.Fatal("wrong acceptance")
	}
}

func TestOPNsenseListsPagesAndAppliesChanges(t *testing.T) {
	api := &fakeAPI{}
	srv := api.serve(t, func(r recorded) (int, any) {
		switch {
		case strings.HasPrefix(r.path, "/api/firewall/alias_util/list/"):
			return 200, map[string]any{"rows": []any{map[string]any{"ip": "1.1.1.1"}, map[string]any{"ip": "2.2.2.0/24"}}, "rowCount": opnPageSize}
		case strings.HasPrefix(r.path, "/api/firewall/alias_util/add/"):
			return 200, map[string]any{"status": "done"}
		case strings.HasPrefix(r.path, "/api/firewall/alias_util/delete/"):
			return 200, map[string]any{"status": "failed"}
		}
		return 404, nil
	})
	creds := writeFile(t, "opn", "key=K\nsecret=S\n")
	o := &OPNsense{name: "fw", base: srv.URL, alias: "swb", credsFile: creds, max: 100, api: mustAPI(t)}
	cur, err := o.List(context.Background())
	if err != nil || len(cur) != 2 {
		t.Fatalf("list = %v, %v", cur, err)
	}
	done, err := o.Apply(context.Background(), prefixes(t, "3.3.3.3"), prefixes(t, "1.1.1.1"))
	if err != nil {
		t.Fatal(err)
	}
	if done.Added != 1 || done.Removed != 0 || done.Failed != 1 {
		t.Fatalf("applied = %+v", done)
	}
	if !slices.ContainsFunc(api.reqs, func(q recorded) bool { return strings.Contains(q.body, "3.3.3.3") }) {
		t.Fatal("add not sent")
	}
}

func TestOPNsenseConsecutiveFailuresDeferTheRest(t *testing.T) {
	calls := 0
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		calls++
		return 200, map[string]any{"status": "failed"}
	})
	creds := writeFile(t, "opn", "key=K\nsecret=S\n")
	o := &OPNsense{name: "fw", base: srv.URL, alias: "swb", credsFile: creds, max: 100, api: mustAPI(t)}
	many := prefixes(t, "1.1.1.1", "1.1.1.2", "1.1.1.3", "1.1.1.4", "1.1.1.5", "1.1.1.6", "1.1.1.7", "1.1.1.8",
		"1.1.1.9", "1.1.1.10", "1.1.1.11", "1.1.1.12", "1.1.1.13")
	done, err := o.Apply(context.Background(), many, nil)
	if err == nil {
		t.Fatal("all failed but no error")
	}
	if calls != opnMaxConsecFailed || done.Deferred != 3 {
		t.Fatalf("calls = %d, deferred = %d", calls, done.Deferred)
	}
}

func mustAPI(t *testing.T) *apiClient {
	t.Helper()
	c, err := newAPIClient("test", "", NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	return c
}
