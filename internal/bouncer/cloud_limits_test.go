package bouncer

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"
)

// A transient error (429, 5xx) is retried with backoff until the call answers; the caller sees the answer.
func TestAPIRetriesTransientErrorsThenAnswers(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if calls.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	c := mustAPI(t)
	status, body, err := c.do(context.Background(), func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, srv.URL, nil)
	})
	if err != nil || status != http.StatusOK || string(body) != "ok" || calls.Load() != 3 {
		t.Fatalf("status %d, body %q, %v after %d calls", status, body, err, calls.Load())
	}
}

// After the attempt limit the call fails with an error that names the attempts.
func TestAPIGivesUpAfterTheAttemptLimit(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	_, _, err := mustAPI(t).do(context.Background(), func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, srv.URL, nil)
	})
	if err == nil || !strings.Contains(err.Error(), fmt.Sprintf("giving up after %d attempts", apiAttempts)) {
		t.Fatalf("err = %v", err)
	}
	if int(calls.Load()) != apiAttempts {
		t.Fatalf("calls = %d, want %d", calls.Load(), apiAttempts)
	}
}

// Client errors are answers, not transient errors: they are returned at once and not retried.
func TestAPIDoesNotRetryClientErrors(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusBadRequest)
		_, _ = io.WriteString(w, `{"__type":"WAFInvalidParameterException"}`)
	}))
	defer srv.Close()
	status, body, err := mustAPI(t).do(context.Background(), func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, srv.URL, nil)
	})
	if err != nil || status != http.StatusBadRequest || !strings.Contains(string(body), "WAFInvalid") || calls.Load() != 1 {
		t.Fatalf("status %d, %v after %d calls", status, err, calls.Load())
	}
}

// An answer above the size limit is refused as it is read, and is not retried.
func TestAPIRefusesOversizedAnswersAtOnce(t *testing.T) {
	var calls atomic.Int32
	chunk := make([]byte, 1<<20)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		for i := 0; i <= apiMaxResponse>>20; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	defer srv.Close()
	_, body, err := mustAPI(t).do(context.Background(), func() (*http.Request, error) {
		return http.NewRequest(http.MethodGet, srv.URL, nil)
	})
	if err == nil || !strings.Contains(err.Error(), "too large") || body != nil || calls.Load() != 1 {
		t.Fatalf("err %v, %d bytes, %d calls", err, len(body), calls.Load())
	}
}

// An OPNsense alias whose server repeats its last page is refused at the second page.
func TestOPNsenseRepeatedPageIsAborted(t *testing.T) {
	var calls atomic.Int32
	full := make([]any, opnPageSize)
	for i := range full {
		full[i] = map[string]any{"ip": "1.1.1.1"}
	}
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		calls.Add(1)
		return 200, map[string]any{"rows": full, "rowCount": opnPageSize, "total": 3 * opnPageSize}
	})
	creds := writeFile(t, "opn", "key=K\nsecret=S\n")
	o := &OPNsense{name: "fw", base: srv.URL, alias: "swb", credsFile: creds, max: 100, api: mustAPI(t)}
	if _, err := o.List(context.Background()); err == nil || !strings.Contains(err.Error(), "repeats a page") {
		t.Fatalf("err = %v", err)
	}
	if calls.Load() != 2 {
		t.Fatalf("calls = %d, want 2", calls.Load())
	}
}

// OPNsense makes at most opnMaxChanges write calls per run; the rest is reported as deferred.
func TestOPNsenseBudgetDefersTheRest(t *testing.T) {
	var calls atomic.Int32
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		calls.Add(1)
		return 200, map[string]any{"status": "done"}
	})
	creds := writeFile(t, "opn", "key=K\nsecret=S\n")
	api := mustAPI(t)
	api.limiter = rate.NewLimiter(rate.Inf, 1)
	o := &OPNsense{name: "fw", base: srv.URL, alias: "swb", credsFile: creds, max: 10000, api: api}
	var many []string
	for i := range opnMaxChanges + 10 {
		many = append(many, fmt.Sprintf("10.%d.%d.%d", i/65536%256, i/256%256, i%256))
	}
	done, err := o.Apply(context.Background(), prefixes(t, many...), nil)
	if err != nil {
		t.Fatal(err)
	}
	if int(calls.Load()) != opnMaxChanges || done.Added != opnMaxChanges || done.Deferred != 10 {
		t.Fatalf("calls %d, applied %+v", calls.Load(), done)
	}
}

// A Cloudflare list whose cursor never changes is refused at once, instead of running to the page limit.
func TestCloudflareRepeatedCursorIsAborted(t *testing.T) {
	var calls atomic.Int32
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		calls.Add(1)
		return 200, map[string]any{"success": true, "result": []any{map[string]any{"ip": "1.1.1.1", "id": "a"}},
			"result_info": map[string]any{"cursors": map[string]any{"after": "same"}}}
	})
	tok := writeFile(t, "cf", "token-value\n")
	c := &Cloudflare{name: "cf", accountID: "acc", listID: "list", tokenFile: tok, base: srv.URL, max: 100, api: mustAPI(t)}
	if _, err := c.List(context.Background()); err == nil {
		t.Fatal("repeated cursor accepted")
	}
	if calls.Load() > 2 {
		t.Fatalf("calls = %d, want at most 2", calls.Load())
	}
}

// Thousands of pages without an end are cut off at the page limit.
func TestCloudflareEndlessPaginationIsAborted(t *testing.T) {
	var calls atomic.Int32
	srv := (&fakeAPI{}).serve(t, func(r recorded) (int, any) {
		n := calls.Add(1)
		return 200, map[string]any{"success": true, "result": []any{map[string]any{"ip": "1.1.1.1", "id": "a"}},
			"result_info": map[string]any{"cursors": map[string]any{"after": fmt.Sprint("c", n)}}}
	})
	tok := writeFile(t, "cf", "token-value\n")
	api := mustAPI(t)
	api.limiter = rate.NewLimiter(rate.Inf, 1)
	c := &Cloudflare{name: "cf", accountID: "acc", listID: "list", tokenFile: tok, base: srv.URL, max: 100, api: api}
	start := time.Now()
	if _, err := c.List(context.Background()); err == nil || !strings.Contains(err.Error(), "pages") {
		t.Fatalf("err = %v", err)
	}
	if int(calls.Load()) != cfMaxPages {
		t.Fatalf("calls = %d, want %d (%s)", calls.Load(), cfMaxPages, time.Since(start))
	}
}

// A lock conflict of AWS WAF is an error: nothing is applied, and the lock token of the set is kept.
func TestAWSLockConflictIsAnErrorAndKeepsTheOldState(t *testing.T) {
	api := &fakeAPI{}
	creds := writeFile(t, "aws", "aws_access_key_id = AKID\naws_secret_access_key = secret\n")
	srv := api.serve(t, func(r recorded) (int, any) {
		switch r.target {
		case "AWSWAF_20190729.UpdateIPSet":
			return 400, map[string]any{"__type": "WAFOptimisticLockException"}
		}
		return 400, map[string]any{"__type": "unknown"}
	})
	v4 := &ipSetRef{Name: "v4", ID: "id4"}
	a, err := NewAWSWAF("waf", "eu-central-1", "REGIONAL", creds, srv.URL, v4, nil, false, 100, NewMetrics())
	if err != nil {
		t.Fatal(err)
	}
	a.state = map[bool]awsSetState{false: {addresses: nil, lockToken: "lk1"}}
	if _, err := a.Apply(context.Background(), prefixes(t, "5.6.7.8"), nil); err == nil {
		t.Fatal("lock conflict accepted")
	}
	if st := a.state[false]; st.lockToken != "lk1" || len(st.addresses) != 0 {
		t.Fatalf("state changed after a failed update: %+v", st)
	}
}
