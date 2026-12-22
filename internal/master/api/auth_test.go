package api

import (
	"net/http"
	"net/netip"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

func TestTokenFailuresAreUnauthorized(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Limits.AuthFailBurst = 100 })
	good := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	expired := e.addToken("old", store.RoleViewer, "master", time.Minute)
	revoked := e.addToken("gone", store.RoleViewer, "master", time.Hour)
	if _, err := e.st.RevokeAPIToken(t.Context(), revoked[len("swbt1."):len("swbt1.")+24], e.now.UnixMilli()); err != nil {
		t.Fatal(err)
	}
	e.advance(2 * time.Minute)
	cases := map[string]string{
		"missing scheme": good[len("swbt1."):],
		"short id":       "Bearer swbt1.abc." + good[len(good)-43:],
		"wrong secret":   "Bearer " + good[:len(good)-43] + otherChar(good[len(good)-43]) + good[len(good)-42:],
		"unknown id":     "Bearer swbt1.ffffffffffffffffffffffff." + good[len(good)-43:],
		"expired":        "Bearer " + expired,
		"revoked":        "Bearer " + revoked,
		"wrong prefix":   "Bearer swbt2." + good[len("swbt1."):],
	}
	for name, auth := range cases {
		r := e.do(http.MethodGet, "/api/v1/health", nil, "Authorization", auth)
		if r.status != http.StatusUnauthorized {
			t.Errorf("%s: %d", name, r.status)
		}
	}
	if r := e.bearer(good, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusOK {
		t.Fatalf("valid token after failures: %d", r.status)
	}
	if r := e.do(http.MethodGet, "/api/v1/health", nil); r.status != http.StatusUnauthorized {
		t.Fatalf("no credentials: %d", r.status)
	}
}

func TestRolesAndScopesAreChecked(t *testing.T) {
	e := newEnv(t, nil)
	e.zone("zone-a")
	viewer := e.addToken("v", store.RoleViewer, "master", time.Hour)
	zoneAdmin := e.addToken("za", store.RoleAdmin, "zone:zone-a", time.Hour)
	cases := []struct {
		name, tok, method, path string
		want                    int
	}{
		{"viewer reads health", viewer, http.MethodGet, "/api/v1/health", http.StatusOK},
		{"viewer cannot list users", viewer, http.MethodGet, "/api/v1/users", http.StatusForbidden},
		{"zone admin is not master", zoneAdmin, http.MethodGet, "/api/v1/users", http.StatusForbidden},
		{"zone admin cannot list tokens", zoneAdmin, http.MethodGet, "/api/v1/api-tokens", http.StatusForbidden},
		{"zone admin reads audit", zoneAdmin, http.MethodGet, "/api/v1/audit", http.StatusOK},
	}
	for _, c := range cases {
		if r := e.bearer(c.tok, c.method, c.path, nil); r.status != c.want {
			t.Errorf("%s: %d %s, want %d", c.name, r.status, r.body, c.want)
		}
	}
}

func TestFailedAuthenticationsAreRateLimitedPerSource(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Limits.AuthFailPerMinute, o.Limits.AuthFailBurst = 6, 3 })
	good := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	var got []int
	for i := 0; i < 4; i++ {
		got = append(got, e.do(http.MethodGet, "/api/v1/health", nil, "Authorization", "Bearer swbt1.abcdefghijkl.AAAA").status)
	}
	if got[2] != http.StatusUnauthorized || got[3] != http.StatusTooManyRequests {
		t.Fatalf("statuses %v", got)
	}
	if r := e.bearer(good, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusOK {
		t.Fatalf("locked source with valid token: %d, want 200", r.status)
	}
	e.advance(2 * time.Minute)
	if r := e.bearer(good, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusOK {
		t.Fatalf("after lockout: %d", r.status)
	}
}

func TestWritesAreRateLimitedPerPrincipal(t *testing.T) {
	e := newEnv(t, func(o *Options) { o.Limits.WritePerMinute, o.Limits.WriteBurst = 60, 2 })
	admin := e.addToken("root", store.RoleAdmin, "master", time.Hour)
	var got []int
	for i := 0; i < 3; i++ {
		got = append(got, e.bearer(admin, http.MethodPost, "/api/v1/api-tokens",
			map[string]any{"name": "x" + string(rune('a'+i)), "role": "viewer", "scope": "master", "ttl_secs": 60}).status)
	}
	if got[0] != http.StatusCreated || got[1] != http.StatusCreated || got[2] != http.StatusTooManyRequests {
		t.Fatalf("statuses %v", got)
	}
}

func TestSourceFilterRefusesBeforeAuthentication(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.AllowedSources = []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	})
	if r := e.do(http.MethodGet, "/api/v1/health", nil); r.status != http.StatusForbidden {
		t.Fatalf("source 127.0.0.1 not in allowed sources: %d", r.status)
	}
}

func TestInvalidForwardedForFromTrustedProxyIsRefusedWithoutCounting(t *testing.T) {
	e := newEnv(t, func(o *Options) {
		o.TrustedProxies = []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
		o.Limits.AuthFailPerMinute, o.Limits.AuthFailBurst = 1, 1
	})
	good := e.addToken("ci", store.RoleViewer, "master", time.Hour)
	for i := 0; i < 5; i++ {
		r := e.do(http.MethodGet, "/api/v1/health", nil, "X-Forwarded-For", "198.51.100.9, junk")
		if r.status != http.StatusBadRequest || r.errorCode() != "invalid_request" {
			t.Fatalf("invalid header: %d", r.status)
		}
	}
	if r := e.bearer(good, http.MethodGet, "/api/v1/health", nil); r.status != http.StatusOK {
		t.Fatalf("proxy address was locked by invalid headers: %d", r.status)
	}
}

func TestClientIPResolution(t *testing.T) {
	trusted := []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}
	cases := []struct {
		name, peer string
		xff        []string
		want       string
		invalid    bool
	}{
		{"untrusted peer ignores header", "192.0.2.1:1", []string{"198.51.100.9"}, "192.0.2.1", false},
		{"trusted peer, forwarded address", "10.0.0.5:1", []string{"198.51.100.9"}, "198.51.100.9", false},
		{"trusted hops skipped, spoofed left entries ignored", "10.0.0.5:1",
			[]string{"1.1.1.1, 2.2.2.2", "198.51.100.9, 10.0.0.7"}, "198.51.100.9", false},
		{"no header", "10.0.0.5:1", nil, "10.0.0.5", false},
		{"only trusted hops", "10.0.0.5:1", []string{"10.0.0.9, 10.0.0.7"}, "10.0.0.5", false},
		{"port in entry is invalid", "10.0.0.5:1", []string{"198.51.100.9:80"}, "10.0.0.5", true},
		{"trailing comma is invalid", "10.0.0.5:1", []string{"198.51.100.9, "}, "10.0.0.5", true},
		{"mapped IPv4 is unmapped", "10.0.0.5:1", []string{"::ffff:198.51.100.9"}, "198.51.100.9", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			h := http.Header{}
			for _, v := range c.xff {
				h.Add("X-Forwarded-For", v)
			}
			ip, invalid := clientIP(c.peer, h, trusted)
			if ip.String() != c.want || invalid != c.invalid {
				t.Fatalf("got %v invalid=%v, want %s invalid=%v", ip, invalid, c.want, c.invalid)
			}
		})
	}
}

// otherChar returns a base64 character different from c, so that a "wrong secret" really differs.
func otherChar(c byte) string {
	if c == 'A' {
		return "B"
	}
	return "A"
}
