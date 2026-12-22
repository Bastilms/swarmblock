package portal

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// Own form posts are accepted under the same-origin referrer policy: browsers send their origin there, where
// no-referrer would send "Origin: null". A null origin stays refused.
func TestOwnFormPostIsAcceptedAndNullOriginRefused(t *testing.T) {
	f := newFixture(t, nil)
	cookie := f.signIn("alice@example.com")
	csrf := f.csrfOf(cookie)
	post := func(origin string) int {
		t.Helper()
		req, _ := http.NewRequest(http.MethodPost, f.srv.URL+"/account/token", strings.NewReader(url.Values{"csrf": {csrf}}.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		req.Header.Set("Origin", origin)
		req.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		return resp.StatusCode
	}
	if code := post("https://portal.example.org"); code != http.StatusOK {
		t.Fatalf("own origin: %d, want 200", code)
	}
	if code := post("null"); code != http.StatusForbidden {
		t.Fatalf("null origin: %d, want 403", code)
	}
	resp, _ := f.do(http.MethodGet, "/", nil, "")
	if got := resp.Header.Get("Referrer-Policy"); got != "same-origin" {
		t.Fatalf("Referrer-Policy = %q, want same-origin", got)
	}
}

// The sign-in of a provider ends on a link of this site: a redirect from the provider would be cross-site, and
// the Strict session cookie would not be sent with it.
func TestSignedInCallbackAnswersWithALinkToTheAccount(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	resp, body := f.oidcLogin(idp)
	if !signedIn(resp) {
		t.Fatalf("callback did not sign in: %d", resp.StatusCode)
	}
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("callback redirects to %q; want a page with a link", loc)
	}
	if !strings.Contains(body, `href="/account"`) {
		t.Fatal("signed-in page has no link to the account")
	}
}
