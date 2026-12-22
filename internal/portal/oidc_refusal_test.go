package portal

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// rejectedAudit returns the refused OIDC sign-ins in the audit, by reason.
func rejectedAudit(t *testing.T, f *fixture) map[string]int {
	t.Helper()
	evs, err := f.st.AuditEvents(context.Background(), store.AuditFilter{Action: "access.oidc_rejected"}, 500, 0)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]int{}
	for _, ev := range evs {
		if strings.Contains(string(ev.Details), "@") {
			t.Fatalf("audit entry holds an address: %s", ev.Details)
		}
		var d map[string]string
		if err := json.Unmarshal(ev.Details, &d); err != nil {
			t.Fatal(err)
		}
		out[d["reason"]]++
	}
	return out
}

// Refused OIDC sign-ins that are not rate-limited are audited with the same throttle: one entry per identity and
// hour, with no address.
func TestRefusedOIDCSignInsAreAuditedOncePerIdentityAndHour(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	if resp, _ := f.oidcLogin(idp); !signedIn(resp) {
		t.Fatalf("first login: %d", resp.StatusCode)
	}
	// Same identity, another subject: two attempts, one audit entry.
	idp.sub = "user-2"
	for i := 0; i < 2; i++ {
		if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
			t.Fatal("second subject signed in")
		}
	}
	// Same subject, another address: a different identity, one more entry.
	idp.sub, idp.email = "user-1", "bob@example.com"
	if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("subject with another address signed in")
	}
	if got := rejectedAudit(t, f); got["other_subject"] != 1 || got["other_address"] != 1 {
		t.Fatalf("audit by reason: %v", got)
	}
}

func TestCooldownSignInIsAuditedWithTheSameThrottle(t *testing.T) {
	idp := newFakeIdP(t)
	idp.verify = ptrBool(true)
	f := oidcFixture(t, idp, nil)
	resp, _ := f.oidcLogin(idp)
	var cookie string
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			cookie = c.Value
		}
	}
	if cookie == "" {
		t.Fatal("no session after the first login")
	}
	csrf := f.csrfOf(cookie)
	if resp, _ := f.do(http.MethodPost, "/account/delete", url.Values{"csrf": {csrf}}, cookie); resp.StatusCode != http.StatusOK {
		t.Fatalf("delete: %d", resp.StatusCode)
	}
	for i := 0; i < 2; i++ {
		if _, body := f.oidcLogin(idp); !strings.Contains(body, "gelöscht") {
			t.Fatalf("no cooldown page: %q", body)
		}
	}
	if got := rejectedAudit(t, f); got["cooldown"] != 1 {
		t.Fatalf("audit by reason: %v", got)
	}
}
