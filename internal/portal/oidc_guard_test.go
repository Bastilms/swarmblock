package portal

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/access"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// A removed and banned e-mail identity cannot sign in with OIDC, whatever subject it shows, and nothing is created.
func TestOIDCBannedEmailIdentityBlocksTheLogin(t *testing.T) {
	idp := newFakeIdP(t)
	f := oidcFixture(t, idp, nil)
	idp.verify = ptrBool(true)
	acc, err := f.svc.CreateAccount(f.ctx, access.Actor{Name: "admin:test", Kind: "admin"}, "alice@example.com", false)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Remove(f.ctx, access.Actor{Name: "admin:test", Kind: "admin"}, acc.ID, true); err != nil {
		t.Fatal(err)
	}
	idp.sub = "user-new"
	if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("banned e-mail identity signed in through OIDC")
	}
	if _, err := f.st.AccessAccountByOIDC(f.ctx, f.keys.OIDCHash(idp.srv.URL, "user-new")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("account created for a banned identity: %v", err)
	}
}

func TestNewOIDCAccountsPerAddressAreLimitedButKnownAccountsAreNot(t *testing.T) {
	idp := newFakeIdP(t)
	f := oidcFixture(t, idp, nil)
	idp.verify = ptrBool(true)
	// The budget of new accounts per address is 10 an hour: the eleventh new account is refused.
	for i := 0; i < 10; i++ {
		idp.sub = fmt.Sprintf("user-%d", i)
		idp.email = fmt.Sprintf("u%d@example.com", i)
		if resp, _ := f.oidcLogin(idp); !signedIn(resp) {
			t.Fatalf("new account %d refused: %d", i, resp.StatusCode)
		}
	}
	idp.sub, idp.email = "user-10", "u10@example.com"
	if _, body := f.oidcLogin(idp); !strings.Contains(body, "fehlgeschlagen") {
		t.Fatal("eleventh new account from one address accepted")
	}
	if _, err := f.st.AccessAccountByOIDC(f.ctx, f.keys.OIDCHash(idp.srv.URL, "user-10")); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("refused account exists: %v", err)
	}
	// A known account of the same address still signs in.
	idp.sub, idp.email = "user-0", "u0@example.com"
	if resp, _ := f.oidcLogin(idp); !signedIn(resp) {
		t.Fatalf("known account refused: %d", resp.StatusCode)
	}
}

// Provider addresses on link-local, private, shared or loopback space are never dialled (SSRF through discovery
// documents): the guard refuses them without any connection.
func TestProviderAddressesOnInternalSpaceAreRefused(t *testing.T) {
	for _, s := range []string{"169.254.169.254", "fe80::1", "10.0.0.1", "192.168.1.1", "100.64.0.1", "127.0.0.1", "[::1]", "0.0.0.0"} {
		if publicAddr(netip.MustParseAddr(strings.Trim(s, "[]"))) {
			t.Fatalf("%s counted as public", s)
		}
	}
	if !publicAddr(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("public address refused")
	}
	for _, host := range []string{"169.254.169.254:80", "[fe80::1]:443", "10.0.0.1:443"} {
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		_, err := testProvider("https://idp.example", false).dial(ctx, "tcp", host)
		cancel()
		if err == nil {
			t.Fatalf("%s dialled", host)
		}
	}
}
