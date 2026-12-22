package portal

import (
	"context"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

// stateTest returns a state store without providers.
func stateTest(t *testing.T) *oidcState {
	t.Helper()
	s, err := newOIDCState(nil, "https://portal.example.org")
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func addrN(n int) netip.Addr {
	return netip.AddrFrom4([4]byte{10, byte(n >> 16), byte(n >> 8), byte(n)})
}

func TestStateStoreIsCappedAndSingleUse(t *testing.T) {
	s := stateTest(t)
	t0 := time.Now()
	ttl := oidcStateTTL
	for i := 0; i < oidcStateMax; i++ {
		// Every attempt comes from its own address, so only the table limit applies.
		if err := s.put(string([]byte{byte(i), byte(i >> 8)}), pendingLogin{expires: t0.Add(ttl), ip: addrN(i)}, t0); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	fresh := netip.AddrFrom4([4]byte{198, 51, 100, 1})
	if err := s.put("full", pendingLogin{expires: t0.Add(ttl), ip: fresh}, t0); !errors.Is(err, errOIDCStateFull) {
		t.Fatalf("full table: %v, want refusal", err)
	}
	if n := len(s.pending); n != oidcStateMax {
		t.Fatalf("table size %d", n)
	}
	// Expired attempts free room.
	later := t0.Add(ttl + 10*time.Second)
	if err := s.put("late", pendingLogin{expires: later.Add(ttl), ip: fresh}, later); err != nil {
		t.Fatalf("no room after expiry: %v", err)
	}
	// Consumed once; an expired attempt does not count.
	if _, ok := s.take("late", later.Add(time.Second)); !ok {
		t.Fatal("fresh attempt not taken")
	}
	if _, ok := s.take("late", later.Add(time.Second)); ok {
		t.Fatal("state used twice")
	}
	if _, ok := s.take("\x00\x00", later); ok {
		t.Fatal("expired attempt taken")
	}
}

func TestOneIPHoldsAtMostOpenAttempts(t *testing.T) {
	s := stateTest(t)
	now := time.Now()
	a := netip.AddrFrom4([4]byte{198, 51, 100, 1})
	b := netip.AddrFrom4([4]byte{198, 51, 100, 2})
	key := func(i int) string { return string([]byte{byte(i), byte(i >> 8), 7}) }
	for i := 0; i < oidcOpenPerIP; i++ {
		if err := s.put(key(i), pendingLogin{expires: now.Add(time.Minute), ip: a}, now); err != nil {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if err := s.put(key(100), pendingLogin{expires: now.Add(time.Minute), ip: a}, now); !errors.Is(err, errOIDCAddrBusy) {
		t.Fatalf("11th open attempt of one address: %v, want refusal", err)
	}
	if err := s.put(key(101), pendingLogin{expires: now.Add(time.Minute), ip: b}, now); err != nil {
		t.Fatalf("another address refused: %v", err)
	}
	// A consumed attempt no longer counts.
	if _, ok := s.take(key(0), now); !ok {
		t.Fatal("attempt not taken")
	}
	if err := s.put(key(102), pendingLogin{expires: now.Add(time.Minute), ip: a}, now); err != nil {
		t.Fatalf("address refused after one attempt was used: %v", err)
	}
}

// oidcTestProvider returns a provider whose connections use the real dial path. Loopback is reachable only
// through the test opt-out.
func oidcTestProvider(issuer string) *oidcProvider {
	return testProvider(issuer, true)
}

// The token and JWKS endpoints named by the provider are checked on the dial path: an internal address is
// refused before any connection.
func TestJWKSAndTokenEndpointOnAnInternalAddressAreRefused(t *testing.T) {
	pr := oidcTestProvider("http://idp.test")
	client := pr.httpClient()
	for _, u := range []string{"http://10.0.0.1:9/token", "http://10.0.0.1:9/jwks", "http://192.168.1.1:9/token"} {
		_, err := client.Get(u)
		if !errors.Is(err, errForbiddenAddr) {
			t.Fatalf("%s: %v, want refusal on the dial path", u, err)
		}
	}
}

// A redirect is not followed, so an internal target is never reached.
func TestRedirectToAnInternalAddressIsNotFollowed(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Location", "http://10.0.0.1:9/token")
		w.WriteHeader(http.StatusFound)
	}))
	defer srv.Close()
	pr := oidcTestProvider("http://idp.test")
	resp, err := pr.httpClient().Get(srv.URL + "/redirect")
	if err != nil {
		t.Fatalf("redirect followed: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusFound {
		t.Fatalf("status %d, want the redirect itself", resp.StatusCode)
	}
}

// A host name that resolves to an internal address at its second lookup is refused: each connection resolves the
// name again and checks the answer.
func TestHostNameResolvingInternallyAtTheSecondLookupIsRefused(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
	}))
	defer srv.Close()
	port := srv.Listener.Addr().(*net.TCPAddr).Port

	pr := oidcTestProvider("http://idp.test")
	var lookups atomic.Int32
	pr.lookup = func(_ context.Context, host string) ([]netip.Addr, error) {
		if host != "idp.test" {
			t.Fatalf("unexpected host %q", host)
		}
		if lookups.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("169.254.169.254")}, nil
	}
	client := pr.httpClient()
	url := "http://idp.test:" + itoa(port) + "/token"
	if resp, err := client.Get(url); err != nil {
		t.Fatalf("first lookup: %v", err)
	} else {
		resp.Body.Close()
	}
	// A new client opens a new connection, so the next request performs a new lookup.
	if _, err := pr.httpClient().Get(url); !errors.Is(err, errForbiddenAddr) {
		t.Fatalf("second lookup: %v, want refusal", err)
	}
	if n := hits.Load(); n != 1 {
		t.Fatalf("server reached %d times, want 1", n)
	}
}

func itoa(n int) string { return strconv.Itoa(n) }
