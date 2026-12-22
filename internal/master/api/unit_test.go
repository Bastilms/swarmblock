package api

import (
	"bytes"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestTOTPMatchesRFC6238Vectors(t *testing.T) {
	// RFC 6238 Appendix B, SHA-1, secret "12345678901234567890"; the last six digits of each 8-digit value.
	secret := []byte("12345678901234567890")
	for _, c := range []struct {
		unix int64
		code string
	}{
		{59, "287082"}, {1111111109, "081804"}, {1111111111, "050471"},
		{1234567890, "005924"}, {2000000000, "279037"}, {20000000000, "353130"},
	} {
		if got := totpCode(secret, c.unix/30); got != c.code {
			t.Errorf("t=%d: %s, want %s", c.unix, got, c.code)
		}
	}
}

func TestTOTPWindowAndFormat(t *testing.T) {
	secret := []byte("12345678901234567890")
	nowMs := int64(1234567890000)
	step := nowMs / 1000 / 30
	for _, c := range []struct {
		step int64
		ok   bool
	}{{step - 2, false}, {step - 1, true}, {step, true}, {step + 1, true}, {step + 2, false}} {
		got, ok := totpVerify(secret, totpCode(secret, c.step), nowMs)
		if ok != c.ok || (ok && got != c.step) {
			t.Errorf("step %d: ok=%v got=%d", c.step, ok, got)
		}
	}
	for _, bad := range []string{"", "12345", "1234567", "12345a"} {
		if _, ok := totpVerify(secret, bad, nowMs); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestTOTPSealBindsToUser(t *testing.T) {
	key, _ := randomBytes(32)
	z, err := newSealer(key)
	must(t, err)
	secret := []byte("12345678901234567890")
	blob, err := z.seal("alice", secret)
	must(t, err)
	if got, err := z.open("alice", blob); err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("open: %v", err)
	}
	if _, err := z.open("bob", blob); err == nil {
		t.Fatal("secret opened for another user")
	}
	blob[len(blob)-1] ^= 1
	if _, err := z.open("alice", blob); err == nil {
		t.Fatal("tampered secret opened")
	}
}

func TestPasswordHashing(t *testing.T) {
	h, err := hashPassword(testPassword)
	must(t, err)
	if !strings.HasPrefix(h, "$argon2id$v=19$m=65536,t=3,p=1$") {
		t.Fatalf("encoding %q", h)
	}
	if !verifyPassword(testPassword, h) || verifyPassword("wrong password here", h) {
		t.Fatal("verify")
	}
	for _, bad := range []string{
		"", "$argon2i$v=19$m=65536,t=3,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=1,t=1,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=99,p=1$AAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
		"$argon2id$v=19$m=65536,t=3,p=1$!!!$!!!",
	} {
		if verifyPassword(testPassword, bad) {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestNameAndPasswordRules(t *testing.T) {
	for _, n := range []string{"alice", "a.b_c-1", strings.Repeat("a", 64)} {
		if !validUserName(n) {
			t.Errorf("name %q refused", n)
		}
	}
	for _, n := range []string{"", ".", "..", "Alice", "a b", "a/b", strings.Repeat("a", 65)} {
		if validUserName(n) {
			t.Errorf("name %q accepted", n)
		}
	}
	if validatePassword("short") == nil || validatePassword(strings.Repeat("x", 1025)) == nil {
		t.Error("password bounds")
	}
	if validatePassword(strings.Repeat("ä", 12)) != nil {
		t.Error("12 characters refused")
	}
}

func TestParseToken(t *testing.T) {
	secret := bytes.Repeat([]byte{7}, 32)
	good := "Bearer swbt1.abcdefghij." + b64(secret)
	if id, s, ok := parseToken(good); !ok || id != "abcdefghij" || !bytes.Equal(s, secret) {
		t.Fatal("valid token refused")
	}
	for _, bad := range []string{
		"swbt1.abcdefghij." + b64(secret), "Bearer swbt1.abcdefghij", "Bearer swbt2.abcdefghij." + b64(secret),
		"Bearer swbt1.abc." + b64(secret), "Bearer swbt1.ABCDEFGHIJ." + b64(secret),
		"Bearer swbt1.abcdefghij." + b64(secret[:16]), "Bearer swbt1.abcdefghij." + b64(secret) + ".x",
		"Bearer " + strings.Repeat("x", 129),
	} {
		if _, _, ok := parseToken(bad); ok {
			t.Errorf("accepted %q", bad)
		}
	}
}

func TestGuardBudgetsRefillAndGiveBack(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	b := newBuckets[string](60, 2, time.Minute) // one token per second, burst 2
	if !b.take("a", now) || !b.take("a", now) || b.take("a", now) {
		t.Fatal("burst of 2")
	}
	if !b.take("b", now) {
		t.Fatal("keys are independent")
	}
	b.giveBack("a", now)
	if !b.take("a", now) {
		t.Fatal("give back")
	}
	if !b.take("a", now.Add(1*time.Second)) {
		t.Fatal("refill after one second")
	}
	b.lock("a", now)
	if !b.locked("a", now.Add(30*time.Second)) || b.locked("a", now.Add(61*time.Second)) {
		t.Fatal("lock window")
	}
}

func TestGuardKnownNetworkDoesNotCountTowardNameBudget(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	g := newGuard(Limits{AuthFailPerMinute: 60, AuthFailBurst: 50, NameFailPerMinute: 1, NameFailBurst: 1,
		WritePerMinute: 1, WriteBurst: 1})
	home := netip.MustParseAddr("192.0.2.10")
	other := netip.MustParseAddr("198.51.100.20")
	res, ok := g.reserve("alice", home, now)
	if !ok {
		t.Fatal("first attempt refused")
	}
	g.succeed(res, now)
	// Known network: no name budget is spent.
	for i := 0; i < 3; i++ {
		if _, ok := g.reserve("alice", home, now); !ok {
			t.Fatalf("known network refused at %d", i)
		}
	}
	// Unknown network: the name budget (burst 1) is spent once, then the name is throttled.
	if _, ok := g.reserve("alice", other, now); !ok {
		t.Fatal("first unknown-network attempt refused")
	}
	if _, ok := g.reserve("alice", other, now); ok {
		t.Fatal("name budget not applied to unknown network")
	}
	if !g.loginLocked("alice", other, now) {
		t.Fatal("unknown network not locked after name budget spent")
	}
	if g.loginLocked("alice", home, now) {
		t.Fatal("known network locked by name budget")
	}
}

func TestNetworkKeyIsSlash64ForIPv6(t *testing.T) {
	a := network(netip.MustParseAddr("2001:db8::1"))
	b := network(netip.MustParseAddr("2001:db8::ffff"))
	if a != b || a.String() != "2001:db8::" {
		t.Fatalf("network %v %v", a, b)
	}
	if network(netip.MustParseAddr("::ffff:192.0.2.1")) != netip.MustParseAddr("192.0.2.1") {
		t.Fatal("mapped IPv4")
	}
}
