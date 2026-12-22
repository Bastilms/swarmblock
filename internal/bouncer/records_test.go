package bouncer

import (
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestPullTokenIsHashedAndChecked(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pull-tokens.json")
	now := time.Now()
	secret, err := CreatePullToken(path, "proxy-1", "z1", []string{"10.0.0.0/8"}, time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(path)
	if strings.Contains(string(raw), secret) {
		t.Fatal("token file holds the secret")
	}
	inside := netip.MustParseAddr("10.1.2.3")
	outside := netip.MustParseAddr("192.0.2.1")
	cases := []struct {
		name    string
		secret  string
		zone    string
		peer    netip.Addr
		at      time.Time
		allowed bool
	}{
		{"valid", secret, "z1", inside, now, true},
		{"unknown secret", "nope", "z1", inside, now, false},
		{"other zone", secret, "z2", inside, now, false},
		{"network not permitted", secret, "z1", outside, now, false},
		{"expired", secret, "z1", inside, now.Add(2 * time.Hour), false},
	}
	for _, c := range cases {
		_, err := AuthenticatePull(path, c.secret, c.zone, c.peer, c.at)
		if (err == nil) != c.allowed {
			t.Errorf("%s: err = %v, want allowed %v", c.name, err, c.allowed)
		}
	}
	if n, err := RevokePullToken(path, "proxy-1"); err != nil || n != 1 {
		t.Fatalf("revoke = %d, %v", n, err)
	}
	if _, err := AuthenticatePull(path, secret, "z1", inside, now); err == nil {
		t.Fatal("revoked token accepted")
	}
}

func TestCorruptTokenFileAuthenticatesNobody(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pull-tokens.json")
	if err := os.WriteFile(path, []byte("{not json"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := AuthenticatePull(path, "anything", "z1", netip.MustParseAddr("10.0.0.1"), time.Now()); err == nil {
		t.Fatal("corrupt file accepted a token")
	}
}

func TestTokenCreationRules(t *testing.T) {
	path := filepath.Join(t.TempDir(), "pull-tokens.json")
	now := time.Now()
	if _, err := CreatePullToken(path, "a", "z1", nil, 0, now); err == nil {
		t.Error("zero ttl accepted")
	}
	if _, err := CreatePullToken(path, "a", "z1", nil, 366*24*time.Hour, now); err == nil {
		t.Error("ttl above one year accepted")
	}
	if _, err := CreatePullToken(path, "a", "z1", []string{"not-a-net"}, time.Hour, now); err == nil {
		t.Error("invalid network accepted")
	}
	if _, err := CreatePullToken(path, "a", "z1", nil, time.Hour, now); err != nil {
		t.Fatal(err)
	}
	if _, err := CreatePullToken(path, "a", "z1", nil, time.Hour, now); err == nil {
		t.Error("second active token with the same name accepted")
	}
}

func TestAgentTokenIsSingleUse(t *testing.T) {
	st := &agentStore{path: filepath.Join(t.TempDir(), "agents.json")}
	now := time.Now()
	secret, err := st.CreateAgentToken("web-1", "z1", time.Hour, now)
	if err != nil {
		t.Fatal(err)
	}
	if rec, err := st.ClaimAgent(secret, "k1", now); err != nil || rec.Name != "web-1" {
		t.Fatalf("first claim: %v", err)
	}
	if _, err := st.ClaimAgent(secret, "k1", now); err == nil {
		t.Fatal("token used twice")
	}
	if ok, _ := st.AgentActive("web-1", "k1"); !ok {
		t.Fatal("enrolled agent not active")
	}
	if _, err := st.RevokeAgent("web-1"); err != nil {
		t.Fatal(err)
	}
	if ok, _ := st.AgentActive("web-1", "k1"); ok {
		t.Fatal("revoked agent still active")
	}
	if _, err := st.CreateAgentToken("Bad Name", "z1", time.Hour, now); err == nil {
		t.Error("invalid agent name accepted")
	}
}
