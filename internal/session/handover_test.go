package session

import (
	"bytes"
	"context"
	"crypto/sha256"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// A child answer is checked by root against the token: a foreign master key or zone is refused.
func TestAnswerMustMatchTheTokenKeyAndZone(t *testing.T) {
	mine, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	foreign, err := sign.GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	tok := enrolltoken.Token{Zone: "z1", MasterKeyID: sha256.Sum256(mine.Public().Bytes())}
	cases := []struct {
		name  string
		e     Enrolled
		keyed bool
		ok    bool
	}{
		{"matching key and zone", Enrolled{Zone: "z1", ID: "c1", MasterKey: mine.Public().Bytes()}, true, true},
		{"foreign key", Enrolled{Zone: "z1", ID: "c1", MasterKey: foreign.Public().Bytes()}, true, false},
		{"foreign zone", Enrolled{Zone: "z2", ID: "c1", MasterKey: mine.Public().Bytes()}, true, false},
		{"unparsable key", Enrolled{Zone: "z1", ID: "c1", MasterKey: []byte("junk")}, true, false},
		{"agent without key: zone checked", Enrolled{Zone: "z1", ID: "a1"}, false, true},
		{"agent with foreign zone", Enrolled{Zone: "z9", ID: "a1"}, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := c.e.CheckAnswer("svc", tok, c.keyed)
			if (err == nil) != c.ok {
				t.Fatalf("CheckAnswer = %v, want ok %v", err, c.ok)
			}
		})
	}
}

// Identifiers from a child are checked before they are printed or stored.
func TestAnswerIdentifiersAreValidated(t *testing.T) {
	bad := []Enrolled{
		{Zone: "Z1", ID: "c1"}, {Zone: "z1", ID: "c 1"}, {Zone: "", ID: "c1"},
		{Zone: "z1", ID: strings.Repeat("a", 65)}, {Zone: "z1", ID: "c1", Bouncer: "B/1"},
	}
	for _, e := range bad {
		if err := WriteHandover(&bytes.Buffer{}, e); err == nil {
			t.Fatalf("%+v written", e)
		}
	}
	var buf bytes.Buffer
	if err := WriteHandover(&buf, Enrolled{Zone: "z1", ID: "c1"}); err != nil || buf.Len() == 0 {
		t.Fatalf("valid answer: %v", err)
	}
}

// The child's output is cut at the limit: the write fails and the child's context is cancelled.
func TestChildOutputIsLimited(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	l := &limitedBuffer{max: 8, cancel: cancel}
	if _, err := l.Write([]byte("12345678")); err != nil {
		t.Fatal(err)
	}
	if _, err := l.Write([]byte("9")); err == nil || !l.over {
		t.Fatalf("write past the limit accepted: %v", err)
	}
	if ctx.Err() == nil {
		t.Fatal("child not cancelled")
	}
	if l.buf.Len() != 8 {
		t.Fatalf("kept %d bytes", l.buf.Len())
	}
}
