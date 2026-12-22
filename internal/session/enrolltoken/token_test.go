package enrolltoken

import (
	"strings"
	"testing"
)

func TestRoundTripAndStrictParsing(t *testing.T) {
	in := Token{Zone: "zone-a", Endpoint: "master.example.org:7444"}
	in.Secret[0], in.CAFingerprint[1], in.MasterKeyID[2] = 1, 2, 3
	text, err := in.Encode()
	if err != nil || !strings.HasPrefix(text, "swbe1.") {
		t.Fatalf("encode: %q %v", text, err)
	}
	out, err := Parse(text)
	if err != nil || out != in {
		t.Fatalf("round trip: %+v %v", out, err)
	}
	for name, bad := range map[string]string{
		"prefix":    "swbe2." + text[len("swbe1."):],
		"trailing":  text + "AA",
		"truncated": text[:len(text)-4],
		"too long":  "swbe1." + strings.Repeat("A", 2000),
	} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := (Token{Zone: "Bad Zone", Endpoint: "a:1"}).Encode(); err == nil {
		t.Error("upper case zone encoded")
	}
}
