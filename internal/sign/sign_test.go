package sign

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

type body struct {
	Zone string `json:"zone"`
	N    int    `json:"n"`
}

func mustKey(t *testing.T) *KeyPair {
	t.Helper()
	kp, err := GenerateKeyPair()
	if err != nil {
		t.Fatal(err)
	}
	return kp
}

func TestSignVerifyRoundTrip(t *testing.T) {
	kp := mustKey(t)
	ks := KeySet{kp.Public().KeyID(): kp.Public()}
	s, err := kp.Sign(ContextList, body{Zone: "z1", N: 7})
	if err != nil {
		t.Fatal(err)
	}
	var got body
	if err := ks.Verify(ContextList, s, 1024, &got); err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got != (body{Zone: "z1", N: 7}) {
		t.Fatalf("decoded %+v", got)
	}
}

func TestVerifyRefusals(t *testing.T) {
	kp := mustKey(t)
	other := mustKey(t)
	ks := KeySet{kp.Public().KeyID(): kp.Public()}
	good, err := kp.Sign(ContextHop, body{Zone: "z1"})
	if err != nil {
		t.Fatal(err)
	}
	otherSigned, err := other.Sign(ContextHop, body{Zone: "z1"})
	if err != nil {
		t.Fatal(err)
	}
	tampered := good
	tampered.Payload = bytes.Replace(good.Payload, []byte("z1"), []byte("z2"), 1)
	swapEd := good
	swapEd.Ed25519 = otherSigned.Ed25519
	swapML := good
	swapML.MLDSA65 = otherSigned.MLDSA65
	unknown := good
	unknown.KeyID = other.Public().KeyID()

	tests := []struct {
		name    string
		ctx     Context
		s       wire.Signed
		maxSize int
		want    error
	}{
		{"wrong context", ContextControl, good, 1024, ErrSignature},
		{"tampered payload", ContextHop, tampered, 1024, ErrSignature},
		{"ed25519 part of another signer", ContextHop, swapEd, 1024, ErrSignature},
		{"ml-dsa part of another signer", ContextHop, swapML, 1024, ErrSignature},
		{"unpinned key id", ContextHop, unknown, 1024, ErrUnknownKey},
		{"payload above the limit", ContextHop, good, 5, ErrTooLarge},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var out body
			if err := ks.Verify(tt.ctx, tt.s, tt.maxSize, &out); !errors.Is(err, tt.want) {
				t.Fatalf("got %v, want %v", err, tt.want)
			}
		})
	}
}

func TestVerifyDecodeErrorIsReported(t *testing.T) {
	kp := mustKey(t)
	ks := KeySet{kp.Public().KeyID(): kp.Public()}
	s, err := kp.Sign(ContextHop, "not an object")
	if err != nil {
		t.Fatal(err)
	}
	var out body
	if err := ks.Verify(ContextHop, s, 1024, &out); err == nil {
		t.Fatal("payload of wrong type accepted")
	}
}

func TestSeedRoundTripKeepsIdentity(t *testing.T) {
	kp := mustKey(t)
	restored, err := NewKeyPair(kp.Seed())
	if err != nil {
		t.Fatal(err)
	}
	if restored.Public().KeyID() != kp.Public().KeyID() {
		t.Fatal("key id changed after restore")
	}
	s, err := restored.Sign(ContextDecision, body{N: 1})
	if err != nil {
		t.Fatal(err)
	}
	ks := KeySet{kp.Public().KeyID(): kp.Public()}
	if err := ks.Verify(ContextDecision, s, 1024, &body{}); err != nil {
		t.Fatalf("restored key signature rejected: %v", err)
	}
}

func TestKeyEncodingStrict(t *testing.T) {
	kp := mustKey(t)
	pub := kp.Public().Bytes()
	if len(pub) != 1984 {
		t.Fatalf("public key %d bytes, want 1984", len(pub))
	}
	parsed, err := ParsePublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.KeyID() != kp.Public().KeyID() {
		t.Fatal("parsed key has another key id")
	}
	if len(kp.Seed()) != SeedLen {
		t.Fatalf("seed %d bytes", len(kp.Seed()))
	}

	badSeeds := map[string][]byte{
		"short":        kp.Seed()[:63],
		"long":         append(kp.Seed(), 0),
		"zero ed seed": append(make([]byte, 32), kp.Seed()[32:]...),
		"zero ml seed": append(bytes.Clone(kp.Seed()[:32]), make([]byte, 32)...),
		"empty":        nil,
	}
	for name, seed := range badSeeds {
		if _, err := NewKeyPair(seed); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s seed: got %v", name, err)
		}
	}
	badPubs := map[string][]byte{
		"short": pub[:1983],
		"long":  append(bytes.Clone(pub), 0),
		"empty": nil,
	}
	for name, b := range badPubs {
		if _, err := ParsePublicKey(b); !errors.Is(err, ErrInvalidKey) {
			t.Errorf("%s public key: got %v", name, err)
		}
	}
}

func TestContextsAreUnique(t *testing.T) {
	all := []Context{ContextList, ContextControl, ContextScenarios, ContextDecision, ContextHop,
		ContextRevocation, ContextDirectory, ContextDispute, ContextJoin, ContextPeerOffer}
	seen := map[Context]bool{}
	for _, c := range all {
		if seen[c] {
			t.Fatalf("duplicate context %q", c)
		}
		seen[c] = true
		if bytes.IndexByte([]byte(c), 0) >= 0 {
			t.Fatalf("context %q contains a zero byte", c)
		}
	}
}

func TestPayloadIsJSON(t *testing.T) {
	kp := mustKey(t)
	s, err := kp.Sign(ContextList, body{Zone: "z"})
	if err != nil {
		t.Fatal(err)
	}
	if !json.Valid(s.Payload) {
		t.Fatalf("payload is not JSON: %q", s.Payload)
	}
	if s.KeyID != kp.Public().KeyID() {
		t.Fatal("key id not set")
	}
}
