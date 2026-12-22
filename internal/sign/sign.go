// Package sign makes hybrid signatures: Ed25519 and ML-DSA-65 must both verify. Keys are stored as seeds,
// the key ID is the SHA-256 of the encoded public key, and every signed value carries a context label.
package sign

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Context labels the signed data type. Each label is used for exactly one type, so a signature for one
// type cannot be replayed as another.
type Context string

const (
	ContextList       Context = "swarmblock-list-v1"
	ContextControl    Context = "swarmblock-control-v1"
	ContextScenarios  Context = "swarmblock-scenarios-v1"
	ContextDecision   Context = "swarmblock-decision-v1"
	ContextHop        Context = "swarmblock-hop-v1"
	ContextRevocation Context = "swarmblock-revocation-v1"
	ContextDirectory  Context = "swarmblock-directory-v1"
	ContextDispute    Context = "swarmblock-dispute-v1"
	ContextJoin       Context = "swarmblock-join-v1"
	ContextPeerOffer  Context = "swarmblock-peer-offer-v1"
)

// Lengths of the encodings.
const (
	SeedLen      = 2 * 32                                             // Ed25519 seed, then ML-DSA-65 seed
	PublicKeyLen = ed25519.PublicKeySize + mldsa.MLDSA65PublicKeySize // 1984
)

var (
	ErrInvalidKey = errors.New("invalid key encoding")
	ErrTooLarge   = errors.New("payload larger than allowed")
	ErrUnknownKey = errors.New("unknown key id")
	ErrSignature  = errors.New("invalid signature")
)

// PublicKey is a hybrid public key.
type PublicKey struct {
	ed ed25519.PublicKey
	ml *mldsa.PublicKey
}

// KeyPair is a hybrid key pair. It is kept as the two seeds and the derived public key.
type KeyPair struct {
	ed  ed25519.PrivateKey
	ml  *mldsa.PrivateKey
	pub *PublicKey
}

// KeySet maps key IDs to pinned public keys.
type KeySet map[string]*PublicKey

// GenerateKeyPair creates a new random hybrid key pair.
func GenerateKeyPair() (*KeyPair, error) {
	seed := make([]byte, SeedLen)
	if _, err := rand.Read(seed); err != nil {
		return nil, err
	}
	return NewKeyPair(seed)
}

// NewKeyPair restores a key pair from its seeds. Both seeds must be exactly 32 bytes and not all zero.
func NewKeyPair(seed []byte) (*KeyPair, error) {
	if len(seed) != SeedLen {
		return nil, fmt.Errorf("%w: seed has %d bytes, want %d", ErrInvalidKey, len(seed), SeedLen)
	}
	edSeed, mlSeed := seed[:32], seed[32:]
	if isZero(edSeed) || isZero(mlSeed) {
		return nil, fmt.Errorf("%w: zero seed", ErrInvalidKey)
	}
	ml, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), mlSeed)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	ed := ed25519.NewKeyFromSeed(edSeed)
	return &KeyPair{ed: ed, ml: ml, pub: &PublicKey{ed: ed.Public().(ed25519.PublicKey), ml: ml.PublicKey()}}, nil
}

// Seed returns the secret as Ed25519 seed followed by ML-DSA-65 seed.
func (kp *KeyPair) Seed() []byte {
	return append(kp.ed.Seed(), kp.ml.Bytes()...)
}

// Public returns the public key of the pair.
func (kp *KeyPair) Public() *PublicKey {
	return kp.pub
}

// ParsePublicKey decodes Ed25519 public key followed by ML-DSA-65 public key. The length is strict.
func ParsePublicKey(b []byte) (*PublicKey, error) {
	// shortcut: no small-order check of the Ed25519 part; keys are pinned and ML-DSA must verify too.
	if len(b) != PublicKeyLen {
		return nil, fmt.Errorf("%w: public key has %d bytes, want %d", ErrInvalidKey, len(b), PublicKeyLen)
	}
	ml, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b[ed25519.PublicKeySize:])
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidKey, err)
	}
	return &PublicKey{ed: bytes.Clone(b[:ed25519.PublicKeySize]), ml: ml}, nil
}

// Bytes returns the encoding Ed25519 public key followed by ML-DSA-65 public key.
func (pk *PublicKey) Bytes() []byte {
	return append(bytes.Clone(pk.ed), pk.ml.Bytes()...)
}

// KeyID is the lower-case hex SHA-256 of the encoded public key.
func (pk *PublicKey) KeyID() string {
	sum := sha256.Sum256(pk.Bytes())
	return hex.EncodeToString(sum[:])
}

// Sign marshals value to JSON and signs the JSON bytes with both keys. The Ed25519 signature covers
// context, a zero byte and the payload, which is unambiguous because labels contain no zero byte. The ML-DSA
// signature uses the same label as its context parameter.
func (kp *KeyPair) Sign(ctx Context, value any) (wire.Signed, error) {
	payload, err := json.Marshal(value)
	if err != nil {
		return wire.Signed{}, fmt.Errorf("marshal %s: %w", ctx, err)
	}
	ml, err := kp.ml.Sign(rand.Reader, payload, &mldsa.Options{Context: string(ctx)})
	if err != nil {
		return wire.Signed{}, fmt.Errorf("ml-dsa sign: %w", err)
	}
	return wire.Signed{
		KeyID:   kp.pub.KeyID(),
		Payload: payload,
		Ed25519: ed25519.Sign(kp.ed, edMessage(ctx, payload)),
		MLDSA65: ml,
	}, nil
}

// Verify checks a signed value against the pinned keys and decodes its payload into out. The payload size,
// the key ID and both signatures are checked before anything is decoded.
func (ks KeySet) Verify(ctx Context, s wire.Signed, maxBytes int, out any) error {
	if len(s.Payload) > maxBytes {
		return ErrTooLarge
	}
	pk, ok := ks[s.KeyID]
	if !ok {
		return ErrUnknownKey
	}
	if !ed25519.Verify(pk.ed, edMessage(ctx, s.Payload), s.Ed25519) {
		return ErrSignature
	}
	if err := mldsa.Verify(pk.ml, s.Payload, s.MLDSA65, &mldsa.Options{Context: string(ctx)}); err != nil {
		return ErrSignature
	}
	if err := json.Unmarshal(s.Payload, out); err != nil {
		return fmt.Errorf("payload: %w", err)
	}
	return nil
}

func edMessage(ctx Context, payload []byte) []byte {
	m := make([]byte, 0, len(ctx)+1+len(payload))
	m = append(m, ctx...)
	m = append(m, 0)
	return append(m, payload...)
}

func isZero(b []byte) bool {
	for _, c := range b {
		if c != 0 {
			return false
		}
	}
	return true
}
