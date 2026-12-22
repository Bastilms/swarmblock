package access

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// canonStateKey is the master_state entry with the fingerprint of the canonicalisation in force.
const canonStateKey = "access.canonical_email"

// canonSamples are fixed inputs whose canonical forms make up the fingerprint.
var canonSamples = []string{
	"Alice+spam@Example.COM",
	"alice@example.com.",
	"a.l.i.c.e@gmail.com",
	"Alice+tag@googlemail.com",
	"\uff41\uff4cice@example.com",
	"alice@b\u00fccher.example",
	"+tag@example.com",
	"not an address",
}

// CanonicalFingerprint hashes the canonical forms of the samples under rules. Two masters with the same
// fingerprint map every address to the same identity.
func CanonicalFingerprint(rules Rules) string {
	h := sha256.New()
	for _, s := range canonSamples {
		h.Write([]byte(s))
		h.Write([]byte{0})
		if p, ok := ParseEmail(s, rules); ok {
			h.Write([]byte("ok:" + p.Canonical))
		} else {
			h.Write([]byte("rejected"))
		}
		h.Write([]byte{0})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// canonStore is the part of the store the check needs.
type canonStore interface {
	State(ctx context.Context, key string) (string, error)
	SetState(ctx context.Context, key, value string) error
}

// CheckCanonicalState stores the fingerprint on first use. Later it refuses to start when the rules changed:
// stored identity hashes and bans would no longer match the addresses they were made from.
func CheckCanonicalState(ctx context.Context, st canonStore, rules Rules) error {
	fp := CanonicalFingerprint(rules)
	stored, err := st.State(ctx, canonStateKey)
	if errors.Is(err, store.ErrNotFound) {
		return st.SetState(ctx, canonStateKey, fp)
	}
	if err != nil {
		return err
	}
	if stored != fp {
		return errors.New("access: the email canonicalization differs from the stored state; restore " +
			"dot_insensitive_domains and plus_insensitive before the access master starts")
	}
	return nil
}
