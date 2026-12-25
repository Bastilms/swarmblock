package access

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// rootEntry is the key-store entry of the 256-bit root secret of the access master. All keys used by the
// access master are derived from it, each with its own label.
const rootEntry = "access-root"

// Keys are the keys of the access master, derived from the root secret (never logged).
type Keys struct {
	identity []byte // HMAC key of login identities
	oidc     []byte // HMAC key of OIDC subjects (issuer and sub)
	seal     cipher.AEAD
}

// LoadKeys loads the root secret from ks, or creates it on first use.
func LoadKeys(ctx context.Context, ks pki.KeyStore) (*Keys, error) {
	root, err := ks.Load(ctx, rootEntry)
	if errors.Is(err, fs.ErrNotExist) {
		root = make([]byte, 32)
		if _, err := rand.Read(root); err != nil {
			return nil, err
		}
		if err := ks.Store(ctx, rootEntry, root); err != nil {
			return nil, fmt.Errorf("store access root key: %w", err)
		}
		slog.Warn("key entry created; if this master had one before, the data sealed with the old entry no longer works",
			"entry", rootEntry)
	} else if err != nil {
		return nil, fmt.Errorf("load access root key: %w", err)
	}
	if len(root) != 32 {
		return nil, errors.New("access root key has the wrong length")
	}
	block, err := aes.NewCipher(derive(root, "seal"))
	if err != nil {
		return nil, err
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return &Keys{identity: derive(root, "identity"), oidc: derive(root, "oidc"), seal: aead}, nil
}

// derive returns HMAC-SHA256(root, label): a 256-bit key per purpose.
func derive(root []byte, label string) []byte {
	m := hmac.New(sha256.New, root)
	m.Write([]byte("swarmblock access v1 " + label))
	return m.Sum(nil)
}

// IdentityHash is the keyed hash of a canonical login identity.
func (k *Keys) IdentityHash(canonical string) []byte {
	return keyed(k.identity, canonical)
}

// OIDCHash is the keyed hash of an OIDC subject; issuer and subject are bound together.
func (k *Keys) OIDCHash(issuer, sub string) []byte {
	return keyed(k.oidc, issuer+"\x00"+sub)
}

func keyed(key []byte, msg string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(msg))
	return m.Sum(nil)
}

// Seal encrypts plaintext with AES-256-GCM; aad names the use (contact address, sign-in link).
func (k *Keys) Seal(plaintext []byte, aad string) ([]byte, error) {
	nonce := make([]byte, k.seal.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	return k.seal.Seal(nonce, nonce, plaintext, []byte(aad)), nil
}

// Open reverses Seal; an error means wrong key, wrong use or corruption.
func (k *Keys) Open(sealed []byte, aad string) ([]byte, error) {
	n := k.seal.NonceSize()
	if len(sealed) < n {
		return nil, errors.New("sealed value too short")
	}
	return k.seal.Open(nil, sealed[:n], sealed[n:], []byte(aad))
}
