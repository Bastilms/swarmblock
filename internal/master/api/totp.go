package api

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1" // HMAC core of RFC 6238 only; no signature or hash of data is formed with it
	"crypto/subtle"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"net/url"
)

const (
	totpSecretLen = 20 // bytes (160 bits)
	totpStep      = 30 // seconds
	totpDigits    = 6
	totpWindow    = 1 // steps before and after the current one
)

var errTOTPSecret = errors.New("sealed totp secret is malformed")

// totpCode is the HOTP value (RFC 4226) of the time step, six digits.
func totpCode(secret []byte, step int64) string {
	mac := hmac.New(sha1.New, secret)
	var counter [8]byte
	binary.BigEndian.PutUint64(counter[:], uint64(step))
	mac.Write(counter[:])
	h := mac.Sum(nil)
	off := h[len(h)-1] & 0x0f
	bin := binary.BigEndian.Uint32(h[off:off+4]) & 0x7fffffff
	return fmt.Sprintf("%0*d", totpDigits, bin%1000000)
}

// totpVerify checks code against the steps around nowMs and returns the step it matches.
func totpVerify(secret []byte, code string, nowMs int64) (int64, bool) {
	if len(code) != totpDigits {
		return 0, false
	}
	for _, c := range []byte(code) {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	now := nowMs / 1000 / totpStep
	found, ok := int64(0), false
	for step := now - totpWindow; step <= now+totpWindow; step++ {
		if subtle.ConstantTimeCompare([]byte(totpCode(secret, step)), []byte(code)) == 1 {
			found, ok = step, true
		}
	}
	return found, ok
}

// totpBase32 is the secret as authenticator apps type it: Base32 without padding (RFC 4648).
func totpBase32(secret []byte) string {
	return base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(secret)
}

// totpURI is the otpauth URI that authenticator apps read.
func totpURI(issuer, account string, secret []byte) string {
	return fmt.Sprintf("otpauth://totp/%s:%s?secret=%s&issuer=%s&algorithm=SHA1&digits=%d&period=%d",
		url.PathEscape(issuer), url.PathEscape(account), totpBase32(secret), url.QueryEscape(issuer), totpDigits, totpStep)
}

func newTOTPSecret() ([]byte, error) { return randomBytes(totpSecretLen) }

// sealer seals TOTP secrets with AES-256-GCM; the user name is authenticated data, so a sealed secret
// cannot be moved to another user.
type sealer struct{ aead cipher.AEAD }

const sealContext = "swarmblock user totp v1:"

func newSealer(key []byte) (*sealer, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("totp key: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("totp key: %w", err)
	}
	return &sealer{aead: aead}, nil
}

// seal returns nonce || ciphertext || tag.
func (z *sealer) seal(user string, secret []byte) ([]byte, error) {
	nonce, err := randomBytes(z.aead.NonceSize())
	if err != nil {
		return nil, err
	}
	return z.aead.Seal(nonce, nonce, secret, []byte(sealContext+user)), nil
}

func (z *sealer) open(user string, blob []byte) ([]byte, error) {
	n := z.aead.NonceSize()
	if len(blob) < n {
		return nil, errTOTPSecret
	}
	secret, err := z.aead.Open(nil, blob[:n], blob[n:], []byte(sealContext+user))
	if err != nil {
		return nil, errTOTPSecret
	}
	return secret, nil
}
