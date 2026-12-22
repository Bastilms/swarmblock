package api

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// Argon2id parameters of new hashes (64 MiB, 3 passes, 1 lane), as in the reference.
const (
	argonMemKiB  = 64 * 1024
	argonTime    = 3
	argonThreads = 1
	argonKeyLen  = 32
	argonSaltLen = 16
	maxArgonMem  = 256 * 1024
	maxArgonTime = 16
	maxArgonPar  = 16
	minPassword  = 12   // characters
	maxPassword  = 1024 // bytes; bounds the cost of hashing
)

// validUserName accepts 1..64 characters of [a-z0-9._-], without "." and "..".
func validUserName(name string) bool {
	if len(name) < 1 || len(name) > 64 || name == "." || name == ".." {
		return false
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// validatePassword checks a new password: at least 12 characters, at most 1024 bytes.
func validatePassword(pw string) error {
	if len(pw) > maxPassword {
		return errBadRequest(fmt.Sprintf("password must be at most %d bytes long", maxPassword))
	}
	if utf8.RuneCountInString(pw) < minPassword {
		return errBadRequest(fmt.Sprintf("password must be at least %d characters long", minPassword))
	}
	return nil
}

// hashPassword returns the PHC string $argon2id$v=19$m=..,t=..,p=..$<salt>$<hash>, Base64 without padding.
func hashPassword(pw string) (string, error) {
	salt := make([]byte, argonSaltLen)
	if _, err := rand.Read(salt); err != nil {
		return "", fmt.Errorf("salt: %w", err)
	}
	key := argon2.IDKey([]byte(pw), salt, argonTime, argonMemKiB, argonThreads, argonKeyLen)
	return fmt.Sprintf("$argon2id$v=19$m=%d,t=%d,p=%d$%s$%s", argonMemKiB, argonTime, argonThreads,
		base64.RawStdEncoding.EncodeToString(salt), base64.RawStdEncoding.EncodeToString(key)), nil
}

// verifyPassword checks pw against an encoded hash in constant time. Malformed or out-of-bounds hashes
// never verify.
func verifyPassword(pw, encoded string) bool {
	parts := strings.Split(encoded, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	var m, t, p uint64
	for _, kv := range strings.Split(parts[3], ",") {
		k, v, ok := strings.Cut(kv, "=")
		n, err := strconv.ParseUint(v, 10, 32)
		if !ok || err != nil {
			return false
		}
		switch k {
		case "m":
			m = n
		case "t":
			t = n
		case "p":
			p = n
		default:
			return false
		}
	}
	if m < 8 || m > maxArgonMem || t < 1 || t > maxArgonTime || p < 1 || p > maxArgonPar {
		return false
	}
	salt, err1 := base64.RawStdEncoding.DecodeString(parts[4])
	want, err2 := base64.RawStdEncoding.DecodeString(parts[5])
	if err1 != nil || err2 != nil || len(salt) < 8 || len(want) < 16 || len(want) > 64 {
		return false
	}
	got := argon2.IDKey([]byte(pw), salt, uint32(t), uint32(m), uint8(p), uint32(len(want)))
	return subtle.ConstantTimeCompare(got, want) == 1
}

// acquireHash takes one of the slots that limit concurrent password hashing; a busy server answers 503.
func (s *Server) acquireHash(done <-chan struct{}) error {
	select {
	case s.hashSlots <- struct{}{}:
		return nil
	case <-time.After(hashWait):
		return errUnavailable(2)
	case <-done:
		return errUnavailable(2)
	}
}

func (s *Server) releaseHash() { <-s.hashSlots }

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("random: %w", err)
	}
	return b, nil
}
