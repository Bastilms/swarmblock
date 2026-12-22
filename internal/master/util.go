package master

import (
	"crypto/rand"
	"encoding/hex"
)

// newID returns a random 16-byte ID in lower-case hex.
func newID() (string, error) {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}
