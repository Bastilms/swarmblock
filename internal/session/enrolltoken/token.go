// Package enrolltoken encodes and parses the one-time enrollment token. Text form: "swbe1." followed by base64url
// (no padding) of: version u8 | secret[32] | ca_fingerprint[32] | master_key_id[32] | zone_len u8 | zone |
// endpoint_len u16 (big endian) | endpoint. The master creates tokens, the client parses them.
package enrolltoken

import (
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"regexp"
	"unicode/utf8"
)

const (
	prefix    = "swbe1."
	version   = 1
	maxText   = 1024
	maxZone   = 64
	maxEndpt  = 255
	fixedSize = 1 + 32 + 32 + 32 + 1 + 2
)

// Token is a decoded enrollment token.
type Token struct {
	Secret        [32]byte
	CAFingerprint [32]byte // SHA-256 of the master CA certificate (DER)
	MasterKeyID   [32]byte // SHA-256 of the master's hybrid public key
	Zone          string
	Endpoint      string // host:port of the enrollment listener
}

var (
	zoneRE     = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	ErrInvalid = errors.New("invalid enrollment token")
)

// Encode returns the text form of t.
func (t Token) Encode() (string, error) {
	if !zoneRE.MatchString(t.Zone) {
		return "", fmt.Errorf("%w: zone", ErrInvalid)
	}
	if e := t.Endpoint; e == "" || len(e) > maxEndpt || !isGraphic(e) {
		return "", fmt.Errorf("%w: endpoint", ErrInvalid)
	}
	b := make([]byte, 0, fixedSize+len(t.Zone)+len(t.Endpoint))
	b = append(b, version)
	b = append(b, t.Secret[:]...)
	b = append(b, t.CAFingerprint[:]...)
	b = append(b, t.MasterKeyID[:]...)
	b = append(b, byte(len(t.Zone)))
	b = append(b, t.Zone...)
	b = binary.BigEndian.AppendUint16(b, uint16(len(t.Endpoint)))
	b = append(b, t.Endpoint...)
	return prefix + base64.RawURLEncoding.EncodeToString(b), nil
}

// Parse decodes the text form strictly: the length must match exactly.
func Parse(text string) (Token, error) {
	if len(text) > maxText {
		return Token{}, fmt.Errorf("%w: too long", ErrInvalid)
	}
	body, ok := cutPrefix(text, prefix)
	if !ok {
		return Token{}, fmt.Errorf("%w: prefix", ErrInvalid)
	}
	raw, err := base64.RawURLEncoding.DecodeString(body)
	if err != nil || len(raw) < fixedSize {
		return Token{}, fmt.Errorf("%w: encoding", ErrInvalid)
	}
	if raw[0] != version {
		return Token{}, fmt.Errorf("%w: version %d", ErrInvalid, raw[0])
	}
	var t Token
	p := 1
	p += copy(t.Secret[:], raw[p:p+32])
	p += copy(t.CAFingerprint[:], raw[p:p+32])
	p += copy(t.MasterKeyID[:], raw[p:p+32])
	zl := int(raw[p])
	p++
	if len(raw) < p+zl+2 {
		return Token{}, fmt.Errorf("%w: length", ErrInvalid)
	}
	t.Zone = string(raw[p : p+zl])
	p += zl
	el := int(binary.BigEndian.Uint16(raw[p : p+2]))
	p += 2
	if len(raw) != p+el || !utf8.Valid(raw[p:]) {
		return Token{}, fmt.Errorf("%w: length", ErrInvalid)
	}
	t.Endpoint = string(raw[p:])
	if !zoneRE.MatchString(t.Zone) || t.Endpoint == "" || len(t.Endpoint) > maxEndpt || !isGraphic(t.Endpoint) {
		return Token{}, fmt.Errorf("%w: zone or endpoint", ErrInvalid)
	}
	return t, nil
}

func cutPrefix(s, p string) (string, bool) {
	if len(s) < len(p) || s[:len(p)] != p {
		return "", false
	}
	return s[len(p):], true
}

func isGraphic(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}
