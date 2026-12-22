package bouncer

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"net/netip"
	"os"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// maxTokenTTL bounds the lifetime of pull and agent tokens.
const maxTokenTTL = 365 * 24 * time.Hour

// PullToken is a bearer token of the pull endpoint. Only its SHA-256 hash is stored.
type PullToken struct {
	Name      string   `json:"name"`
	Zone      string   `json:"zone"`
	Networks  []string `json:"networks"` // permitted consumer networks; empty means any
	ExpiresMs int64    `json:"expires_ms"`
	Hash      string   `json:"sha256"`
	Revoked   bool     `json:"revoked,omitempty"`
}

// newSecret returns 256 random bits, base64url without padding.
func newSecret() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func hashSecret(s string) string {
	h := sha256.Sum256([]byte(s))
	return hex.EncodeToString(h[:])
}

// loadRecords reads a JSON list of records. A missing file is an empty list; a corrupt file is an error, so
// that it authenticates nobody.
func loadRecords[T any](path string) ([]T, error) {
	b, err := fsutil.ReadLimited(path, 4<<20, fsutil.ForbidSecret)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var recs []T
	if err := json.Unmarshal(b, &recs); err != nil {
		return nil, fmt.Errorf("%s is corrupt: %w", path, err)
	}
	return recs, nil
}

func saveRecords[T any](path string, recs []T) error {
	b, err := json.Marshal(recs)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(path, b, 0o600)
}

// CreatePullToken creates a token and returns its secret, which is shown once.
func CreatePullToken(path, name, zone string, networks []string, ttl time.Duration, now time.Time) (string, error) {
	unlock, err := lockRecords(path)
	if err != nil {
		return "", err
	}
	defer unlock()
	if ttl <= 0 || ttl > maxTokenTTL {
		return "", fmt.Errorf("ttl must be between 1 second and %d days", int(maxTokenTTL.Hours()/24))
	}
	for _, n := range networks {
		if _, err := netip.ParsePrefix(n); err != nil {
			return "", fmt.Errorf("invalid network %q", n)
		}
	}
	recs, err := loadRecords[PullToken](path)
	if err != nil {
		return "", err
	}
	for _, r := range recs {
		if r.Name == name && !r.Revoked {
			return "", fmt.Errorf("an active token named %q exists", name)
		}
	}
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	recs = append(recs, PullToken{Name: name, Zone: zone, Networks: networks,
		ExpiresMs: now.Add(ttl).UnixMilli(), Hash: hashSecret(secret)})
	return secret, saveRecords(path, recs)
}

// RevokePullToken revokes all active tokens of a name and returns how many were revoked.
func RevokePullToken(path, name string) (int, error) {
	unlock, err := lockRecords(path)
	if err != nil {
		return 0, err
	}
	defer unlock()
	recs, err := loadRecords[PullToken](path)
	if err != nil {
		return 0, err
	}
	n := 0
	for i := range recs {
		if recs[i].Name == name && !recs[i].Revoked {
			recs[i].Revoked = true
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, saveRecords(path, recs)
}

// AuthenticatePull returns the token that matches the bearer secret, if it is valid for zone, peer and now.
func AuthenticatePull(path, secret, zone string, peer netip.Addr, now time.Time) (PullToken, error) {
	recs, err := loadRecords[PullToken](path)
	if err != nil {
		return PullToken{}, err
	}
	want := hashSecret(secret)
	for _, r := range recs {
		if subtle.ConstantTimeCompare([]byte(r.Hash), []byte(want)) != 1 {
			continue
		}
		switch {
		case r.Revoked, now.UnixMilli() >= r.ExpiresMs, r.Zone != zone:
			return PullToken{}, errors.New("token not valid")
		case !inNetworks(r.Networks, peer):
			return PullToken{}, errors.New("peer network not permitted for this token")
		}
		return r, nil
	}
	return PullToken{}, errors.New("unknown token")
}

// inNetworks tells whether addr is in one of the networks; an empty list permits every address.
func inNetworks(nets []string, addr netip.Addr) bool {
	if len(nets) == 0 {
		return true
	}
	for _, n := range nets {
		if p, err := netip.ParsePrefix(n); err == nil && p.Contains(addr.Unmap()) {
			return true
		}
	}
	return false
}

func isNotExist(err error) bool {
	return errors.Is(err, fs.ErrNotExist) || errors.Is(err, os.ErrNotExist)
}

// PullTokenInfo is what the list command shows: never the secret.
type PullTokenInfo struct {
	Name, Zone string
	ExpiresMs  int64
	Revoked    bool
}

// ListPullTokens returns the tokens without their secrets.
func ListPullTokens(path string) ([]PullTokenInfo, error) {
	recs, err := loadRecords[PullToken](path)
	if err != nil {
		return nil, err
	}
	out := make([]PullTokenInfo, 0, len(recs))
	for _, r := range recs {
		out = append(out, PullTokenInfo{Name: r.Name, Zone: r.Zone, ExpiresMs: r.ExpiresMs, Revoked: r.Revoked})
	}
	return out, nil
}
