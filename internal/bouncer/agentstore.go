package bouncer

import (
	"context"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"regexp"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
)

// agentRecord is one agent token and the agent it enrolled. The token is single use.
type agentRecord struct {
	Name           string `json:"name"`
	Zone           string `json:"zone"`
	TokenHash      string `json:"token_sha256"`
	TokenExpiresMs int64  `json:"token_expires_ms"`
	Used           bool   `json:"used,omitempty"`
	Revoked        bool   `json:"revoked,omitempty"`
	KeyHash        string `json:"key_sha256,omitempty"` // hash of the public key of the agent's certificate
}

// spkiHash identifies the public key of a certificate or request: SHA-256 of its SubjectPublicKeyInfo, hex.
func spkiHash(spki []byte) string {
	sum := sha256.Sum256(spki)
	return hex.EncodeToString(sum[:])
}

// csrKeyHash returns the key hash of a signing request whose proof of possession checks.
func csrKeyHash(csrDER []byte) (string, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return "", err
	}
	if err := csr.CheckSignature(); err != nil {
		return "", fmt.Errorf("proof of possession: %w", err)
	}
	return spkiHash(csr.RawSubjectPublicKeyInfo), nil
}

// agentNameRE is the identity form of pki (a-z, 0-9, hyphen, 1 to 64 characters).
var agentNameRE = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// agentStore is the registry of agent tokens and agents, in agents.json of the state directory.
type agentStore struct {
	path string
	mu   sync.Mutex
}

// CreateAgentToken creates a single-use enrollment token for a new agent name. The secret is returned once.
func (s *agentStore) CreateAgentToken(name, zone string, ttl time.Duration, now time.Time) (string, error) {
	unlock, err := lockRecords(s.path)
	if err != nil {
		return "", err
	}
	defer unlock()
	if !agentNameRE.MatchString(name) {
		return "", fmt.Errorf("agent name %q: use a-z, 0-9 and hyphen, up to 64 characters", name)
	}
	if ttl <= 0 || ttl > maxTokenTTL {
		return "", fmt.Errorf("ttl must be between 1 second and %d days", int(maxTokenTTL.Hours()/24))
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, err := loadRecords[agentRecord](s.path)
	if err != nil {
		return "", err
	}
	for _, r := range recs {
		if r.Name == name && !r.Revoked {
			return "", fmt.Errorf("an active agent named %q exists", name)
		}
	}
	secret, err := newSecret()
	if err != nil {
		return "", err
	}
	recs = append(recs, agentRecord{Name: name, Zone: zone, TokenHash: hashSecret(secret),
		TokenExpiresMs: now.Add(ttl).UnixMilli()})
	return secret, saveRecords(s.path, recs)
}

// ClaimAgent consumes the token and returns the agent it enrolls, with the hash of the agent's key.
func (s *agentStore) ClaimAgent(secret, keyHash string, now time.Time) (agentRecord, error) {
	unlock, err := lockRecords(s.path)
	if err != nil {
		return agentRecord{}, err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, err := loadRecords[agentRecord](s.path)
	if err != nil {
		return agentRecord{}, err
	}
	want := hashSecret(secret)
	for i, r := range recs {
		if r.TokenHash != want {
			continue
		}
		if r.Used || r.Revoked || now.UnixMilli() >= r.TokenExpiresMs {
			return agentRecord{}, errors.New("enrollment token not valid")
		}
		recs[i].Used = true
		recs[i].KeyHash = keyHash
		return recs[i], saveRecords(s.path, recs)
	}
	return agentRecord{}, errors.New("enrollment token not valid")
}

// AgentActive reports whether the key is the enrolled key of the agent name and not revoked. The key matters: a
// name that was revoked and enrolled again must not revive the certificate of the earlier agent.
func (s *agentStore) AgentActive(name, keyHash string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, err := loadRecords[agentRecord](s.path)
	if err != nil {
		return false, err
	}
	for _, r := range recs {
		if r.Name == name && r.Used && !r.Revoked && r.KeyHash == keyHash {
			return true, nil
		}
	}
	return false, nil
}

// RenewAgentKey moves an active agent to a new key after its renewal has been authenticated.
func (s *agentStore) RenewAgentKey(name, oldHash, newHash string) error {
	unlock, err := lockRecords(s.path)
	if err != nil {
		return err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, err := loadRecords[agentRecord](s.path)
	if err != nil {
		return err
	}
	for i := range recs {
		if recs[i].Name == name && recs[i].Used && !recs[i].Revoked && recs[i].KeyHash == oldHash {
			recs[i].KeyHash = newHash
			return saveRecords(s.path, recs)
		}
	}
	return errors.New("agent is not active")
}

// RevokeAgent revokes the agents of a name (and their unused tokens).
func (s *agentStore) RevokeAgent(name string) (int, error) {
	unlock, err := lockRecords(s.path)
	if err != nil {
		return 0, err
	}
	defer unlock()
	s.mu.Lock()
	defer s.mu.Unlock()
	recs, err := loadRecords[agentRecord](s.path)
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
	return n, saveRecords(s.path, recs)
}

// loadOrCreateCA returns the bouncer's CA of the agents, creating it on first use. Its key is sealed with the
// passphrase (AES-256-GCM, Argon2id), as the master's CA.
func loadOrCreateCA(ctx context.Context, dir string, passphrase []byte, bouncerID string) (*pki.CA, error) {
	ks, err := pki.NewFileKeyStore(dir, passphrase)
	if err != nil {
		return nil, err
	}
	ca, err := pki.LoadCA(ctx, ks)
	if err == nil {
		return ca, nil
	}
	if !errors.Is(err, fs.ErrNotExist) {
		return nil, fmt.Errorf("agent CA: %w", err)
	}
	if ca, err = pki.NewCA(bouncerID); err != nil {
		return nil, err
	}
	return ca, pki.SaveCA(ctx, ks, ca)
}
