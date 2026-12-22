package master

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// SignScenarioSource parses a TOML scenario source and signs it as a package with the given version. The package
// is what SetScenarios would send; this path serves offline distribution.
func SignScenarioSource(kp *sign.KeyPair, source []byte, version uint64, nowMs int64) (wire.Signed, error) {
	defs, err := scenario.ParseSource(source)
	if err != nil {
		return wire.Signed{}, fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	payload, err := scenario.Encode(scenario.Set{Version: version, IssuedAtMs: nowMs, Scenarios: defs})
	if err != nil {
		return wire.Signed{}, err
	}
	if len(payload) > wire.MaxPackageBytes {
		return wire.Signed{}, fmt.Errorf("%w: package too large", ErrInvalid)
	}
	return kp.Sign(sign.ContextScenarios, json.RawMessage(payload))
}

// VerifyScenarioPackage checks a signed package against the master key and decodes it.
func VerifyScenarioPackage(master *sign.PublicKey, s wire.Signed) (scenario.Set, error) {
	var raw json.RawMessage
	ks := sign.KeySet{master.KeyID(): master}
	if err := ks.Verify(sign.ContextScenarios, s, wire.MaxPackageBytes, &raw); err != nil {
		return scenario.Set{}, err
	}
	return scenario.Decode(raw)
}

// CreateAdminToken creates an API token with the admin role and returns the secret once. Only its SHA-256 hash is
// stored. It is the bootstrap for the first admin of the admin API.
func CreateAdminToken(ctx context.Context, st store.Store, name string, ttl time.Duration) (string, error) {
	if ttl <= 0 {
		return "", fmt.Errorf("%w: ttl must be positive", ErrInvalid)
	}
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	now := time.Now().UnixMilli()
	id, err := newID()
	if err != nil {
		return "", err
	}
	// The admin API hashes the decoded secret and reads the id from the token text "swbt1.<id>.<secret>".
	err = st.CreateAPIToken(ctx, store.APIToken{
		ID: id, Name: name, Scope: "master", Hash: sha256.Sum256(raw), Role: store.RoleAdmin,
		ExpiresMs: now + ttl.Milliseconds(), CreatedMs: now,
	})
	if err != nil {
		return "", mapStoreErr(err)
	}
	return "swbt1." + id + "." + base64.RawURLEncoding.EncodeToString(raw), nil
}
