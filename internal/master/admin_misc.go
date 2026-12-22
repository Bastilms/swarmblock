package master

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/scenario"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

const (
	stateScenarioPkg = "scenarios.package"
	stateScenarioVer = "scenarios.version"
	maxTokenTTL      = 7 * 24 * time.Hour
)

// SetScenarios validates a TOML scenario source, signs it as the next scenario package and sends it to all
// clients (admin only). Clients accept only packages with a higher version.
func (m *Master) SetScenarios(ctx context.Context, actor Actor, source []byte) error {
	if err := actor.require(store.RoleAdmin); err != nil {
		return err
	}
	defs, err := scenario.ParseSource(source)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	// One upload at a time: two of them must never sign the same version.
	m.decide.Lock()
	defer m.decide.Unlock()
	m.mu.Lock()
	// The Unix time, as `scenario sign` uses it: so clients that hold a locally signed package accept the next upload.
	ver := max(m.scenVersion+1, uint64(m.Now()/1000))
	m.mu.Unlock()
	payload, err := scenario.Encode(scenario.Set{Version: ver, IssuedAtMs: m.Now(), Scenarios: defs})
	if err != nil {
		return err
	}
	if len(payload) > wire.MaxPackageBytes {
		return fmt.Errorf("%w: package too large", ErrInvalid)
	}
	signed, err := m.keys.Sign(sign.ContextScenarios, json.RawMessage(payload))
	if err != nil {
		return err
	}
	b, err := json.Marshal(signed)
	if err != nil {
		return err
	}
	if _, err := m.st.AppendAudit(ctx, *m.auditBy(actor, "scenarios.set", "scenarios",
		map[string]any{"version": ver, "scenarios": len(defs)})); err != nil {
		return mapStoreErr(err)
	}
	// The version goes first: a crash in between skips a version instead of using it twice.
	if err := m.st.SetState(ctx, stateScenarioVer, fmt.Sprint(ver)); err != nil {
		return mapStoreErr(err)
	}
	if err := m.st.SetState(ctx, stateScenarioPkg, string(b)); err != nil {
		return mapStoreErr(err)
	}
	m.mu.Lock()
	m.scenPkg = &signed
	m.scenVersion = ver
	m.mu.Unlock()
	zs, err := m.st.Zones(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	for _, z := range zs {
		m.notify(z.ID)
	}
	return nil
}

// CreateEnrollmentToken creates a one-time enrollment token for a zone and kind (operator). The token is returned
// once, in the text form of the enrolltoken package. Only the SHA-256 of that text is stored: the enrollment
// request carries the same text, and handleEnroll hashes it after parsing it strictly (see tokenHash).
func (m *Master) CreateEnrollmentToken(ctx context.Context, actor Actor, zone string, kind store.ClientKind,
	ttl time.Duration) (string, error) {
	if err := actor.require(store.RoleOperator); err != nil {
		return "", err
	}
	if ttl <= 0 || ttl > maxTokenTTL {
		return "", fmt.Errorf("%w: token ttl must be positive and at most 7 days", ErrInvalid)
	}
	if !validID(zone) {
		return "", fmt.Errorf("%w: zone ID", ErrInvalid)
	}
	if _, err := m.st.Zone(ctx, zone); err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return "", fmt.Errorf("%w: zone %s does not exist", ErrInvalid, zone)
		}
		return "", mapStoreErr(err)
	}
	tok := enrolltoken.Token{
		CAFingerprint: pki.Fingerprint(m.ca.DER()),
		MasterKeyID:   sha256.Sum256(m.keys.Public().Bytes()),
		Zone:          zone,
		Endpoint:      m.cfg.EnrollPublicEndpoint,
	}
	if _, err := rand.Read(tok.Secret[:]); err != nil {
		return "", err
	}
	text, err := tok.Encode()
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrInvalid, err)
	}
	now := m.Now()
	if _, err := m.st.AppendAudit(ctx, *m.auditBy(actor, "enrollment.token_created", zone,
		map[string]any{"kind": kind})); err != nil {
		return "", mapStoreErr(err)
	}
	if err := m.st.CreateEnrollmentToken(ctx, tokenHash(text), zone, kind,
		now+ttl.Milliseconds(), actor.Name); err != nil {
		return "", mapStoreErr(err)
	}
	return text, nil
}

// tokenHash is the stored form of an enrollment token: SHA-256 of its text form, exactly as the client sent it.
// The text is parsed strictly before, so only well-formed tokens are hashed.
func tokenHash(text string) [sha256.Size]byte { return sha256.Sum256([]byte(text)) }

// AuditEvents reads the audit log, newest first (viewer).
func (m *Master) AuditEvents(ctx context.Context, actor Actor, f store.AuditFilter, limit int, beforeID int64) ([]store.AuditEvent, error) {
	if err := actor.require(store.RoleViewer); err != nil {
		return nil, err
	}
	evs, err := m.st.AuditEvents(ctx, f, limit, beforeID)
	return evs, mapStoreErr(err)
}

// loadState restores what the master keeps in the store: allowlists, known services, the scenario package and
// the dry-run state read by streams. It runs once at start.
func (m *Master) loadState(ctx context.Context) error {
	lists, err := m.st.Allowlists(ctx)
	if err != nil {
		return mapStoreErr(err)
	}
	m.mu.Lock()
	for scope, entries := range lists {
		for _, e := range entries {
			p, err := netip.ParsePrefix(e)
			if err != nil {
				m.mu.Unlock()
				return fmt.Errorf("allowlist %s: %w", scope, err)
			}
			m.allow[scope] = append(m.allow[scope], p)
		}
	}
	m.mu.Unlock()
	if err := m.loadKnown(ctx); err != nil {
		return err
	}
	s, err := m.st.State(ctx, stateScenarioPkg)
	if err == store.ErrNotFound {
		return nil
	}
	if err != nil {
		return mapStoreErr(err)
	}
	var signed wire.Signed
	if err := json.Unmarshal([]byte(s), &signed); err != nil {
		return fmt.Errorf("scenario package: %w", err)
	}
	v, err := m.st.State(ctx, stateScenarioVer)
	if err != nil {
		return mapStoreErr(err)
	}
	var ver uint64
	if _, err := fmt.Sscan(v, &ver); err != nil {
		return fmt.Errorf("scenario version: %w", err)
	}
	m.mu.Lock()
	m.scenPkg = &signed
	m.scenVersion = ver
	m.mu.Unlock()
	return nil
}
