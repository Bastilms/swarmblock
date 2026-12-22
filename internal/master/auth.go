package master

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// Errors of the client listener. Handlers map them to HTTP status codes.
var (
	errUnauthenticated = errors.New("unauthenticated")
	errForbiddenRole   = errors.New("role not allowed for this path")
)

// caller is the authenticated client or bouncer of one request.
type caller struct {
	zone, id string
	kind     store.ClientKind
	client   store.Client
	addr     netip.Addr
	viaPrev  bool      // authenticated with the previous certificate, see handleRenew
	notAfter time.Time // expiry of the certificate used; a stream ends at it
}

// keyDigest is the key ID of an ML-DSA-65 public key: SHA-256 of its encoding, as the store keeps it.
func keyDigest(pub *mldsa.PublicKey) [32]byte {
	return sha256.Sum256(pub.Bytes())
}

// authenticate checks a request of a client or bouncer: the certificate must be a valid ML-DSA-65 client
// certificate, the client must be active with the same key, and neither the key nor the certificate may be
// revoked. It runs on every request and on every wake-up of a running stream.
func (m *Master) authenticate(ctx context.Context, r *http.Request, kinds ...store.ClientKind) (caller, error) {
	id, err := pki.PeerIdentity(r, pki.RoleClient, pki.RoleBouncer)
	if err != nil {
		return caller{}, errUnauthenticated
	}
	kind := store.KindClient
	if id.Role == pki.RoleBouncer {
		kind = store.KindBouncer
	}
	if !kindIn(kind, kinds) {
		return caller{}, errForbiddenRole
	}
	cert := r.TLS.PeerCertificates[0]
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || m.Now() >= cert.NotAfter.UnixMilli() {
		return caller{}, errUnauthenticated
	}
	client, err := m.st.Client(ctx, id.Zone, id.ID)
	if err != nil {
		if errors.Is(err, store.ErrNotFound) {
			return caller{}, errUnauthenticated
		}
		return caller{}, fmt.Errorf("load client: %w", err)
	}
	digest := keyDigest(pub)
	if client.Kind != kind || client.Status != store.StatusActive || client.KeyID != hex.EncodeToString(digest[:]) {
		return caller{}, errUnauthenticated
	}
	serial := cert.SerialNumber.Bytes()
	ok, err = serialAccepted(ctx, m.st, client, serial, m.Now())
	if err != nil {
		return caller{}, fmt.Errorf("serial check: %w", err)
	}
	if !ok {
		return caller{}, errUnauthenticated
	}
	for _, rv := range []struct {
		kind  store.RevocationKind
		value []byte
	}{{store.RevokeKeyID, digest[:]}, {store.RevokeCertSerial, serial}} {
		revoked, err := m.st.IsRevoked(ctx, rv.kind, rv.value)
		if err != nil {
			return caller{}, fmt.Errorf("revocation check: %w", err)
		}
		if revoked {
			return caller{}, errUnauthenticated
		}
	}
	addr, err := remoteAddr(r)
	if err != nil {
		return caller{}, errUnauthenticated
	}
	c := caller{zone: id.Zone, id: id.ID, kind: kind, client: client, addr: addr,
		viaPrev: !bytes.Equal(serial, client.CertSerial), notAfter: cert.NotAfter}
	m.trackAddress(ctx, c)
	return c, nil
}

// trackAddress stores a changed source address and raises an alarm. The change never alters existing blocks;
// only an operator confirmation does (ADR-0022).
func (m *Master) trackAddress(ctx context.Context, c caller) {
	text := c.addr.String()
	if c.client.LastAddr == text {
		return
	}
	if err := m.st.SetClientLastAddr(ctx, c.zone, c.id, text); err != nil {
		m.log.Error("cannot store client address", "zone", c.zone, "client", c.id, "error", err)
		return
	}
	if c.client.LastAddr != "" {
		m.alarm(ctx, "client_address_changed", "client_address_changed/"+c.zone+"/"+c.id, c.zone,
			"client source address changed; existing blocks are kept until an operator confirms it",
			map[string]any{"client": c.id, "address": text})
	}
}

func kindIn(k store.ClientKind, kinds []store.ClientKind) bool {
	for _, x := range kinds {
		if x == k {
			return true
		}
	}
	return false
}

// remoteAddr returns the normalised address of the peer of a request.
func remoteAddr(r *http.Request) (netip.Addr, error) {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return netip.Addr{}, err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		return netip.Addr{}, err
	}
	return netset.NormalizeAddr(a), nil
}

// zoneKey is the key of per-client state that spans zones.
func zoneKey(c caller) string { return c.zone + "/" + c.id }
