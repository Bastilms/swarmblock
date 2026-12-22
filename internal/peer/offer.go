// Package peer holds the parts of the federation between masters that need no master state: the signed offer
// that pins a peer, the peer policies, the hop chain of relayed decisions, the abuse counter and the HTTP
// transport. The decision logic is in internal/master (federation*.go).
package peer

import (
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// MaxOfferBytes bounds an offer before it is decoded (ADR-0021).
const MaxOfferBytes = 64 << 10

// Offer is the public part of a master that a peer pins: identity, dial endpoint, CA and signing key. Its
// authenticity rests on comparing the fingerprints out of band, as the importing operator does.
type Offer struct {
	Master     string `json:"master"`
	Operator   string `json:"operator,omitempty"`
	Endpoint   string `json:"endpoint,omitempty"` // empty if the master cannot be dialed (it dials)
	ServerName string `json:"server_name"`
	CA         []byte `json:"ca"`         // DER
	PublicKey  []byte `json:"public_key"` // hybrid
	KeyID      string `json:"key_id"`
}

// Fingerprints are the values an operator compares out of band before pinning an offer.
type Fingerprints struct {
	CA    string // hex SHA-256 of the CA certificate
	KeyID string // hex SHA-256 of the hybrid public key
}

var (
	idPattern      = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)
	ErrOffer       = errors.New("invalid offer")
	errOfferSigned = errors.New("offer signature does not match its key")
)

// ValidID reports whether s is a master, operator or zone ID: 1 to 64 characters of [a-z0-9-].
func ValidID(s string) bool { return idPattern.MatchString(s) }

// SignOffer signs the offer of kp with its own key. The CA, the key and its ID are taken from kp and ca.
func SignOffer(kp *sign.KeyPair, ca []byte, o Offer) (wire.Signed, error) {
	o.CA = ca
	o.PublicKey = kp.Public().Bytes()
	o.KeyID = kp.Public().KeyID()
	if err := o.check(); err != nil {
		return wire.Signed{}, err
	}
	return kp.Sign(sign.ContextPeerOffer, o)
}

// ParseOffer verifies a signed offer and returns it. The key in the offer must be the key that signed it.
func ParseOffer(raw []byte) (Offer, error) {
	if len(raw) > MaxOfferBytes {
		return Offer{}, fmt.Errorf("%w: larger than %d bytes", ErrOffer, MaxOfferBytes)
	}
	var s wire.Signed
	if err := json.Unmarshal(raw, &s); err != nil {
		return Offer{}, fmt.Errorf("%w: %v", ErrOffer, err)
	}
	// The payload names its key; that key must match the key ID of the envelope before it verifies anything.
	var unverified Offer
	if err := json.Unmarshal(s.Payload, &unverified); err != nil {
		return Offer{}, fmt.Errorf("%w: %v", ErrOffer, err)
	}
	pk, err := sign.ParsePublicKey(unverified.PublicKey)
	if err != nil {
		return Offer{}, fmt.Errorf("%w: %v", ErrOffer, err)
	}
	if pk.KeyID() != s.KeyID {
		return Offer{}, errOfferSigned
	}
	var o Offer
	if err := (sign.KeySet{s.KeyID: pk}).Verify(sign.ContextPeerOffer, s, MaxOfferBytes, &o); err != nil {
		return Offer{}, fmt.Errorf("%w: %v", ErrOffer, err)
	}
	if err := o.check(); err != nil {
		return Offer{}, err
	}
	return o, nil
}

// Prints returns the fingerprints an operator compares: those of the CA and of the signing key.
func (o Offer) Prints() Fingerprints {
	fp := pki.Fingerprint(o.CA)
	return Fingerprints{CA: fmt.Sprintf("%x", fp[:]), KeyID: o.KeyID}
}

func (o Offer) check() error {
	if !ValidID(o.Master) {
		return fmt.Errorf("%w: master id", ErrOffer)
	}
	if o.Operator != "" && !ValidID(o.Operator) {
		return fmt.Errorf("%w: operator id", ErrOffer)
	}
	if o.Endpoint != "" {
		if _, _, err := net.SplitHostPort(o.Endpoint); err != nil {
			return fmt.Errorf("%w: endpoint must be host:port", ErrOffer)
		}
	}
	if o.ServerName == "" || len(o.ServerName) > 255 {
		return fmt.Errorf("%w: server name", ErrOffer)
	}
	cert, err := x509.ParseCertificate(o.CA)
	if err != nil || !cert.IsCA {
		return fmt.Errorf("%w: ca is not a certificate authority", ErrOffer)
	}
	pk, err := sign.ParsePublicKey(o.PublicKey)
	if err != nil {
		return fmt.Errorf("%w: public key", ErrOffer)
	}
	if pk.KeyID() != o.KeyID {
		return fmt.Errorf("%w: key id does not match the key", ErrOffer)
	}
	return nil
}
