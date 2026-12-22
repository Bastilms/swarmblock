// Package agentproto is the protocol between a bouncer and its bouncer agents: paths and message types. Both
// sides import it, so that the agent does not depend on the bouncer's target code.
package agentproto

import "git.ar21.de/sebleh/swarmblock/internal/wire"

// Paths of the bouncer's agent endpoints. Enrollment runs on its own listener (no client certificate); the
// others need the agent's certificate (mutual TLS).
const (
	PathEnroll   = "/v1/enroll"   // POST EnrollRequest -> CertResponse
	PathRenew    = "/v1/renew"    // POST RenewRequest -> CertResponse
	PathSnapshot = "/v1/snapshot" // GET -> the signed snapshot as the master sent it
	PathDeltas   = "/v1/deltas"   // GET ?from=<version> -> []signed deltas
	PathControl  = "/v1/control"  // GET -> the signed control frame of the master, unchanged; 503 if none is valid
)

// MaxDeltasBody bounds the answer of PathDeltas. The bouncer keeps the answer within wire.MaxListBytes; the rest
// is the JSON array around the messages.
const MaxDeltasBody = wire.MaxListBytes + 1<<20

// MaxBodyBytes bounds the request bodies of the enrollment and renewal.
const MaxBodyBytes = 32 << 10

// EnrollRequest carries the secret of the one-time token (base64url) and the CSR (DER, ML-DSA-65 key with
// proof of possession).
type EnrollRequest struct {
	Token string `json:"token"`
	CSR   []byte `json:"csr"`
}

// RenewRequest carries the CSR of a renewal; the key is the agent's current key.
type RenewRequest struct {
	CSR []byte `json:"csr"`
}

// CertResponse is the issued certificate (DER) and the CA of the bouncer (DER), which the agent pins.
type CertResponse struct {
	Cert []byte `json:"cert"`
	CA   []byte `json:"ca"`
}
