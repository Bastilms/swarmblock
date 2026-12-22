package pki

import (
	"crypto/mldsa"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"sync"
)

// Own paths are post-quantum only: TLS 1.3, X25519MLKEM768 as the only key exchange, and an ML-DSA-65 key in
// every certificate, checked explicitly (Go has no option to restrict signature schemes). No option allows a
// classical fallback. Session tickets are disabled, so there is no resumption.
var strictCurves = []tls.CurveID{tls.X25519MLKEM768}

var (
	ErrNoCertificate = errors.New("no server certificate")
	ErrNoPeer        = errors.New("no verified client certificate")
	ErrRole          = errors.New("client role not allowed")
	ErrPinnedCA      = errors.New("server did not present the pinned ca")
	ErrClassicalCert = errors.New("certificate key is not ML-DSA-65")
)

// ServerCert is the server certificate of a listener. It can be replaced while the listener runs; new
// handshakes use the new certificate, existing connections keep theirs.
type ServerCert struct {
	mu   sync.RWMutex
	cert *tls.Certificate
}

// Set installs the leaf certificate and its ML-DSA-65 key. The key must match the leaf. chain holds further
// DER certificates sent after the leaf, for example the CA during enrollment.
func (s *ServerCert) Set(leaf []byte, key *mldsa.PrivateKey, chain ...[]byte) error {
	c, err := requireMLDSA(leaf)
	if err != nil {
		return err
	}
	if !c.PublicKey.(*mldsa.PublicKey).Equal(key.PublicKey()) {
		return ErrKeyMismatch
	}
	cert := &tls.Certificate{Certificate: append([][]byte{leaf}, chain...), PrivateKey: key, Leaf: c}
	s.mu.Lock()
	s.cert = cert
	s.mu.Unlock()
	return nil
}

// GetCertificate implements tls.Config.GetCertificate.
func (s *ServerCert) GetCertificate(*tls.ClientHelloInfo) (*tls.Certificate, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.cert == nil {
		return nil, ErrNoCertificate
	}
	return s.cert, nil
}

// StrictServerConfig is the mutual TLS server: every client needs an ML-DSA-65 certificate from clientCAs.
func StrictServerConfig(cert *ServerCert, clientCAs *x509.CertPool) *tls.Config {
	c := serverBase(cert)
	c.ClientAuth = tls.RequireAndVerifyClientCert
	c.ClientCAs = clientCAs
	c.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return ErrNoPeer
		}
		_, err := requireMLDSA(raw[0])
		return err
	}
	return c
}

// EnrollServerConfig is the enrollment server: TLS without client certificates.
func EnrollServerConfig(cert *ServerCert) *tls.Config {
	c := serverBase(cert)
	c.ClientAuth = tls.NoClientCert
	return c
}

// PullServerConfig is the TLS config of the bouncer's pull endpoint. It is the documented exception to the rules
// for own paths: the consumers are foreign programs (curl, nginx, Traefik, providers) that cannot verify ML-DSA-65
// certificates. So the certificate is an ordinary PEM certificate from files, and clients authenticate with a
// bearer token. The key exchange stays post-quantum only, and TLS 1.3 is the only version.
func PullServerConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		CurvePreferences:       strictCurves,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2", "http/1.1"},
		Certificates:           []tls.Certificate{cert},
	}
}

func serverBase(cert *ServerCert) *tls.Config {
	return &tls.Config{
		MinVersion:             tls.VersionTLS13,
		MaxVersion:             tls.VersionTLS13,
		CurvePreferences:       strictCurves,
		SessionTicketsDisabled: true,
		NextProtos:             []string{"h2"},
		GetCertificate:         cert.GetCertificate,
	}
}

// ClientConfig trusts exactly the CA in roots and presents cert as client certificate (nil for none). The
// caller sets ServerName for each connection. The server leaf must be ML-DSA-65.
func ClientConfig(roots *x509.CertPool, cert *tls.Certificate) *tls.Config {
	c := &tls.Config{
		MinVersion:       tls.VersionTLS13,
		MaxVersion:       tls.VersionTLS13,
		CurvePreferences: strictCurves,
		RootCAs:          roots,
		NextProtos:       []string{"h2"},
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return ErrNoPeer
			}
			_, err := requireMLDSA(raw[0])
			return err
		},
	}
	if cert != nil {
		c.Certificates = []tls.Certificate{*cert}
	}
	return c
}

// EnrollClientConfig trusts the one CA whose fingerprint is pinned by the enrollment token. The server must
// send exactly its leaf and that CA, both ML-DSA-65. The leaf is verified against the pinned CA for serverName.
func EnrollClientConfig(pin [32]byte, serverName string) *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		MaxVersion:         tls.VersionTLS13,
		CurvePreferences:   strictCurves,
		NextProtos:         []string{"h2"},
		ServerName:         serverName,
		InsecureSkipVerify: true, // the pinned check below replaces the default verification; it still runs
		VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) != 2 || Fingerprint(raw[1]) != pin {
				return ErrPinnedCA
			}
			ca, err := requireMLDSA(raw[1])
			if err != nil || !ca.IsCA {
				return ErrPinnedCA
			}
			leaf, err := requireMLDSA(raw[0])
			if err != nil {
				return err
			}
			roots := x509.NewCertPool()
			roots.AddCert(ca)
			_, err = leaf.Verify(x509.VerifyOptions{
				Roots:     roots,
				DNSName:   serverName,
				KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
			})
			return err
		},
	}
}

// IsPostQuantum reports whether the negotiated key exchange was a post-quantum hybrid. Callers use it for external
// connections, where classical key exchange is allowed, to count and log the ones that are not.
func IsPostQuantum(cs tls.ConnectionState) bool {
	switch cs.CurveID {
	case tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024:
		return true
	}
	return false
}

// PeerIdentity returns the identity of the verified client certificate of r. With roles given, the identity
// must have one of them; other roles are refused.
func PeerIdentity(r *http.Request, roles ...Role) (Identity, error) {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 {
		return Identity{}, ErrNoPeer
	}
	id, err := IdentityOf(r.TLS.PeerCertificates[0])
	if err != nil {
		return Identity{}, err
	}
	if len(roles) > 0 && !roleIn(id, roles) {
		return Identity{}, fmt.Errorf("%w: %s", ErrRole, id.Role)
	}
	return id, nil
}

// requireMLDSA parses a DER certificate and refuses any key that is not ML-DSA-65.
func requireMLDSA(der []byte) (*x509.Certificate, error) {
	c, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	pub, ok := c.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, ErrClassicalCert
	}
	return c, nil
}
