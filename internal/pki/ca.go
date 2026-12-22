package pki

import (
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/netip"
	"net/url"
	"time"
)

// Lifetimes as in the reference: the CA lasts 10 years, a master's server certificate one year.
const (
	CAValidity         = 3650 * 24 * time.Hour
	ServerCertValidity = 365 * 24 * time.Hour
	clockSkew          = 5 * time.Minute
)

var (
	ErrCSR          = errors.New("invalid csr")
	ErrNotCA        = errors.New("not a ca certificate")
	ErrKeyMismatch  = errors.New("certificate does not match the key")
	ErrRoleNotIssue = errors.New("identity role cannot be issued this way")
)

// CA is the internal certificate authority of one master.
type CA struct {
	cert *x509.Certificate
	key  *mldsa.PrivateKey
}

// NewCA creates a self-signed CA with path length 0 for master. The name only appears in the subject.
func NewCA(master string) (*CA, error) {
	if !validID(master) {
		return nil, ErrIdentity
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	sn, err := serialNumber()
	if err != nil {
		return nil, err
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          sn,
		Subject:               pkix.Name{CommonName: "swarmblock-ca-" + master},
		NotBefore:             now.Add(-clockSkew),
		NotAfter:              now.Add(CAValidity),
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
		MaxPathLenZero:        true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.PublicKey(), key)
	if err != nil {
		return nil, err
	}
	return ParseCA(der, key.Bytes())
}

// ParseCA combines a CA certificate (DER) with its key seed and checks that they belong together.
func ParseCA(der, seed []byte) (*CA, error) {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	if !cert.IsCA {
		return nil, ErrNotCA
	}
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed)
	if err != nil {
		return nil, err
	}
	pub, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || !pub.Equal(key.PublicKey()) {
		return nil, ErrKeyMismatch
	}
	return &CA{cert: cert, key: key}, nil
}

// DER returns the CA certificate.
func (ca *CA) DER() []byte {
	return ca.cert.Raw
}

// Seed returns the ML-DSA-65 seed of the CA key, for the key store.
func (ca *CA) Seed() []byte {
	return ca.key.Bytes()
}

// IssueLeaf issues a certificate for id from a CSR. The CSR must carry an ML-DSA-65 key and a valid
// self-signature (proof of possession). Its subject, names and extensions are ignored. A master gets server
// and client authentication, all other roles client authentication only.
func (ca *CA) IssueLeaf(csrDER []byte, id Identity, validity time.Duration) ([]byte, error) {
	now := time.Now()
	return ca.issue(csrDER, id, now.Add(-clockSkew), now.Add(validity))
}

func (ca *CA) issue(csrDER []byte, id Identity, notBefore, notAfter time.Time) ([]byte, error) {
	csr, err := x509.ParseCertificateRequest(csrDER)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrCSR, err)
	}
	if err := csr.CheckSignature(); err != nil {
		return nil, fmt.Errorf("%w: proof of possession: %v", ErrCSR, err)
	}
	pub, ok := csr.PublicKey.(*mldsa.PublicKey)
	if !ok || pub.Parameters() != mldsa.MLDSA65() {
		return nil, fmt.Errorf("%w: key is not ML-DSA-65", ErrCSR)
	}
	eku := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	if id.Role == RoleMaster {
		eku = append(eku, x509.ExtKeyUsageServerAuth)
	}
	tmpl, err := leafTemplate(id, notBefore, notAfter, eku)
	if err != nil {
		return nil, err
	}
	return x509.CreateCertificate(rand.Reader, tmpl, ca.cert, pub, ca.key)
}

// IssueServer issues the server certificate of a master with the given names and addresses, with a new key.
// It returns the DER certificate and the key.
func (ca *CA) IssueServer(id Identity, dnsNames []string, ips []netip.Addr, validity time.Duration) ([]byte, *mldsa.PrivateKey, error) {
	if id.Role != RoleMaster && id.Role != RoleBouncer {
		return nil, nil, ErrRoleNotIssue
	}
	key, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, nil, err
	}
	now := time.Now()
	tmpl, err := leafTemplate(id, now.Add(-clockSkew), now.Add(validity),
		[]x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth})
	if err != nil {
		return nil, nil, err
	}
	tmpl.DNSNames = dnsNames
	for _, ip := range ips {
		tmpl.IPAddresses = append(tmpl.IPAddresses, net.IP(ip.AsSlice()))
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.PublicKey(), ca.key)
	if err != nil {
		return nil, nil, err
	}
	return der, key, nil
}

// NewCSR creates a DER certificate signing request for key. Signing it proves possession of the key.
func NewCSR(key *mldsa.PrivateKey) ([]byte, error) {
	return x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{}, key)
}

// Fingerprint is the SHA-256 of a DER certificate; enrollment tokens pin the CA by it.
func Fingerprint(der []byte) [sha256.Size]byte {
	return sha256.Sum256(der)
}

// RenewalDelay returns how long to wait before renewing a certificate valid from notBefore to notAfter.
// Renewal is due when less than fraction of the lifetime remains; jitter in [0, 1] brings it forward by up to
// 20 % of that window. The result is zero when renewal is already due.
func RenewalDelay(notBefore, notAfter, now time.Time, fraction, jitter float64) time.Duration {
	window := time.Duration(float64(notAfter.Sub(notBefore)) * clamp01(fraction))
	lead := time.Duration(float64(window) * (1 + 0.2*clamp01(jitter)))
	wait := notAfter.Add(-lead).Sub(now)
	if wait < 0 {
		return 0
	}
	return wait
}

// DefaultRenewFraction renews a certificate when a third of its lifetime remains.
const DefaultRenewFraction = 1.0 / 3.0

// RetryDelay is the wait before retry attempt (0 for the first): 30 s, doubling, at most one hour.
func RetryDelay(attempt int) time.Duration {
	d := 30 * time.Second
	for i := 0; i < attempt && d < time.Hour; i++ {
		d *= 2
	}
	return min(d, time.Hour)
}

func leafTemplate(id Identity, notBefore, notAfter time.Time, eku []x509.ExtKeyUsage) (*x509.Certificate, error) {
	uri, err := id.URI()
	if err != nil {
		return nil, err
	}
	u, err := url.Parse(uri)
	if err != nil {
		return nil, ErrIdentity
	}
	sn, err := serialNumber()
	if err != nil {
		return nil, err
	}
	return &x509.Certificate{
		SerialNumber: sn,
		URIs:         []*url.URL{u},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  eku,
	}, nil
}

// serialNumber is 16 random bytes, positive and non-zero.
func serialNumber() (*big.Int, error) {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return nil, err
	}
	b[0] = b[0]&0x7f | 0x40
	return new(big.Int).SetBytes(b), nil
}

func clamp01(f float64) float64 {
	return min(max(f, 0), 1)
}
