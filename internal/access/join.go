package access

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/netset"
	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// ErrRateLimited means the source address joined too often.
var ErrRateLimited = errors.New("rate limited")

const maxCSRBytes = 8 << 10

// joinProof is what the small master signs to prove that it holds the signing key for this token and CSR.
// The key itself is bound by the key ID of the signature (checked against the request's public key).
type joinProof struct {
	TokenHash string `json:"token_hash"`
	CSRHash   string `json:"csr_hash"`
}

func proofFor(secret, csr []byte) joinProof {
	th := tokenHash(secret)
	ch := sha256.Sum256(csr)
	return joinProof{TokenHash: hex.EncodeToString(th), CSRHash: hex.EncodeToString(ch[:])}
}

// Join registers a small master: the token must be usable, the proof must verify, and the CSR gets a
// certificate for the account. The token, the key and the certificate are written in one transaction.
// Every refusal except a rate limit gives the same generic error (ErrDenied), so the caller learns nothing
// about the token.
func (s *Service) Join(ctx context.Context, remote netip.Addr, req wire.JoinRequest) (wire.JoinResponse, error) {
	now := s.now()
	if !s.join.Allow(netset.Key(remote).String(), now) { // /64 of IPv6: no escape with the addresses of one host
		return wire.JoinResponse{}, ErrRateLimited
	}
	if len(req.CSR) == 0 || len(req.CSR) > maxCSRBytes || len(req.PublicKey) != sign.PublicKeyLen {
		return wire.JoinResponse{}, ErrInput
	}
	tok, err := ParseToken(req.Token)
	if err != nil {
		return wire.JoinResponse{}, ErrDenied
	}
	hash := tokenHash(tok.Secret)
	accountID, err := s.st.AccessTokenAccount(ctx, hash, now.UnixMilli())
	if errors.Is(err, store.ErrTokenInvalid) {
		return wire.JoinResponse{}, ErrDenied // unknown, used, expired or suspended: all the same
	}
	if err != nil {
		return wire.JoinResponse{}, err
	}
	pk, err := sign.ParsePublicKey(req.PublicKey)
	if err != nil {
		return wire.JoinResponse{}, ErrInput
	}
	// Cheap checks first; the signature is checked only for a usable token.
	want := proofFor(tok.Secret, req.CSR)
	var got joinProof
	if err := (sign.KeySet{pk.KeyID(): pk}).Verify(sign.ContextJoin, req.Proof, 4<<10, &got); err != nil || got != want {
		return wire.JoinResponse{}, ErrDenied
	}
	keyID, err := hex.DecodeString(pk.KeyID())
	if err != nil {
		return wire.JoinResponse{}, err
	}
	// A parallel join of the same key is refused before any token is touched: the token stays usable.
	if !s.startJoin(pk.KeyID()) {
		return wire.JoinResponse{}, ErrBusy
	}
	defer s.endJoin(pk.KeyID())
	// A key joins again only into its own account and only while it is not revoked (after a community leave).
	if k, err := s.st.AccessKey(ctx, keyID); err == nil {
		if k.AccountID != accountID || k.RevokedMs != 0 {
			return wire.JoinResponse{}, ErrDenied
		}
	} else if !errors.Is(err, store.ErrNotFound) {
		return wire.JoinResponse{}, err
	}
	cert, err := s.id.CA.IssueLeaf(req.CSR, pki.Identity{Master: s.id.MasterID, Role: pki.RoleSmallMaster, Zone: "-", ID: accountID}, s.cfg.CertValidity)
	if err != nil {
		return wire.JoinResponse{}, ErrInput
	}
	parsed, err := x509.ParseCertificate(cert)
	if err != nil {
		return wire.JoinResponse{}, err
	}
	grace := now.Add(s.cfg.KeyGrace)
	key := store.AccessKey{
		KeyID: keyID, AccountID: accountID, PublicKey: req.PublicKey, CertSerial: parsed.SerialNumber.Bytes(),
		RegisteredMs: now.UnixMilli(), GraceUntilMs: grace.UnixMilli(),
	}
	ev := s.audit("join", "access.key_registered", accountID, map[string]any{
		"key_id": pk.KeyID(), "cert_serial": hex.EncodeToString(key.CertSerial), "grace_until_ms": key.GraceUntilMs,
		"token_ref": hashOf(hash), "remote_ip": remote.String(),
	})
	if err := s.st.RedeemAccessToken(ctx, hash, key, now.UnixMilli(), s.cfg.MaxKeys, ev); err != nil {
		if errors.Is(err, store.ErrTokenInvalid) || errors.Is(err, store.ErrLimit) || errors.Is(err, store.ErrExists) {
			return wire.JoinResponse{}, ErrDenied
		}
		return wire.JoinResponse{}, err
	}
	s.unbarIfActive(ctx, accountID)
	s.event(ctx, accountID, "key_registered", Actor{Name: "join", Kind: "system"})
	return wire.JoinResponse{
		Cert: cert, CA: s.id.CA.DER(), Account: accountID, AccessMaster: s.id.MasterID,
		CommunityMaster: s.id.Community.ID, CommunityKey: s.id.Community.Key.Bytes(),
		GraceUntilMs: grace.UnixMilli(), DataEndpoint: s.cfg.ClientEndpoint,
	}, nil
}

func (s *Service) startJoin(keyID string) bool {
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	if s.joining[keyID] {
		return false
	}
	s.joining[keyID] = true
	return true
}

func (s *Service) endJoin(keyID string) {
	s.joinMu.Lock()
	defer s.joinMu.Unlock()
	delete(s.joining, keyID)
}

// JoinHandler serves wire.PathJoin on the enrollment listener (server TLS, see package pki). The body is
// limited before it is decoded (ADR-0021).
func (s *Service) JoinHandler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, wire.MaxEnrollBytes)
		var req wire.JoinRequest
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "invalid request", http.StatusBadRequest)
			return
		}
		addr, err := netip.ParseAddrPort(r.RemoteAddr)
		if err != nil {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		resp, err := s.Join(r.Context(), addr.Addr(), req)
		switch {
		case errors.Is(err, ErrRateLimited):
			http.Error(w, "rate limited", http.StatusTooManyRequests)
		case errors.Is(err, ErrBusy):
			http.Error(w, "busy", http.StatusConflict)
		case errors.Is(err, ErrInput):
			http.Error(w, "invalid request", http.StatusBadRequest)
		case errors.Is(err, ErrDenied):
			http.Error(w, "denied", http.StatusForbidden)
		case err != nil:
			slog.Error("join failed", "err", err)
			http.Error(w, "internal error", http.StatusInternalServerError)
		default:
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(resp)
		}
	})
}

// Membership is what a small master keeps from its join. The pins come from the token.
type Membership struct {
	Cert, CA        []byte
	AccountID       string
	AccessMasterID  string
	AccessKeyID     string
	CommunityMaster string
	CommunityKey    *sign.PublicKey
	GraceUntil      time.Time
	DataEndpoint    string // host:port of the client listener of the access master
}

// Join redeems an enrollment token at the access master it names. The TLS connection trusts only the CA
// fingerprint pinned by the token; the answer must carry the community key pinned by the token. signing is
// the small master's hybrid key, csrKey the ML-DSA-65 key of its certificate.
func Join(ctx context.Context, tokenText string, signing *sign.KeyPair, csrKey *mldsa.PrivateKey) (Membership, error) {
	tok, err := ParseToken(tokenText)
	if err != nil {
		return Membership{}, err
	}
	host, _, err := net.SplitHostPort(tok.Endpoint)
	if err != nil {
		return Membership{}, fmt.Errorf("token endpoint: %w", err)
	}
	var pin [32]byte
	copy(pin[:], tok.CAFinger)
	client := &http.Client{
		Timeout:       30 * time.Second,
		Transport:     &http.Transport{TLSClientConfig: pki.EnrollClientConfig(pin, host), ForceAttemptHTTP2: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	csr, err := pki.NewCSR(csrKey)
	if err != nil {
		return Membership{}, err
	}
	proof, err := signing.Sign(sign.ContextJoin, proofFor(tok.Secret, csr))
	if err != nil {
		return Membership{}, err
	}
	body, err := json.Marshal(wire.JoinRequest{
		Token: tokenText, CSR: csr, PublicKey: signing.Public().Bytes(), Proof: proof,
	})
	if err != nil {
		return Membership{}, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "https://"+tok.Endpoint+wire.PathJoin, bytes.NewReader(body))
	if err != nil {
		return Membership{}, err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return Membership{}, fmt.Errorf("join: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Membership{}, fmt.Errorf("join refused: %s", strings.TrimSpace(readSmall(resp.Body)))
	}
	var jr wire.JoinResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, wire.MaxEnrollBytes*4)).Decode(&jr); err != nil {
		return Membership{}, fmt.Errorf("join answer: %w", err)
	}
	if ca := pki.Fingerprint(jr.CA); ca != pin {
		return Membership{}, errors.New("join: CA does not match the token")
	}
	community, err := sign.ParsePublicKey(jr.CommunityKey)
	if err != nil {
		return Membership{}, fmt.Errorf("join: community key: %w", err)
	}
	if community.KeyID() != tok.CommunityKey {
		return Membership{}, errors.New("join: community key does not match the token")
	}
	if err := VerifyMemberCert(jr.Cert, csrKey.PublicKey(), jr.CA, jr.AccessMaster, jr.Account, time.Now()); err != nil {
		return Membership{}, fmt.Errorf("join: %w", err)
	}
	return Membership{
		Cert: jr.Cert, CA: jr.CA, AccountID: jr.Account, AccessMasterID: jr.AccessMaster,
		AccessKeyID: tok.AccessKeyID, CommunityMaster: jr.CommunityMaster, CommunityKey: community,
		GraceUntil: time.UnixMilli(jr.GraceUntilMs), DataEndpoint: jr.DataEndpoint,
	}, nil
}

// VerifyMemberCert checks the certificate of a small master: it must be issued by the CA caDER for the key pub,
// name the access master and the account, and carry the role small-master. at is the time of the check.
func VerifyMemberCert(der []byte, pub *mldsa.PublicKey, caDER []byte, accessMaster, accountID string, at time.Time) error {
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return fmt.Errorf("certificate: %w", err)
	}
	certKey, ok := cert.PublicKey.(*mldsa.PublicKey)
	if !ok || !certKey.Equal(pub) {
		return errors.New("certificate does not match the key")
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		return fmt.Errorf("ca: %w", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	if _, err := cert.Verify(x509.VerifyOptions{Roots: roots, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
		CurrentTime: at}); err != nil {
		return fmt.Errorf("certificate not issued by the pinned CA: %w", err)
	}
	id, err := pki.IdentityOf(cert)
	if err != nil || id != (pki.Identity{Master: accessMaster, Role: pki.RoleSmallMaster, Zone: "-", ID: accountID}) {
		return errors.New("certificate carries another identity")
	}
	return nil
}

func readSmall(r io.Reader) string {
	b, _ := io.ReadAll(io.LimitReader(r, 512))
	return string(b)
}

// unbarIfActive lifts the bar that the revocation of the last key set: a new key makes the account count again.
// A suspended or removed account stays barred.
func (s *Service) unbarIfActive(ctx context.Context, accountID string) {
	s.lock.Lock()
	defer s.lock.Unlock()
	a, err := s.st.AccessAccount(ctx, accountID)
	if err != nil {
		slog.Warn("access account bar not lifted", "err", err)
		return
	}
	if a.Status == store.AccessActive {
		delete(s.barred, accountID)
	}
}
