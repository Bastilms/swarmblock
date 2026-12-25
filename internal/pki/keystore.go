package pki

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"path/filepath"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// KeyStore keeps secret entries by name. The file implementation below is the default; a planned HSM
// implementation replaces it without touching the callers.
type KeyStore interface {
	// Load returns the entry; a missing entry wraps fs.ErrNotExist.
	Load(ctx context.Context, name string) ([]byte, error)
	Store(ctx context.Context, name string, secret []byte) error
}

// File layout, all numbers big-endian:
// "SWBK" | version u8 | m_cost_kib u32 | t_cost u32 | p_cost u32 | salt[16] | nonce[12] | ciphertext || tag[16]
// The header and the entry name are authenticated, so files cannot be swapped between entries.
const (
	magic         = "SWBK"
	formatVersion = 1
	saltLen       = 16
	nonceLen      = 12
	headerLen     = 4 + 1 + 12 + saltLen + nonceLen
	tagLen        = 16
	maxEntryBytes = 1 << 20
	maxMemoryKiB  = 256 * 1024
	maxTime       = 16
	maxThreads    = 16
	minPassphrase = 16 // characters
)

var (
	ErrPassphrase = errors.New("passphrase must be at least 16 characters")
	ErrDecrypt    = errors.New("decryption failed (wrong passphrase or corrupted file)")
	ErrFormat     = errors.New("invalid key file format")
)

// FileKeyStore keeps one file per entry. Each file is sealed with AES-256-GCM under a key that Argon2id
// derives from the passphrase with a random salt.
type FileKeyStore struct {
	dir        string
	passphrase []byte
}

// NewFileKeyStore uses dir, which must be a private directory (created with mode 0700 if missing).
func NewFileKeyStore(dir string, passphrase []byte) (*FileKeyStore, error) {
	if utf8.RuneCount(passphrase) < minPassphrase {
		return nil, ErrPassphrase
	}
	if err := fsutil.EnsurePrivateDir(dir); err != nil {
		return nil, err
	}
	return &FileKeyStore{dir: dir, passphrase: bytes.Clone(passphrase)}, nil
}

// Load reads and decrypts an entry.
func (s *FileKeyStore) Load(_ context.Context, name string) ([]byte, error) {
	// Checked before the path is built, so a name cannot point outside the directory.
	if !validID(name) {
		return nil, fmt.Errorf("entry name %q: %w", name, ErrFormat)
	}
	data, err := fsutil.ReadLimited(s.path(name), maxEntryBytes, fsutil.ForbidSecret)
	if err != nil {
		return nil, err
	}
	return OpenEntry(s.passphrase, name, data)
}

// Store encrypts and writes an entry atomically with mode 0600.
func (s *FileKeyStore) Store(_ context.Context, name string, secret []byte) error {
	out, err := SealEntry(s.passphrase, name, secret)
	if err != nil {
		return err
	}
	return fsutil.WriteAtomic(s.path(name), out, 0o600)
}

// SealEntry returns the sealed form of a secret entry in the file format: the header, then the ciphertext. The
// name is authenticated, so an entry cannot be moved under another name.
func SealEntry(passphrase []byte, name string, secret []byte) ([]byte, error) {
	if !validID(name) {
		return nil, fmt.Errorf("entry name %q: %w", name, ErrFormat)
	}
	hdr := make([]byte, headerLen)
	copy(hdr, magic)
	hdr[4] = formatVersion
	binary.BigEndian.PutUint32(hdr[5:9], kdfMemoryKiB)
	binary.BigEndian.PutUint32(hdr[9:13], kdfTime)
	binary.BigEndian.PutUint32(hdr[13:17], kdfThreads)
	salt := hdr[17 : 17+saltLen]
	nonce := hdr[17+saltLen : headerLen]
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	aead, err := newAEAD(passphrase, kdfMemoryKiB, kdfTime, kdfThreads, salt)
	if err != nil {
		return nil, err
	}
	return aead.Seal(hdr, nonce, secret, aad(hdr, name)), nil
}

// OpenEntry reverses SealEntry. A wrong passphrase, another name or a corrupt entry gives ErrDecrypt.
func OpenEntry(passphrase []byte, name string, data []byte) ([]byte, error) {
	if !validID(name) {
		return nil, fmt.Errorf("entry name %q: %w", name, ErrFormat)
	}
	if len(data) < headerLen+tagLen || string(data[:4]) != magic || data[4] != formatVersion {
		return nil, ErrFormat
	}
	mem := binary.BigEndian.Uint32(data[5:9])
	tm := binary.BigEndian.Uint32(data[9:13])
	par := binary.BigEndian.Uint32(data[13:17])
	if !kdfParamsOK(mem, tm, par) {
		return nil, ErrFormat
	}
	salt := data[17 : 17+saltLen]
	nonce := data[17+saltLen : headerLen]
	aead, err := newAEAD(passphrase, mem, tm, par, salt)
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, data[headerLen:], aad(data[:headerLen], name))
	if err != nil {
		return nil, ErrDecrypt
	}
	return plain, nil
}

func (s *FileKeyStore) path(name string) string {
	return filepath.Join(s.dir, name+".key")
}

// Argon2id defaults as in the reference: 64 MiB, 3 passes, 1 lane; 256-bit key.
const (
	kdfMemoryKiB = 64 * 1024
	kdfTime      = 3
	kdfThreads   = 1
)

func kdfParamsOK(mem, tm, par uint32) bool {
	return par >= 1 && par <= maxThreads && tm >= 1 && tm <= maxTime &&
		mem >= 8*par && mem <= maxMemoryKiB
}

func newAEAD(passphrase []byte, mem, tm, par uint32, salt []byte) (cipher.AEAD, error) {
	key := argon2.IDKey(passphrase, salt, tm, mem, uint8(par), 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func aad(header []byte, name string) []byte {
	return append(bytes.Clone(header), name...)
}

// CAEntry is the key store entry of the CA: its certificate and key seed.
const CAEntry = "ca"

// SaveCA stores the CA certificate and its key seed in the entry CAEntry.
func SaveCA(ctx context.Context, ks KeyStore, ca *CA) error {
	return ks.Store(ctx, CAEntry, append(bytes.Clone(ca.Seed()), ca.DER()...))
}

// LoadCA reads the CA stored by SaveCA.
func LoadCA(ctx context.Context, ks KeyStore) (*CA, error) {
	b, err := ks.Load(ctx, CAEntry)
	if err != nil {
		return nil, err
	}
	if len(b) < 32 {
		return nil, ErrFormat
	}
	return ParseCA(b[32:], b[:32])
}
