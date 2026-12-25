package master

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"

	"git.ar21.de/sebleh/swarmblock/internal/pki"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// KeyStore opens the key store of an initialised master. The admin API seals its secrets with it. With PostgreSQL,
// the entries other than the CA and the signing key are kept in the database (see keyStore), so st must hold them.
func KeyStore(cfg Config, passphrase []byte, st store.Store) (pki.KeyStore, error) {
	files, err := pki.NewFileKeyStore(keysDir(cfg), passphrase)
	if err != nil {
		return nil, err
	}
	if !cfg.Postgres.Enabled() {
		return files, nil
	}
	entries, ok := st.(store.KeyEntries)
	if !ok {
		return nil, errors.New("the PostgreSQL store holds no key entries")
	}
	return &keyStore{files: files, entries: entries, passphrase: bytes.Clone(passphrase)}, nil
}

// keyStore keeps the CA and the signing key as files, which the operator copies to every instance once. Every
// other entry is sealed with the passphrase in the file format and kept in the database, so an instance that takes
// over finds the keys that were made after Init (TOTP, access root, community link). Storing nil erases an entry.
type keyStore struct {
	files      *pki.FileKeyStore
	entries    store.KeyEntries
	passphrase []byte
}

// fileEntry reports whether name stays a file.
func fileEntry(name string) bool { return name == keySignName || name == pki.CAEntry }

func (k *keyStore) Load(ctx context.Context, name string) ([]byte, error) {
	if fileEntry(name) {
		return k.files.Load(ctx, name)
	}
	sealed, err := k.entries.KeyEntry(ctx, name)
	if errors.Is(err, store.ErrNotFound) {
		return nil, fmt.Errorf("key entry %s: %w", name, fs.ErrNotExist)
	}
	if err != nil {
		return nil, err
	}
	return pki.OpenEntry(k.passphrase, name, sealed)
}

// Store writes an entry, replacing an existing one like the file store. Storing nil erases the entry.
func (k *keyStore) Store(ctx context.Context, name string, secret []byte) error {
	if fileEntry(name) {
		return k.files.Store(ctx, name, secret)
	}
	if len(secret) == 0 {
		return k.entries.DeleteKeyEntry(ctx, name)
	}
	sealed, err := pki.SealEntry(k.passphrase, name, secret)
	if err != nil {
		return err
	}
	return k.entries.PutKeyEntry(ctx, name, sealed)
}
