package master

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// keyIDState is the master_state key that binds a PostgreSQL database to the master's signing key. Init writes it;
// every later start and offline command checks it, so a database of another master is refused.
const keyIDState = "signing_key_id"

// Limits of the PostgreSQL secret files.
const (
	dsnFileMax = 4 << 10
	caFileMax  = 64 << 10
)

// postgresParams reads the connection string and the TLS configuration of [postgres]. The CA is nil when ca_file is
// not set; the store then refuses any host that is not local.
func postgresParams(cfg Config) (string, *tls.Config, error) {
	b, err := fsutil.ReadLimited(cfg.Postgres.DSNFile, dsnFileMax, 0o077) // refuses group or other access
	if err != nil {
		return "", nil, fmt.Errorf("read postgres dsn: %w", err)
	}
	dsn := strings.TrimSpace(string(b))
	if cfg.Postgres.CAFile == "" {
		return dsn, nil, nil
	}
	pem, err := fsutil.ReadLimited(cfg.Postgres.CAFile, caFileMax, 0)
	if err != nil {
		return "", nil, fmt.Errorf("read postgres ca: %w", err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return "", nil, errors.New("postgres ca_file holds no certificate")
	}
	return dsn, &tls.Config{RootCAs: pool}, nil
}

// openInitStore opens the database for Init. With PostgreSQL the key binding is checked before the database is
// migrated, so a database of another master is not changed. Init writes the binding after the keys exist.
func openInitStore(ctx context.Context, cfg Config) (store.Store, error) {
	if !cfg.Postgres.Enabled() {
		return store.Open(ctx, dbPath(cfg))
	}
	dsn, tlsConf, err := postgresParams(cfg)
	if err != nil {
		return nil, err
	}
	return store.OpenPostgresInit(ctx, dsn, tlsConf, keyIDState, checkUnbound)
}

// checkUnbound refuses a database that already holds a key binding.
func checkUnbound(_ string, found bool) error {
	if found {
		return errors.New("master already initialised: the database holds a key binding")
	}
	return nil
}

// runStore opens the database of a master that runs. With PostgreSQL it first waits for the leader lock; the
// lock is returned so the caller can watch it. The key binding is checked before the database is migrated. It
// returns nil, nil when ctx ends while the instance stands by.
func runStore(ctx context.Context, cfg Config, kp *sign.KeyPair, standby func()) (store.Store, *store.Leadership, error) {
	if !cfg.Postgres.Enabled() {
		st, err := store.Open(ctx, dbPath(cfg))
		return st, nil, err
	}
	dsn, tlsConf, err := postgresParams(cfg)
	if err != nil {
		return nil, nil, err
	}
	lead, err := store.AcquireLeadership(ctx, dsn, tlsConf, standby)
	if err != nil {
		if ctx.Err() != nil {
			return nil, nil, nil
		}
		return nil, nil, err
	}
	st, err := store.OpenPostgresLeader(ctx, dsn, tlsConf, lead, cfg.MasterID, keyIDState,
		func(value string, found bool) error { return checkBinding(value, found, kp) })
	if err != nil {
		return nil, nil, err
	}
	return st, lead, nil
}

// OpenOffline opens the database for the offline commands (token create, api-token create). It does not migrate
// and does not take the leader lock: it works next to a running leader.
func OpenOffline(ctx context.Context, cfg Config, passphrase []byte) (store.Store, error) {
	if !cfg.Postgres.Enabled() {
		return store.Open(ctx, dbPath(cfg))
	}
	dsn, tlsConf, err := postgresParams(cfg)
	if err != nil {
		return nil, err
	}
	_, kp, err := OpenKeys(ctx, cfg, passphrase)
	if err != nil {
		return nil, err
	}
	st, err := store.OpenPostgresOffline(ctx, dsn, tlsConf)
	if err != nil {
		return nil, err
	}
	if err := checkKeyBinding(ctx, st, kp); err != nil {
		_ = st.Close()
		return nil, err
	}
	return st, nil
}

// checkKeyBinding refuses a PostgreSQL database that belongs to another master or was never initialised.
func checkKeyBinding(ctx context.Context, st store.Store, kp *sign.KeyPair) error {
	got, err := st.State(ctx, keyIDState)
	if errors.Is(err, store.ErrNotFound) {
		return checkBinding("", false, kp)
	}
	if err != nil {
		return err
	}
	return checkBinding(got, true, kp)
}

// checkBinding compares the stored key binding with the signing key of this master.
func checkBinding(value string, found bool, kp *sign.KeyPair) error {
	if !found {
		return errors.New("database is not initialised: run init first")
	}
	if value != kp.Public().KeyID() {
		return errors.New("database belongs to another master: its key does not match the signing key")
	}
	return nil
}
