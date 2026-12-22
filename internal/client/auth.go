package client

import (
	"context"
	"io"
	"path/filepath"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
)

// keysDir holds the key and certificate of the client, inside the state directory.
func keysDir(cfg Config) string {
	return filepath.Join(cfg.StateDir, "keys")
}

// masterKeyName is the master key of a direct enrollment, in the state directory (see Enroll).
const masterKeyName = "master.pub"

// Enroll registers the client with the master using a one-time token. The state directory must belong to the
// user that runs it; a root process uses EnrollAsRoot. persist gets the master key before the enrollment is
// complete.
func Enroll(ctx context.Context, cfg Config, tokenText string, persist func(masterKey []byte) error) (zone, id string, err error) {
	if err := fsutil.EnsurePrivateDir(cfg.StateDir); err != nil {
		return "", "", err
	}
	st, err := OpenStore(ctx, filepath.Join(cfg.StateDir, "state.db"))
	if err != nil {
		return "", "", err
	}
	defer st.Close()
	return session.Enroll(ctx, keysDir(cfg), st, tokenText, persist)
}

// EnrollDirect enrolls as the service user itself. The master key goes to the state directory; the caller
// installs it as master_key_file. It returns the path of the key.
func EnrollDirect(ctx context.Context, cfg Config, tokenText string) (zone, id, keyPath string, err error) {
	keyPath = filepath.Join(cfg.StateDir, masterKeyName)
	zone, id, err = Enroll(ctx, cfg, tokenText, func(mk []byte) error {
		return fsutil.WriteAtomic(keyPath, mk, 0o644)
	})
	return zone, id, keyPath, err
}

// EnrollHandover is the enrollment that EnrollAsRoot starts as the service user: it writes the result to w and
// leaves the key file to the root process.
func EnrollHandover(ctx context.Context, cfg Config, tokenText string, w io.Writer) error {
	var mk []byte
	zone, id, err := Enroll(ctx, cfg, tokenText, func(k []byte) error {
		mk = k
		return nil
	})
	if err != nil {
		return err
	}
	return session.WriteHandover(w, session.Enrolled{Zone: zone, ID: id, MasterKey: mk})
}

// EnrollAsRoot enrolls as the service user, started from root: the token goes on stdin, the state directory is
// handled by the service user only, and the master key is written to master_key_file by root. configPath must be
// absolute: the child runs in another directory.
func EnrollAsRoot(ctx context.Context, configPath string, cfg Config, tokenText string) (zone, id string, err error) {
	tok, err := enrolltoken.Parse(strings.TrimSpace(tokenText))
	if err != nil {
		return "", "", err
	}
	args := []string{"enroll", "-config", configPath, "-token-file", "-", "-handover"}
	e, err := session.EnrollAsUser(ctx, cfg.ServiceUser, args, tokenText)
	if err != nil {
		return "", "", err
	}
	if err := e.CheckAnswer(cfg.ServiceUser, tok, true); err != nil {
		return "", "", err
	}
	if err := fsutil.WriteAtomic(cfg.MasterKeyFile, e.MasterKey, 0o644); err != nil {
		return "", "", err
	}
	return e.Zone, e.ID, nil
}
