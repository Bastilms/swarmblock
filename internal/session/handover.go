package session

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"

	"git.ar21.de/sebleh/swarmblock/internal/session/enrolltoken"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// maxHandover bounds the answer of the child process: a master key and a few identifiers.
const maxHandover = 64 << 10

var nameRE = regexp.MustCompile(`^[a-z0-9-]{1,64}$`)

// ValidName reports whether s has the syntax of a zone, client, bouncer or agent ID (as enrolltoken and pki).
func ValidName(s string) bool { return nameRE.MatchString(s) }

// Enrolled is the result of an enrollment handed back from the service user to root. MasterKey is empty for an
// agent, which pins no master key; Bouncer is set for agents only (the ID of their bouncer).
type Enrolled struct {
	Zone      string `json:"zone"`
	ID        string `json:"id"`
	Bouncer   string `json:"bouncer,omitempty"`
	MasterKey []byte `json:"master_key,omitempty"`
}

// validate checks the identifiers before they are printed, stored or compared.
func (e Enrolled) validate() error {
	if !ValidName(e.Zone) || !ValidName(e.ID) {
		return errors.New("enrollment answer: zone or ID malformed")
	}
	if e.Bouncer != "" && !ValidName(e.Bouncer) {
		return errors.New("enrollment answer: bouncer ID malformed")
	}
	return nil
}

// EnrollAsUser runs args (the enrollment command of this binary, with the handover flag) as user, which owns the
// state directory. The token goes to the child on stdin, never into its arguments. The child writes an Enrolled
// as JSON to stdout. The caller checks the answer against the token and writes what root needs. Only root may
// call it: a root process must not touch a directory that the service user can change, because it would follow
// planted symlinks.
func EnrollAsUser(ctx context.Context, userName string, args []string, token string) (Enrolled, error) {
	out, err := runAsUser(ctx, userName, args, token)
	if err != nil {
		return Enrolled{}, err
	}
	var e Enrolled
	if err := json.Unmarshal(out, &e); err != nil {
		return Enrolled{}, fmt.Errorf("enrollment as %s: answer: %w", userName, err)
	}
	if err := e.validate(); err != nil {
		return Enrolled{}, fmt.Errorf("enrollment as %s: %w", userName, err)
	}
	return e, nil
}

// CheckAnswer checks the answer of the child against the token root holds: the zone must be the token's zone and,
// when keyed, the master key must be the one whose key ID the token names (as session.EnrollAs checks it).
func (e Enrolled) CheckAnswer(userName string, tok enrolltoken.Token, keyed bool) error {
	if e.Zone != tok.Zone {
		return fmt.Errorf("enrollment as %s: zone %q is not the token's zone", userName, e.Zone)
	}
	if !keyed {
		return nil
	}
	mk, err := sign.ParsePublicKey(e.MasterKey)
	if err != nil {
		return fmt.Errorf("enrollment as %s: master key: %w", userName, err)
	}
	if mk.KeyID() != fmt.Sprintf("%x", tok.MasterKeyID) {
		return fmt.Errorf("enrollment as %s: master key does not match the token", userName)
	}
	return nil
}

// WriteHandover is the child side of EnrollAsUser: it writes the result to w, the only output on stdout.
func WriteHandover(w io.Writer, e Enrolled) error {
	if err := e.validate(); err != nil {
		return err
	}
	return json.NewEncoder(w).Encode(e)
}

// limitedBuffer keeps the output of the child up to max bytes. Past the limit it refuses the write and cancels the
// context of the child, which kills it.
type limitedBuffer struct {
	buf    bytes.Buffer
	max    int
	cancel context.CancelFunc
	over   bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		l.over = true
		l.cancel()
		return 0, errors.New("answer too large")
	}
	return l.buf.Write(p)
}
