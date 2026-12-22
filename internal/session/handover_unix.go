//go:build unix

package session

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"syscall"
)

// runAsUser runs this binary with args as userName and the token on stdin, and returns its stdout. The child gets a
// session of its own, and its output is read up to maxHandover bytes.
func runAsUser(ctx context.Context, userName string, args []string, token string) ([]byte, error) {
	if os.Geteuid() != 0 {
		return nil, errors.New("enrollment for another user needs root; run it as the service user instead")
	}
	u, err := user.Lookup(userName)
	if err != nil {
		return nil, fmt.Errorf("service user %s: %w", userName, err)
	}
	uid, err := strconv.ParseUint(u.Uid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("service user %s: uid: %w", userName, err)
	}
	gid, err := strconv.ParseUint(u.Gid, 10, 32)
	if err != nil {
		return nil, fmt.Errorf("service user %s: gid: %w", userName, err)
	}
	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, args...)
	cmd.Stdin = strings.NewReader(token)
	cmd.Stderr = os.Stderr
	cmd.Dir = "/"
	cmd.Env = []string{"PATH=/usr/bin:/bin"}
	// Credential with no supplementary groups: root's groups do not pass to the child. Setsid detaches it from
	// root's terminal.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true,
		Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	out := &limitedBuffer{max: maxHandover, cancel: cancel}
	cmd.Stdout = out
	if err := cmd.Run(); err != nil {
		if out.over {
			return nil, fmt.Errorf("enrollment as %s: answer too large", userName)
		}
		return nil, fmt.Errorf("enrollment as %s: %w", userName, err)
	}
	return out.buf.Bytes(), nil
}
