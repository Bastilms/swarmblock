package enforce

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os/exec"
	"strings"
	"time"
)

// safePath is the fixed PATH of the invoked programs; the environment is otherwise empty.
const safePath = "/usr/sbin:/usr/bin:/sbin:/bin"

// Output is the result of one program run.
type Output struct {
	Code   int
	Stdout string
	Stderr string
}

// Exec runs prog with args and optional stdin, without a shell. An error means the program could not run or
// timed out; a failing exit code is in Output.
type Exec func(ctx context.Context, prog string, args []string, stdin []byte) (Output, error)

// SystemExec runs the program with a cleared environment and a timeout per call.
func SystemExec(ctx context.Context, prog string, args []string, stdin []byte) (Output, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, prog, args...)
	cmd.Env = []string{"PATH=" + safePath, "LC_ALL=C"}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	res := Output{Stdout: out.String(), Stderr: errOut.String()}
	var exitErr *exec.ExitError
	switch {
	case err == nil:
		return res, nil
	case errors.As(err, &exitErr):
		res.Code = exitErr.ExitCode()
		return res, nil
	default:
		return res, err
	}
}

// runOK runs a program and requires exit code 0.
func runOK(ctx context.Context, run Exec, prog string, args []string, stdin []byte) (Output, error) {
	out, err := run(ctx, prog, args, stdin)
	if err != nil {
		return out, fmt.Errorf("cannot run %s: %w", prog, err)
	}
	if out.Code != 0 {
		return out, fmt.Errorf("%s %s failed (code %d): %s", prog, firstArg(args), out.Code, strings.TrimSpace(out.Stderr))
	}
	return out, nil
}

func firstArg(args []string) string {
	if len(args) == 0 {
		return ""
	}
	return args[0]
}
