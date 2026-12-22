package enforce

import (
	"context"
	"strings"
	"testing"
)

// TestSystemExecClearsTheEnvironment: programs get only PATH and LC_ALL, whatever the daemon's environment holds.
func TestSystemExecClearsTheEnvironment(t *testing.T) {
	t.Setenv("SWARMBLOCK_LEAK", "secret")
	out, err := SystemExec(context.Background(), "/usr/bin/env", nil, nil)
	if err != nil || out.Code != 0 {
		t.Fatalf("env: %+v %v", out, err)
	}
	if strings.Contains(out.Stdout, "SWARMBLOCK_LEAK") {
		t.Fatalf("environment leaked: %q", out.Stdout)
	}
	for _, want := range []string{"PATH=" + safePath, "LC_ALL=C"} {
		if !strings.Contains(out.Stdout, want) {
			t.Fatalf("%s missing from %q", want, out.Stdout)
		}
	}
}

// TestRunOKRequiresExitZero: a non-zero exit is an error for runOK and a result for SystemExec.
func TestRunOKRequiresExitZero(t *testing.T) {
	ctx := context.Background()
	out, err := SystemExec(ctx, "/bin/sh", []string{"-c", "exit 3"}, nil)
	if err != nil || out.Code != 3 {
		t.Fatalf("exit code: %+v %v", out, err)
	}
	if _, err := runOK(ctx, SystemExec, "/bin/sh", []string{"-c", "exit 3"}, nil); err == nil {
		t.Fatal("runOK accepted exit code 3")
	}
	if _, err := SystemExec(ctx, "/nonexistent/program", nil, nil); err == nil {
		t.Fatal("missing program accepted")
	}
}
