package main

import (
	"bytes"
	"context"
	"strings"
	"testing"
)

// TestVersion: the version prints without a configuration file, for every spelling of the command.
func TestVersion(t *testing.T) {
	old := version
	version = "9.8.7"
	t.Cleanup(func() { version = old })

	for _, arg := range []string{"version", "--version", "-version"} {
		t.Run(arg, func(t *testing.T) {
			var out, errw bytes.Buffer
			code := execute(context.Background(), []string{arg}, strings.NewReader(""), &out, &errw)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr %q)", code, errw.String())
			}
			if got, want := out.String(), "swarmblockctl 9.8.7\n"; got != want {
				t.Fatalf("output = %q, want %q", got, want)
			}
		})
	}
}
