package main

import (
	"bytes"
	"testing"
)

// TestVersion: the version prints without a configuration file, for every spelling of the command.
func TestVersion(t *testing.T) {
	old := version
	version = "9.8.7"
	t.Cleanup(func() { version = old })

	for _, arg := range []string{"version", "--version", "-version"} {
		t.Run(arg, func(t *testing.T) {
			var out bytes.Buffer
			if err := run([]string{arg}, &out); err != nil {
				t.Fatalf("run(%s): %v", arg, err)
			}
			if got, want := out.String(), "swarmblock-master 9.8.7\n"; got != want {
				t.Fatalf("output = %q, want %q", got, want)
			}
		})
	}
}
