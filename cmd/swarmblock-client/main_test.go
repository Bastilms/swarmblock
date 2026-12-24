package main

import (
	"bytes"
	"context"
	"testing"
)

func TestExecute(t *testing.T) {
	old := version
	version = "9.8.7"
	t.Cleanup(func() { version = old })

	const unknownFoo = "error: unknown command \"foo\"\n" + usage
	cases := []struct {
		name       string
		args       []string
		wantCode   int
		wantStdout string
		wantStderr string
	}{
		{"version flag", []string{"--version"}, 0, "swarmblock-client 9.8.7\n", ""},
		{"version single dash", []string{"-version"}, 0, "swarmblock-client 9.8.7\n", ""},
		{"version command", []string{"version"}, 0, "swarmblock-client 9.8.7\n", ""},
		{"help flag", []string{"--help"}, 0, usage, ""},
		{"help short flag", []string{"-h"}, 0, usage, ""},
		{"help command", []string{"help"}, 0, usage, ""},
		{"no argument", nil, 2, "", usage},
		{"unknown command", []string{"foo"}, 2, "", unknownFoo},
		{"unknown option", []string{"--foo"}, 2, "", "error: unknown command \"--foo\"\n" + usage},
		{"unknown command with config", []string{"foo", "-config", "x"}, 2, "", unknownFoo},
		{"help of a command", []string{"daemon", "-h"}, 0, usage, ""},
		{"daemon without config", []string{"daemon"}, 1, "", "error: -config is required\n"},
		{"wrong flag of a command", []string{"daemon", "-bogus"}, 1, "", "error: flag provided but not defined: -bogus\n"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := execute(context.Background(), tc.args, &stdout, &stderr)
			if code != tc.wantCode {
				t.Errorf("exit code = %d, want %d", code, tc.wantCode)
			}
			if got := stdout.String(); got != tc.wantStdout {
				t.Errorf("stdout = %q, want %q", got, tc.wantStdout)
			}
			if got := stderr.String(); got != tc.wantStderr {
				t.Errorf("stderr = %q, want %q", got, tc.wantStderr)
			}
		})
	}
}
