package main

import (
	"bytes"
	"strings"
	"testing"
)

// TestNeedServiceUser: a state-writing command refuses root and names the command for the service user.
func TestNeedServiceUser(t *testing.T) {
	tests := []struct {
		name    string
		euid    int
		wantErr bool
	}{
		{"service user", 1000, false},
		{"root refused", 0, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := needServiceUser(tt.euid, "swarmblock-bouncer", "agent-token", "/etc/swb.toml")
			if (err != nil) != tt.wantErr {
				t.Fatalf("err = %v, want error %v", err, tt.wantErr)
			}
			if err != nil && !strings.Contains(err.Error(), "sudo -u swarmblock-bouncer swarmblock-bouncer agent-token --config /etc/swb.toml") {
				t.Fatalf("message lacks the command: %v", err)
			}
		})
	}
}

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
			if got, want := out.String(), "swarmblock-bouncer 9.8.7\n"; got != want {
				t.Fatalf("output = %q, want %q", got, want)
			}
		})
	}
}
