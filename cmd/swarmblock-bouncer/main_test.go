package main

import (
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
