package wire

import (
	"strings"
	"testing"
)

func TestValidVersion(t *testing.T) {
	tests := []struct {
		name string
		v    string
		want bool
	}{
		{"release", "0.4.0", true},
		{"suffixes", "1.0.0-rc1+build~2", true},
		{"empty means not reported", "", false},
		{"longest allowed", strings.Repeat("9", MaxVersionLen), true},
		{"too long", strings.Repeat("9", MaxVersionLen+1), false},
		{"space", "0.4.0 beta", false},
		{"slash", "0.4/0", false},
		{"non-ASCII", "0.4.0é", false},
		{"newline", "0.4.0\n", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ValidVersion(tt.v); got != tt.want {
				t.Fatalf("ValidVersion(%q) = %v, want %v", tt.v, got, tt.want)
			}
		})
	}
}
