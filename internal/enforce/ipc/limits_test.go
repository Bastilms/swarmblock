package ipc

import (
	"bufio"
	"errors"
	"strings"
	"testing"
)

// Only a forwarded list may exceed the small limit; a request of any other kind, or a list whose fields are not in
// the order of Request, is held to the small limit before it is decoded.
func TestRequestLimitDependsOnKind(t *testing.T) {
	const small, large = 64 << 10, 2 << 20
	pad := strings.Repeat("a", 100<<10)
	cases := []struct {
		name, line string
		tooLong    bool
	}{
		{"status", `{"kind":"status"}`, false},
		{"other kind over the small limit", `{"kind":"immediate","x":"` + pad + `"}`, true},
		{"list over the small limit", `{"kind":"forward","message":"snapshot","signed":"` + pad + `"}`, false},
		{"delta over the small limit", `{"kind":"forward","message":"delta","signed":"` + pad + `"}`, false},
		{"list over the large limit", `{"kind":"forward","message":"snapshot","signed":"` +
			strings.Repeat("a", large) + `"}`, true},
		{"list with fields reordered", `{"message":"snapshot","kind":"forward","signed":"` + pad + `"}`, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := readRequest(bufio.NewReaderSize(strings.NewReader(c.line+"\n"), 4096), small, large)
			if got := errors.Is(err, ErrTooLong); got != c.tooLong {
				t.Fatalf("too long = %v (err %v), want %v", got, err, c.tooLong)
			}
		})
	}
}
