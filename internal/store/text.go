package store

import (
	"bytes"
	"fmt"
	"unicode/utf8"
)

// ValidText reports whether s is UTF-8 without control characters. Names from clients, peers and members are
// stored in JSON and compared in queries; a control character there breaks the later JSON queries.
func ValidText(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

// checkRelayJSON refuses JSON with a NUL in a string. PostgreSQL's jsonb rejects \u0000, and the queries on relay
// JSON would fail later. A literal backslash before u0000 is refused too; no valid relay contains one.
func checkRelayJSON(raw []byte) error {
	if bytes.IndexByte(raw, 0) >= 0 || bytes.Contains(raw, []byte(`\u0000`)) {
		return fmt.Errorf("relay holds a NUL: %w", ErrInvalid)
	}
	return nil
}
