package bouncer

import (
	"fmt"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// maxSecretFile bounds a credentials file; the files hold a few short lines.
const maxSecretFile = 4096

// readSecret reads a secret file that no group or other user may read. The file is read before every
// reconciliation, so a rotated secret is used without a restart. Errors never carry the content.
func readSecret(path string) (string, error) {
	b, err := fsutil.ReadLimited(path, maxSecretFile, fsutil.ForbidSecret)
	if err != nil {
		return "", fmt.Errorf("secret file: %w", err)
	}
	return strings.TrimSpace(string(b)), nil
}

// keyValues parses key=value lines; blank lines and lines starting with # are skipped.
func keyValues(text string) map[string]string {
	out := make(map[string]string)
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if k, v, ok := strings.Cut(line, "="); ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	return out
}
