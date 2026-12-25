package access

import (
	"bytes"
	"context"
	"encoding/hex"
	"log/slog"
	"strings"
	"testing"
)

// The first start creates the root entry and says so, without the key in the log; later starts stay quiet.
func TestLoadKeysWarnsOnlyWhenCreatingTheRootEntry(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	ctx := context.Background()
	ks := memKeys{}
	if _, err := LoadKeys(ctx, ks); err != nil {
		t.Fatal(err)
	}
	logged := buf.String()
	if !strings.Contains(logged, "key entry created") || !strings.Contains(logged, "entry=access-root") {
		t.Fatalf("no warning about the created entry: %q", logged)
	}
	if strings.Contains(logged, hex.EncodeToString(ks[rootEntry])) {
		t.Fatalf("the warning shows the key: %q", logged)
	}

	buf.Reset()
	if _, err := LoadKeys(ctx, ks); err != nil {
		t.Fatal(err)
	}
	if buf.Len() != 0 {
		t.Fatalf("warning for an existing entry: %q", buf.String())
	}
}
