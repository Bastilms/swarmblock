package client

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/client/source"
)

// The classical syslog count is visible in the log when it changes, not on every heartbeat.
func TestClassicalSyslogCountLoggedOnChange(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })

	d := &daemon{syslog: &source.Syslog{}}
	d.logClassical()
	if buf.Len() != 0 {
		t.Fatalf("logged without a classical connection: %s", buf.String())
	}
	d.syslog.Classical.Add(2)
	d.logClassical()
	d.logClassical()
	if n := strings.Count(buf.String(), "total=2"); n != 1 {
		t.Fatalf("logged %d times for one count, want 1: %s", n, buf.String())
	}
}
