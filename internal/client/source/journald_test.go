package source

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeJournalctl writes a program that records its arguments and prints the entries, unless it is resumed from a
// cursor. tail makes the program keep running after the entries, as journalctl --follow does.
func fakeJournalctl(t *testing.T, entries []string, tail bool) (program, argLog string) {
	t.Helper()
	dir := t.TempDir()
	argLog = filepath.Join(dir, "args.log")
	entryFile := filepath.Join(dir, "entries.json")
	if err := os.WriteFile(entryFile, []byte(strings.Join(entries, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	last := "exit 0"
	if tail {
		last = "exec sleep 30"
	}
	script := "#!/bin/sh\n" +
		"echo \"$*\" >> '" + argLog + "'\n" +
		"case \"$*\" in\n *after-cursor*) ;;\n *) cat '" + entryFile + "';;\nesac\n" +
		last + "\n"
	program = filepath.Join(dir, "journalctl")
	if err := os.WriteFile(program, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	return program, argLog
}

// journalEntryJSON is one entry of journalctl -o json for the sshd unit.
func journalEntryJSON(msg, cursor string) string {
	return `{"MESSAGE":"` + msg + `","_SYSTEMD_UNIT":"sshd.service","_TRANSPORT":"journal",` +
		`"SYSLOG_IDENTIFIER":"sshd","_PID":"100","_UID":"0","__CURSOR":"` + cursor + `"}`
}

// TestJournaldRestartResumesFromCursor: journalctl exits; it is started again after the stored cursor and sends
// nothing twice.
func TestJournaldRestartResumesFromCursor(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the restart backoff")
	}
	program, argLog := fakeJournalctl(t, []string{
		journalEntryJSON("first line", "s=abc;i=1"),
		journalEntryJSON("second line", "s=abc;i=2"),
	}, false)
	store := newMemStore()
	out := make(chan Line, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = RunJournald(ctx, JournaldConfig{Program: program, Units: []string{"sshd.service"}}, store, out)
	}()

	var texts []string
	for len(texts) < 2 {
		select {
		case l := <-out:
			texts = append(texts, l.Text)
		case <-time.After(10 * time.Second):
			t.Fatalf("lines received: %v", texts)
		}
	}
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if b, _ := os.ReadFile(argLog); strings.Count(string(b), "\n") >= 2 {
			break
		}
	}
	args, _ := os.ReadFile(argLog)
	lines := strings.Split(strings.TrimSpace(string(args)), "\n")
	if len(lines) < 2 || !strings.Contains(lines[0], "--since=now") || !strings.Contains(lines[1], "--after-cursor=s=abc;i=2") {
		t.Fatalf("invocations: %q", lines)
	}
	select {
	case l := <-out:
		t.Fatalf("line sent twice after the restart: %q", l.Text)
	case <-time.After(300 * time.Millisecond):
	}
}

// TestJournaldStoresCursorOnShutdown: the cursor of the lines already sent is stored when the source stops, so
// that a restart does not read them again.
func TestJournaldStoresCursorOnShutdown(t *testing.T) {
	program, _ := fakeJournalctl(t, []string{
		journalEntryJSON("first line", "s=abc;i=1"),
		journalEntryJSON("second line", "s=abc;i=2"),
	}, true)
	store := ctxStore{newMemStore()}
	out := make(chan Line, 10)
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() {
		done <- runJournalctl(ctx, program, []string{"--follow"}, "journald:sshd", store, out)
	}()
	for range 2 {
		select {
		case <-out:
		case <-time.After(10 * time.Second):
			t.Fatal("lines not received")
		}
	}
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("journalctl source does not stop")
	}
	o, ok, _ := store.memStore.LoadOffset(context.Background(), "journald:sshd")
	if !ok || o.Cursor != "s=abc;i=2" {
		t.Fatalf("stored cursor = %+v (set %v), want s=abc;i=2", o, ok)
	}
}

// ctxStore fails writes with a done context, as the SQLite store does.
type ctxStore struct {
	*memStore
}

func (s ctxStore) SaveOffset(ctx context.Context, key string, o Offset) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.memStore.SaveOffset(ctx, key, o)
}
