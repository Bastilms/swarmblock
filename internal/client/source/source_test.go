package source

import (
	"bufio"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// memStore is an in-memory OffsetStore for tests.
type memStore struct {
	mu      sync.Mutex
	offsets map[string]Offset
	times   map[string]time.Time
}

func newMemStore() *memStore {
	return &memStore{offsets: map[string]Offset{}, times: map[string]time.Time{}}
}

func (m *memStore) LoadOffset(_ context.Context, key string) (Offset, bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	o, ok := m.offsets[key]
	return o, ok, nil
}

func (m *memStore) SaveOffset(_ context.Context, key string, o Offset) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.offsets[key] = o
	m.times[key] = time.Now()
	return nil
}

func (m *memStore) ListOffsets(_ context.Context, prefix string) (map[string]time.Time, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := map[string]time.Time{}
	for k, t := range m.times {
		if strings.HasPrefix(k, prefix) {
			out[k] = t
		}
	}
	return out, nil
}

func (m *memStore) DeleteOffset(_ context.Context, key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.offsets, key)
	delete(m.times, key)
	return nil
}

func TestReadLine(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader("abc\n0123456789\nok\npartial"), 4)
	for _, want := range []struct {
		line    string
		tooLong bool
	}{{"abc", false}, {"", true}, {"ok", false}} {
		line, tooLong, err := readLine(r, 5)
		if err != nil || tooLong != want.tooLong || string(line) != want.line {
			t.Fatalf("got %q %v %v, want %q %v", line, tooLong, err, want.line, want.tooLong)
		}
	}
	if _, _, err := readLine(r, 5); !errors.Is(err, io.EOF) {
		t.Fatalf("incomplete remainder: err = %v", err)
	}
}

func TestEffectiveTime(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	at := func(d time.Duration) time.Time { return now.Add(d) }
	age := 600 * time.Second
	if got, ok := effectiveTime(at(-30*time.Second), now, age); !ok || !got.Equal(at(-30*time.Second)) {
		t.Errorf("within window: %v %v", got, ok)
	}
	if _, ok := effectiveTime(at(-601*time.Second), now, age); ok {
		t.Error("too old line accepted")
	}
	if got, _ := effectiveTime(at(61*time.Second), now, age); !got.Equal(now) {
		t.Errorf("far future: got %v, want receipt time", got)
	}
	if got, _ := effectiveTime(at(60*time.Second), now, age); !got.Equal(at(60 * time.Second)) {
		t.Errorf("slightly future: got %v", got)
	}
}

func TestTrustAllowsImmediateBlock(t *testing.T) {
	for trust, want := range map[Trust]bool{
		LocalFile: true, Journald: true, SyslogTLS: true,
		SyslogPlain: false, Container: false, LocalFileUntrusted: false,
	} {
		if trust.AllowsImmediateBlock() != want {
			t.Errorf("trust %d: got %v, want %v", trust, !want, want)
		}
	}
}

func TestCRIParseAndAssemble(t *testing.T) {
	const ts = "2024-05-01T10:20:30.123456789Z"
	a := newCRIAssembler(16)
	if _, ok := a.push([]byte(ts + " stdout P hello ")); ok {
		t.Fatal("partial line returned")
	}
	line, ok := a.push([]byte(ts + " stdout F world\r"))
	if !ok || string(line.text) != "hello world" || line.stream != "stdout" {
		t.Fatalf("assembled: %+v %v", line, ok)
	}
	// Streams never mix.
	a.push([]byte(ts + " stderr P err"))
	if l, ok := a.push([]byte(ts + " stdout F out")); !ok || string(l.text) != "out" {
		t.Fatalf("stdout mixed with stderr: %+v", l)
	}
	// Overlong partial: the rest up to F is dropped, the final part does not show alone.
	raw := []byte(ts + " stdout P " + strings.Repeat("x", 20))
	a.discardRaw(raw[:min(len(raw), criHeadMax)])
	if _, ok := a.push([]byte(ts + " stdout F tail")); ok {
		t.Error("remainder of discarded line emitted")
	}
	// Malformed lines are never lines.
	for _, bad := range []string{"", "not a cri line", ts + " stdout X text", "2024 stdout F t"} {
		if _, ok := parseCRI([]byte(bad)); ok {
			t.Errorf("parsed %q", bad)
		}
	}
}

func appendFile(t *testing.T, path, s string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	if _, err := f.WriteString(s); err != nil {
		t.Fatal(err)
	}
}

// pollTexts runs one poll and returns the texts of the lines it produced.
func pollTexts(t *testing.T, ft *FileTailer) []string {
	t.Helper()
	out := make(chan Line, 100)
	if err := ft.poll(context.Background(), out); err != nil {
		t.Fatal(err)
	}
	close(out)
	var texts []string
	for l := range out {
		texts = append(texts, l.Text)
	}
	return texts
}

func eqStrings(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func TestFileTailerPartialLinesAndStartAtEnd(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	appendFile(t, path, "old\n")
	st := newMemStore()
	ft := NewFileTailer(FileConfig{Path: path, MaxLineLen: 100}, st)
	if got := pollTexts(t, ft); len(got) != 0 {
		t.Fatalf("start at end: got %v", got)
	}
	appendFile(t, path, "one\ntw")
	if got := pollTexts(t, ft); !eqStrings(got, []string{"one"}) {
		t.Fatalf("got %v", got)
	}
	appendFile(t, path, "o\r\nthree\n")
	if got := pollTexts(t, ft); !eqStrings(got, []string{"two", "three"}) {
		t.Fatalf("got %v", got)
	}
}

func TestFileTailerRotationAndTruncate(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	appendFile(t, path, "")
	st := newMemStore()
	ft := NewFileTailer(FileConfig{Path: path, MaxLineLen: 100, FromStart: true}, st)
	appendFile(t, path, "x\n")
	pollTexts(t, ft)
	// Rotation: the old file's unread line is still delivered, then the new file from its start.
	appendFile(t, path, "late\n")
	if err := os.Rename(path, path+".1"); err != nil {
		t.Fatal(err)
	}
	appendFile(t, path, "new1\n")
	if got := pollTexts(t, ft); !eqStrings(got, []string{"late", "new1"}) {
		t.Fatalf("rotation: got %v", got)
	}
	// Truncation restarts at zero.
	if err := os.Truncate(path, 0); err != nil {
		t.Fatal(err)
	}
	appendFile(t, path, "a\n") // shorter than the offset: a truncation, not a growth
	if got := pollTexts(t, ft); !eqStrings(got, []string{"a"}) {
		t.Fatalf("truncate: got %v", got)
	}
}

func TestFileTailerOffsetSurvivesRestart(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	appendFile(t, path, "a\n")
	st := newMemStore()
	ft := NewFileTailer(FileConfig{Path: path, FromStart: true}, st)
	pollTexts(t, ft)
	appendFile(t, path, "b\n")
	ft.close()
	ft2 := NewFileTailer(FileConfig{Path: path, FromStart: true}, st)
	if got := pollTexts(t, ft2); !eqStrings(got, []string{"b"}) {
		t.Fatalf("after restart: got %v", got)
	}
}

func TestFileTailerOverlongLineDiscarded(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	appendFile(t, path, "")
	ft := NewFileTailer(FileConfig{Path: path, MaxLineLen: 5, FromStart: true}, newMemStore())
	appendFile(t, path, "0123456789\nok\n")
	if got := pollTexts(t, ft); !eqStrings(got, []string{"ok"}) {
		t.Fatalf("got %v", got)
	}
	if ft.droppedTooLong != 1 {
		t.Errorf("dropped = %d", ft.droppedTooLong)
	}
}

func TestFileTailerRejectsSymlink(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "t.log")
	appendFile(t, target, "")
	link := filepath.Join(dir, "l.log")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if _, err := openRegular(link); err == nil {
		t.Fatal("symlink opened")
	}
}

func TestFileTrustFromPermissions(t *testing.T) {
	path := filepath.Join(t.TempDir(), "a.log")
	appendFile(t, path, "")
	if err := os.Chmod(path, 0o620); err != nil {
		t.Fatal(err)
	}
	o, err := openRegular(path)
	if err != nil {
		t.Fatal(err)
	}
	defer o.file.Close()
	if o.trust != LocalFileUntrusted {
		t.Errorf("group-writable file: trust %d", o.trust)
	}
}
