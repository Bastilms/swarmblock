package source

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestWireLineValidation(t *testing.T) {
	now := time.Now()
	allowed := map[string]bool{"nginx": true}
	good := WireLine{Src: "nginx", Ctr: "web", Stream: "stdout", Msg: "hello", TsMs: now.UnixMilli()}
	l, err := good.toLine(allowed, now, DefaultMaxLineAge)
	if err != nil || l.SourceID != "docker:nginx" || l.Trust != Container || l.Fields["container"] != "web" {
		t.Fatalf("valid line: %+v %v", l, err)
	}
	for name, w := range map[string]WireLine{
		"source not configured": {Src: "other", Ctr: "web", Stream: "stdout", Msg: "x", TsMs: now.UnixMilli()},
		"stdin":                 {Src: "nginx", Ctr: "web", Stream: "stdin", Msg: "x", TsMs: now.UnixMilli()},
		"newline in text":       {Src: "nginx", Ctr: "web", Stream: "stdout", Msg: "a\nb", TsMs: now.UnixMilli()},
		"NUL in text":           {Src: "nginx", Ctr: "web", Stream: "stdout", Msg: "a\x00b", TsMs: now.UnixMilli()},
		"empty text":            {Src: "nginx", Ctr: "web", Stream: "stdout", Msg: "", TsMs: now.UnixMilli()},
		"overlong text":         {Src: "nginx", Ctr: "web", Stream: "stdout", Msg: strings.Repeat("x", DockerMaxLineLen+1), TsMs: now.UnixMilli()},
		"empty container":       {Src: "nginx", Ctr: "", Stream: "stdout", Msg: "x", TsMs: now.UnixMilli()},
	} {
		if _, err := w.toLine(allowed, now, DefaultMaxLineAge); !errors.Is(err, errDropInvalid) {
			t.Errorf("%s: err = %v, want invalid", name, err)
		}
	}
	old := good
	old.TsMs = now.Add(-20 * time.Minute).UnixMilli()
	if _, err := old.toLine(allowed, now, DefaultMaxLineAge); !errors.Is(err, errDropOld) {
		t.Errorf("old line: err = %v", err)
	}
}

func TestFrameAssemblerUsesFrameTimestampAndJoinsContinuation(t *testing.T) {
	a := newFrameAssembler(16)
	lines := a.push([]byte("2024-05-01T10:20:30.000000001Z hel"))
	if len(lines) != 0 {
		t.Fatalf("partial frame returned %v", lines)
	}
	lines = a.push([]byte("2024-05-01T10:20:31.000000002Z lo\r\nnext"))
	if len(lines) != 1 || string(lines[0].text) != "hello" || lines[0].ts != time.Date(2024, 5, 1, 10, 20, 31, 2, time.UTC).UnixNano() {
		t.Fatalf("got %+v", lines)
	}
	if got := a.push([]byte("not a timestamp\n")); len(got) != 0 {
		t.Errorf("frame without timestamp produced lines: %v", got)
	}
}

func TestRawLinesAssemblesAndDropsOverlong(t *testing.T) {
	r := newRawLines(8)
	got := r.push([]byte("ab\ncd"))
	if len(got) != 1 || string(got[0]) != "ab\n" {
		t.Fatalf("got %q", got)
	}
	if got := r.push([]byte("efghijklmn\nok\n")); len(got) != 1 || string(got[0]) != "ok\n" {
		t.Fatalf("overlong not dropped: %q", got)
	}
}

func TestSelectorValidationAndMatch(t *testing.T) {
	if err := (ReaderSelector{Name: "web", Source: "web"}).validate(); err != nil {
		t.Errorf("name selector: %v", err)
	}
	for _, s := range []ReaderSelector{
		{Source: "web"},
		{Name: "web", Label: "a=b", Source: "web"},
		{Label: "=x", Source: "web"},
		{Name: "web", Source: "a/b"},
	} {
		if s.validate() == nil {
			t.Errorf("selector %+v accepted", s)
		}
	}
	sel := ReaderSelector{Name: "web"}
	if !sel.matches([]string{"/web"}, nil) || sel.matches([]string{"/web/alias"}, nil) {
		t.Error("name match: alias must not match")
	}
	lab := ReaderSelector{Label: "app=web"}
	if !lab.matches(nil, map[string]string{"app": "web"}) {
		t.Error("label match")
	}
}

func TestJournaldEntryAndArgs(t *testing.T) {
	e, ok, err := parseJournalEntry([]byte(`{"MESSAGE":"Failed","_SYSTEMD_UNIT":"sshd.service","_TRANSPORT":"journal","__CURSOR":"s=1;i=2"}`))
	if err != nil || !ok || e.unit != "sshd.service" || e.cursor != "s=1;i=2" {
		t.Fatalf("entry: %+v %v %v", e, ok, err)
	}
	if _, ok, _ := parseJournalEntry([]byte(`{"MESSAGE":"x","_SYSTEMD_UNIT":"sshd.service","_TRANSPORT":"kernel"}`)); ok {
		t.Error("foreign transport accepted")
	}
	if _, ok, _ := parseJournalEntry([]byte(`{"MESSAGE":5,"_SYSTEMD_UNIT":"sshd","_TRANSPORT":"journal"}`)); ok {
		t.Error("non-string message accepted")
	}
	args, err := journalctlArgs([]string{"sshd"}, "s=1;i=2")
	if err != nil || !contains(args, "--after-cursor=s=1;i=2") || !contains(args, "-u") {
		t.Errorf("args: %v %v", args, err)
	}
	if _, err := journalctlArgs([]string{"sshd"}, "a b"); err == nil {
		t.Error("cursor with space accepted")
	}
	if _, err := journalctlArgs([]string{"-x"}, ""); err == nil {
		t.Error("unit starting with dash accepted")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

func TestKubernetesScanPicksNewestTwoRestartsPerSelector(t *testing.T) {
	base := t.TempDir()
	ctr := filepath.Join(base, "prod_web-1_abc", "app")
	if err := os.MkdirAll(ctr, 0o750); err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"0.log", "1.log", "2.log", "x.log"} {
		if err := os.WriteFile(filepath.Join(ctr, n), nil, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	other := filepath.Join(base, "prod_web-2_def", "app")
	if err := os.MkdirAll(other, 0o750); err != nil {
		t.Fatal(err)
	}
	sels := []PodSelector{{Namespace: "prod", Pod: "web-*", Container: "app", Source: "web"}}
	targets, overflow, err := scanTargets(base, sels, 64)
	if err != nil || overflow != 0 {
		t.Fatalf("scan: %v overflow %d", err, overflow)
	}
	if len(targets) != 2 { // web-1: 2.log and 1.log; web-2 has no files
		t.Fatalf("got %d targets: %+v", len(targets), targets)
	}
	for _, tg := range targets {
		if tg.source != "k8s:web" || strings.Contains(tg.path, "0.log") || strings.Contains(tg.path, "x.log") {
			t.Errorf("unexpected target %+v", tg)
		}
	}
	// Per-selector limit.
	targets, overflow, _ = scanTargets(base, sels, 1)
	if len(targets) != 1 || overflow != 1 {
		t.Errorf("limit: %d targets, overflow %d", len(targets), overflow)
	}
}
