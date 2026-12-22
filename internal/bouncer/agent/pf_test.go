package agent

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
)

// scriptedRunner answers `-T show` with showOut or showErr and records the stdin of every other call.
type scriptedRunner struct {
	showOut string
	showErr error
	stdin   []byte
}

func (s *scriptedRunner) output(_ context.Context, _ string, args []string, stdin []byte) ([]byte, error) {
	for _, a := range args {
		if a == "show" {
			if s.showErr != nil {
				return nil, s.showErr
			}
			return []byte(s.showOut), nil
		}
	}
	s.stdin = stdin
	return nil, nil
}

func TestPFMissingTableIsEmptyAndTheNextReplaceCreatesIt(t *testing.T) {
	r := &scriptedRunner{showErr: errors.New("pfctl: exit status 1: pfctl: Table does not exist.")}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	cur, err := p.List(context.Background())
	if err != nil || len(cur) != 0 {
		t.Fatalf("list = %v, %v; want empty and no error", cur, err)
	}
	if _, err := p.Apply(context.Background(), prefixes(t, "1.1.1.1"), nil); err != nil {
		t.Fatal(err)
	}
	if string(r.stdin) != "1.1.1.1\n" {
		t.Fatalf("replace body = %q", r.stdin)
	}
}

func TestPFToolErrorFailsTheListing(t *testing.T) {
	r := &scriptedRunner{showErr: errors.New("pfctl: /dev/pf: Permission denied")}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	if _, err := p.List(context.Background()); err == nil {
		t.Fatal("permission error was not reported")
	}
}

func TestPFForeignEntriesAreDroppedByTheNextReplace(t *testing.T) {
	r := &scriptedRunner{showOut: "!1.2.3.0/24\n1.1.1.1\n"}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	cur, err := p.List(context.Background())
	if err != nil || len(cur) != 1 {
		t.Fatalf("list = %v, %v; want only the recognized entry", cur, err)
	}
	if _, err := p.Apply(context.Background(), prefixes(t, "2.2.2.2"), nil); err != nil {
		t.Fatal(err)
	}
	if string(r.stdin) != "1.1.1.1\n2.2.2.2\n" {
		t.Fatalf("replace body = %q; the foreign entry must not survive", r.stdin)
	}
}

// pfRunner answers `show` with showOut and fails every `replace` with replaceErr; it records the calls.
type pfRunner struct {
	showOut    string
	replaceErr error
	calls      []string
	bodies     []string
}

func (r *pfRunner) output(_ context.Context, _ string, args []string, stdin []byte) ([]byte, error) {
	r.calls = append(r.calls, strings.Join(args, " "))
	if slices.Contains(args, "show") {
		return []byte(r.showOut), nil
	}
	r.bodies = append(r.bodies, string(stdin))
	return nil, r.replaceErr
}

// A failed replace is an error of the reconcile, and the listing is not taken as the new state.
func TestPFFailedReplaceIsReported(t *testing.T) {
	r := &pfRunner{showOut: "1.1.1.1\n", replaceErr: errors.New("pfctl: Cannot allocate memory")}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	if _, err := bouncer.Reconcile(context.Background(), p, prefixes(t, "1.1.1.1", "2.2.2.2"), false); err == nil {
		t.Fatal("failed replace reported as success")
	}
	if len(p.cur) != 1 || !p.cur[prefixes(t, "1.1.1.1")[0]] {
		t.Fatalf("listing changed by a failed replace: %v", p.cur)
	}
}

// Nothing is written when the table already holds the wanted set.
func TestPFWritesNothingWhenNothingChanged(t *testing.T) {
	r := &pfRunner{showOut: "1.1.1.1\n"}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	rep, err := bouncer.Reconcile(context.Background(), p, prefixes(t, "1.1.1.1"), false)
	if err != nil || rep.Unchanged != 1 {
		t.Fatalf("reconcile: %+v, %v", rep, err)
	}
	if len(r.bodies) != 0 {
		t.Fatalf("replace called without a change: %v", r.calls)
	}
}

// A dry run only removes: the table is replaced without the surplus entry and without the new one.
func TestPFDryRunOnlyRemoves(t *testing.T) {
	r := &pfRunner{showOut: "1.1.1.1\n2.2.2.2\n"}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 100, run: r}
	rep, err := bouncer.Reconcile(context.Background(), p, prefixes(t, "1.1.1.1", "3.3.3.3"), true)
	if err != nil {
		t.Fatal(err)
	}
	if len(r.bodies) != 1 || r.bodies[0] != "1.1.1.1\n" {
		t.Fatalf("dry run table = %q", r.bodies)
	}
	if rep.Removed != 1 || len(rep.WouldBlock) != 1 {
		t.Fatalf("report = %+v", rep)
	}
}

// Over the limit nothing is called at all.
func TestPFLimitIsCheckedBeforeAnyCall(t *testing.T) {
	r := &pfRunner{showOut: ""}
	p := &pfTable{name: "swb", pfctl: "/sbin/pfctl", max: 1, run: r}
	if _, err := bouncer.Reconcile(context.Background(), p, prefixes(t, "1.1.1.1", "2.2.2.2"), false); !errors.Is(err, bouncer.ErrLimit) {
		t.Fatalf("err = %v, want the limit", err)
	}
	if len(r.calls) != 0 {
		t.Fatalf("tool called over the limit: %v", r.calls)
	}
}
