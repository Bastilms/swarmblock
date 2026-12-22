package source

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os/exec"
	"slices"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"
)

const (
	journalMaxJSONLine = 256 << 10
	journalMaxMessage  = 16 << 10
	journalMaxCursor   = 512
	journalCursorEvery = 64
)

var journalTransports = []string{"journal", "syslog", "stdout"}

// JournaldConfig configures the journald source.
type JournaldConfig struct {
	Program string   // absolute path of journalctl
	Units   []string // units without ".service" or with it
}

// journalKey is the offset key of the unit set.
func (c JournaldConfig) journalKey() string {
	units := make([]string, len(c.Units))
	for i, u := range c.Units {
		units[i] = strings.TrimSuffix(u, ".service")
	}
	slices.Sort(units)
	return "journald:" + strings.Join(units, ",")
}

// validCursor checks a journald cursor: [A-Za-z0-9;=_-], at most 512 characters.
func validCursor(c string) bool {
	if c == "" || len(c) > journalMaxCursor {
		return false
	}
	for i := range len(c) {
		b := c[i]
		if !(isAlnum(b) || b == ';' || b == '=' || b == '_' || b == '-') {
			return false
		}
	}
	return true
}

// journalctlArgs builds the arguments; units are separate arguments, never a shell string.
func journalctlArgs(units []string, cursor string) ([]string, error) {
	if len(units) == 0 {
		return nil, errors.New("journald: no units configured")
	}
	args := []string{"-o", "json", "--follow", "--no-tail", "--no-pager"}
	if cursor != "" {
		if !validCursor(cursor) {
			return nil, errors.New("invalid journald cursor")
		}
		args = append(args, "--after-cursor="+cursor)
	} else {
		args = append(args, "--since=now")
	}
	for _, u := range units {
		unit := strings.TrimSuffix(u, ".service")
		if !scenario.ValidUnit(unit) {
			return nil, fmt.Errorf("invalid unit name %q", u)
		}
		args = append(args, "-u", u)
	}
	return args, nil
}

// journalEntry is the part of a journald entry that is used.
type journalEntry struct {
	message, unit, identifier, transport, cursor, pid, uid string
}

// parseJournalEntry parses one line of journalctl -o json. ok is false for entries that are ignored on
// purpose: no string MESSAGE, no unit, or a foreign transport. The unit comes from _SYSTEMD_UNIT, which
// journald sets and the process cannot forge.
func parseJournalEntry(line []byte) (journalEntry, bool, error) {
	var m map[string]any
	if err := json.Unmarshal(line, &m); err != nil {
		return journalEntry{}, false, fmt.Errorf("journal json: %w", err)
	}
	str := func(k string) string {
		s, _ := m[k].(string)
		return s
	}
	msg, hasMsg := m["MESSAGE"].(string)
	unit, transport := str("_SYSTEMD_UNIT"), str("_TRANSPORT")
	if !hasMsg || unit == "" || !slices.Contains(journalTransports, transport) || !scenario.ValidUnit(unit) {
		return journalEntry{}, false, nil
	}
	e := journalEntry{
		message:    msg,
		unit:       unit,
		identifier: str("SYSLOG_IDENTIFIER"),
		transport:  transport,
		pid:        str("_PID"),
		uid:        str("_UID"),
	}
	if c := str("__CURSOR"); validCursor(c) {
		e.cursor = c
	}
	return e, true, nil
}

// line converts the entry; ok is false if the message is too long.
func (e journalEntry) line(now time.Time) (Line, bool) {
	if len(e.message) > journalMaxMessage {
		return Line{}, false
	}
	fields := map[string]string{"_SYSTEMD_UNIT": e.unit, "_TRANSPORT": e.transport}
	for k, v := range map[string]string{"SYSLOG_IDENTIFIER": e.identifier, "_PID": e.pid, "_UID": e.uid} {
		if v != "" {
			fields[k] = v
		}
	}
	return Line{
		SourceID:   "journald:" + strings.TrimSuffix(e.unit, ".service"),
		Text:       e.message,
		Fields:     fields,
		ReceivedAt: now,
		Trust:      Journald,
	}, true
}

// RunJournald reads the units until ctx ends. journalctl is restarted with backoff (1 s to 60 s) and continues
// after the stored cursor.
func RunJournald(ctx context.Context, cfg JournaldConfig, store OffsetStore, out chan<- Line) error {
	key := cfg.journalKey()
	if _, err := journalctlArgs(cfg.Units, ""); err != nil {
		return err
	}
	backoff := time.Second
	for {
		rec, _, err := store.LoadOffset(ctx, key)
		if err != nil {
			return err
		}
		args, err := journalctlArgs(cfg.Units, rec.Cursor)
		if err != nil {
			return err
		}
		started := time.Now()
		err = runJournalctl(ctx, cfg.Program, args, key, store, out)
		if ctx.Err() != nil {
			return nil
		}
		if err != nil {
			slog.Warn("journalctl failed, restarting", "error", err)
		} else {
			slog.Warn("journalctl exited, restarting")
		}
		if time.Since(started) > time.Minute {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return nil
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, time.Minute)
	}
}

// runJournalctl runs one process until it ends or ctx is done.
func runJournalctl(ctx context.Context, program string, args []string, key string, store OffsetStore, out chan<- Line) error {
	cctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(cctx, program, args...)
	cmd.Env = []string{"LC_ALL=C", "PATH=/usr/bin:/bin"}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	r := bufio.NewReaderSize(stdout, 64<<10)
	var lastCursor string
	unsaved := 0
	var readErr error
	for {
		raw, tooLong, err := readLine(r, journalMaxJSONLine)
		if err != nil {
			readErr = err
			break
		}
		if tooLong {
			slog.Warn("journal line too long, discarded")
			continue
		}
		e, ok, err := parseJournalEntry(raw)
		if err != nil {
			slog.Warn("unparsable journal line", "error", err)
			continue
		}
		if !ok {
			continue
		}
		if l, ok := e.line(time.Now()); ok {
			if err := send(ctx, out, l); err != nil {
				break
			}
		}
		if e.cursor != "" {
			lastCursor = e.cursor
			unsaved++
		}
		if unsaved >= journalCursorEvery {
			saveCursor(ctx, store, key, lastCursor)
			unsaved = 0
		}
	}
	if unsaved > 0 { // ctx may be done here: the cursor must still be stored
		saveCursor(context.WithoutCancel(ctx), store, key, lastCursor)
	}
	cancel()
	_ = cmd.Wait()
	if readErr != nil && !errors.Is(readErr, io.EOF) {
		return readErr
	}
	return nil
}

func saveCursor(ctx context.Context, store OffsetStore, key, cursor string) {
	if cursor == "" {
		return
	}
	if err := store.SaveOffset(ctx, key, Offset{Cursor: cursor}); err != nil {
		slog.Warn("cannot persist journald cursor", "error", err)
	}
}
