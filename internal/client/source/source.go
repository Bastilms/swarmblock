// Package source reads log lines from the host and from containers and sends them with their trust level
// into one channel. Sources block on the channel, so a slow detector slows the readers (backpressure)
// instead of queueing lines without limit.
//
// Source IDs match the scenario sources: "file:<path>", "journald:<unit>", "syslog:<program>",
// "docker:<name>", "k8s:<name>". Container sources are a separate namespace from "syslog:", so a syslog
// sender cannot pose as a container.
package source

import (
	"bufio"
	"context"
	"errors"
	"time"
)

// DefaultMaxLineAge is the oldest original timestamp of a container log line that is still counted.
const DefaultMaxLineAge = 10 * time.Minute

// maxFutureSkew: original timestamps further in the future than this are replaced by the receipt time.
const maxFutureSkew = 60 * time.Second

// Trust is the trust level of a source. Only LocalFile, Journald and SyslogTLS may trigger a local
// immediate block.
type Trust int

const (
	LocalFile          Trust = iota + 1 // file owned by root or by us, not writable by others
	LocalFileUntrusted                  // file with reduced trust (group or world writable, other owner)
	Journald                            // journald of the host
	SyslogTLS                           // syslog over TLS with the sender's client certificate
	SyslogPlain                         // syslog over plaintext TCP or TLS without client certificate
	Container                           // Docker or Kubernetes: the content comes from the container
)

// AllowsImmediateBlock reports whether events of this trust level may trigger a local immediate block.
func (t Trust) AllowsImmediateBlock() bool {
	return t == LocalFile || t == Journald || t == SyslogTLS
}

// Line is one log line with its origin.
type Line struct {
	SourceID   string
	Text       string            // without line ending
	Fields     map[string]string // structured fields, for example "stream" or "container"
	ReceivedAt time.Time         // event time: receipt time, or the original timestamp where the source has one
	Trust      Trust
}

// Offset is the persisted read position of a source. Inode is 0 for journald, which uses Cursor.
type Offset struct {
	Inode  uint64
	Offset int64
	Cursor string
}

// OffsetStore persists read positions. The caller implements it.
type OffsetStore interface {
	LoadOffset(ctx context.Context, key string) (Offset, bool, error)
	SaveOffset(ctx context.Context, key string, o Offset) error
	// ListOffsets returns the keys with the prefix and their last update time.
	ListOffsets(ctx context.Context, prefix string) (map[string]time.Time, error)
	DeleteOffset(ctx context.Context, key string) error
}

// send delivers a line, or returns when ctx ends.
func send(ctx context.Context, out chan<- Line, l Line) error {
	select {
	case out <- l:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// effectiveTime returns the time a line with an original timestamp is assessed with. The original applies
// so that after a backlog or restart old lines are not counted as simultaneous. Timestamps more than 60 s in
// the future are replaced by now; lines older than maxAge are rejected (ok false).
func effectiveTime(original, now time.Time, maxAge time.Duration) (time.Time, bool) {
	if original.After(now.Add(maxFutureSkew)) {
		return now, true
	}
	if now.Sub(original) > maxAge {
		return time.Time{}, false
	}
	return original, true
}

// readLine reads up to '\n' with a hard length limit and never buffers more than the limit. An overlong line
// is consumed up to its end and reported with tooLong. At io.EOF an incomplete remainder is dropped.
func readLine(r *bufio.Reader, maxLen int) (line []byte, tooLong bool, err error) {
	var buf []byte
	for {
		chunk, rerr := r.ReadSlice('\n')
		if !tooLong {
			n := len(buf) + len(chunk)
			if rerr == nil {
				n-- // the newline is not part of the line
			}
			if n > maxLen {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		switch {
		case rerr == nil:
			if tooLong {
				return nil, true, nil
			}
			return buf[:len(buf)-1], false, nil
		case errors.Is(rerr, bufio.ErrBufferFull):
			continue
		default:
			return nil, false, rerr
		}
	}
}

func isAlnum(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9'
}
