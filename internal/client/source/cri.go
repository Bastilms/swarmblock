package source

import (
	"bytes"
	"time"
)

// criHeadMax bounds the CRI header (timestamp, stream, tag) of one raw line.
const criHeadMax = 64

// criRecord is one parsed CRI line: "<RFC3339 ts> <stdout|stderr> <F|P> <text>". P marks a part of a longer
// line, F the end.
type criRecord struct {
	ts      time.Time
	stream  string
	partial bool
	message []byte
}

// parseCRI parses one raw CRI line; ok is false for any deviation from the format.
func parseCRI(line []byte) (criRecord, bool) {
	parts := bytes.SplitN(line, []byte{' '}, 4)
	if len(parts) < 3 {
		return criRecord{}, false
	}
	ts := parts[0]
	if len(ts) < 20 || len(ts) > 40 {
		return criRecord{}, false
	}
	for _, b := range ts {
		if b <= ' ' || b > '~' {
			return criRecord{}, false
		}
	}
	t, err := time.Parse(time.RFC3339Nano, string(ts))
	if err != nil {
		return criRecord{}, false
	}
	var r criRecord
	r.ts = t
	switch string(parts[1]) {
	case "stdout", "stderr":
		r.stream = string(parts[1])
	default:
		return criRecord{}, false
	}
	switch string(parts[2]) {
	case "F":
	case "P":
		r.partial = true
	default:
		return criRecord{}, false
	}
	if len(parts) == 4 {
		r.message = parts[3]
	}
	return r, true
}

// criLine is a complete line assembled from P and F parts.
type criLine struct {
	stream    string
	timestamp time.Time // of the closing F part
	text      []byte
}

// criAssembler joins P parts per stream. The streams never mix. An overlong line is discarded up to the next
// F part of its stream.
type criAssembler struct {
	maxLen     int
	buf        [2][]byte
	discarding [2]bool
}

func streamIndex(stream string) int {
	if stream == "stderr" {
		return 1
	}
	return 0
}

func newCRIAssembler(maxLen int) *criAssembler {
	return &criAssembler{maxLen: maxLen}
}

// reset drops partially started lines (rotation, truncation).
func (a *criAssembler) reset() {
	a.buf = [2][]byte{}
	a.discarding = [2]bool{}
}

// push processes one raw line and returns a complete line when an F part finishes it.
func (a *criAssembler) push(raw []byte) (criLine, bool) {
	rec, ok := parseCRI(raw)
	if !ok {
		return criLine{}, false
	}
	i := streamIndex(rec.stream)
	if !a.discarding[i] {
		if len(a.buf[i])+len(rec.message) > a.maxLen {
			a.buf[i] = nil
			a.discarding[i] = true
		} else {
			a.buf[i] = append(a.buf[i], rec.message...)
		}
	}
	if rec.partial {
		return criLine{}, false
	}
	wasDiscarding := a.discarding[i]
	a.discarding[i] = false
	text := a.buf[i]
	a.buf[i] = nil
	if wasDiscarding {
		return criLine{}, false
	}
	text = bytes.TrimSuffix(text, []byte{'\r'})
	return criLine{stream: rec.stream, timestamp: rec.ts, text: text}, true
}

// discardRaw handles a raw line that exceeded the caller's length limit and therefore never reaches push.
// prefix is the start of that line, at least the CRI header. A P part puts its stream into the discard
// state up to the next F; an F part ends the stream's partial line, so a remainder can never appear alone.
func (a *criAssembler) discardRaw(prefix []byte) {
	rec, ok := parseCRI(prefix)
	if !ok {
		return
	}
	i := streamIndex(rec.stream)
	a.buf[i] = nil
	a.discarding[i] = rec.partial
}
