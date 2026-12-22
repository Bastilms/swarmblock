package agent

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Frames between the fetch and the apply process: a 4-byte big-endian length and a JSON body. The limit is the
// largest signed list plus a little (ADR-0021); a longer frame ends the connection.
const (
	maxFrame  = wire.MaxListBytes + 1<<20
	ioTimeout = 2 * time.Minute
)

// Operations of the local protocol.
const (
	opMessage = "message" // a signed list or control message, forwarded unchanged
	opVersion = "version" // the version the apply process has accepted
)

// request is one frame from fetch to apply.
type request struct {
	Op      string            `json:"op"`
	Message *wire.SyncMessage `json:"message,omitempty"`
}

// reply is the answer of apply: its accepted version, and whether the stream must restart from a snapshot.
type reply struct {
	Version      uint64 `json:"version"`
	NeedSnapshot bool   `json:"need_snapshot,omitempty"`
	Error        string `json:"error,omitempty"`
}

// writeFrame sends one JSON frame.
func writeFrame(w io.Writer, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	if len(b) > maxFrame {
		return errors.New("frame too large")
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(b)))
	if _, err := w.Write(append(hdr[:], b...)); err != nil {
		return err
	}
	return nil
}

// readFrame reads one JSON frame into v. Oversized frames are refused before any allocation.
func readFrame(r io.Reader, v any) error {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrame {
		return fmt.Errorf("frame of %d bytes exceeds the limit", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return err
	}
	return json.Unmarshal(buf, v)
}

// maxSmallRequest bounds every request but a forwarded message, as in enforce/ipc (ADR-0021).
const maxSmallRequest = 64 << 10

// messagePrefix is how a marshalled request of opMessage starts: Op is the first field of request.
const messagePrefix = `{"op":"message"`

// readRequest reads one request. A frame above maxSmallRequest must be a forwarded message: its first bytes name the
// operation, and the body is allocated only after that check.
func readRequest(r io.Reader) (request, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return request{}, err
	}
	n := binary.BigEndian.Uint32(hdr[:])
	if n > maxFrame {
		return request{}, fmt.Errorf("frame of %d bytes exceeds the limit", n)
	}
	buf := make([]byte, 0, min(n, maxSmallRequest))
	if n > maxSmallRequest {
		head := make([]byte, len(messagePrefix))
		if _, err := io.ReadFull(r, head); err != nil {
			return request{}, err
		}
		if string(head) != messagePrefix {
			return request{}, fmt.Errorf("frame of %d bytes is not a message", n)
		}
		buf = append(buf, head...)
	}
	rest := make([]byte, int(n)-len(buf))
	if _, err := io.ReadFull(r, rest); err != nil {
		return request{}, err
	}
	var req request
	if err := json.Unmarshal(append(buf, rest...), &req); err != nil {
		return request{}, err
	}
	return req, nil
}

// call sends one request over a fresh connection and returns the reply. Used by the fetch process.
func call(ctx context.Context, socket string, req request) (reply, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", socket)
	if err != nil {
		return reply{}, fmt.Errorf("apply process not reachable: %w", err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	if err := writeFrame(conn, req); err != nil {
		return reply{}, err
	}
	var rep reply
	if err := readFrame(bufio.NewReader(conn), &rep); err != nil {
		return reply{}, err
	}
	if rep.Error != "" {
		return rep, errors.New(rep.Error)
	}
	return rep, nil
}
