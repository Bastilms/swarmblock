package source

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strings"
	"time"
)

const (
	// dockerMaxFrame is the largest frame between reader and daemon.
	dockerMaxFrame = 64 << 10
	// DockerMaxLineLen is the longest log line on this path.
	DockerMaxLineLen = 8192
)

// WireLine is a log line on the reader socket (JSON, snake_case).
type WireLine struct {
	Src    string `json:"src"`    // logical source name from the configuration
	Ctr    string `json:"ctr"`    // container name
	Stream string `json:"stream"` // stdout or stderr
	Msg    string `json:"msg"`    // text without line ending
	TsMs   int64  `json:"ts_ms"`  // Docker timestamp, Unix milliseconds
}

// DockerSourceConfig configures the daemon side of the Docker source.
type DockerSourceConfig struct {
	Socket     string          // socket of the reader process
	ReaderUID  uint32          // the only user the socket may be served by
	Sources    map[string]bool // permitted logical source names
	MaxLineAge time.Duration
}

// errDropInvalid and errDropOld tell why a wire line does not become a log line.
var (
	errDropInvalid = errors.New("invalid wire line")
	errDropOld     = errors.New("wire line older than max_line_age")
)

func validContainerLabel(s string) bool {
	if s == "" || len(s) > 128 {
		return false
	}
	return !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r == 0x7f })
}

// toLine converts a wire line; now is the receipt time.
func (w WireLine) toLine(allowed map[string]bool, now time.Time, maxAge time.Duration) (Line, error) {
	if !allowed[w.Src] || (w.Stream != "stdout" && w.Stream != "stderr") || !validContainerLabel(w.Ctr) ||
		w.Msg == "" || len(w.Msg) > DockerMaxLineLen || strings.ContainsAny(w.Msg, "\n\r\x00") {
		return Line{}, errDropInvalid
	}
	original := time.UnixMilli(w.TsMs)
	at, ok := effectiveTime(original, now, maxAge)
	if !ok {
		return Line{}, errDropOld
	}
	return Line{
		SourceID:   "docker:" + w.Src,
		Text:       w.Msg,
		Fields:     map[string]string{"container": w.Ctr, "stream": w.Stream},
		ReceivedAt: at,
		Trust:      Container,
	}, nil
}

// RunDocker reads the lines forwarded by the reader process until ctx ends. It reconnects with backoff
// (1 s to 30 s). The socket must be served by the configured reader user.
func RunDocker(ctx context.Context, cfg DockerSourceConfig, out chan<- Line) {
	backoff := time.Second
	for {
		connected, err := dockerSession(ctx, cfg, out)
		if ctx.Err() != nil {
			return
		}
		if err != nil {
			slog.Warn("docker source", "error", err)
		}
		if connected {
			backoff = time.Second
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}
		backoff = min(backoff*2, 30*time.Second)
	}
}

// dockerSession reads frames until the connection ends. connected tells whether the peer was accepted.
func dockerSession(ctx context.Context, cfg DockerSourceConfig, out chan<- Line) (bool, error) {
	var d net.Dialer
	c, err := d.DialContext(ctx, "unix", cfg.Socket)
	if err != nil {
		return false, fmt.Errorf("cannot connect to %s: %w", cfg.Socket, err)
	}
	defer c.Close()
	uc, ok := c.(*net.UnixConn)
	if !ok {
		return false, errors.New("docker socket is not a unix socket")
	}
	uid, err := peerUID(uc)
	if err != nil {
		return false, fmt.Errorf("peer credentials unavailable: %w", err)
	}
	if uid != cfg.ReaderUID {
		return false, fmt.Errorf("reader socket is served by uid %d (expected %d); refusing", uid, cfg.ReaderUID)
	}
	stop := context.AfterFunc(ctx, func() { _ = c.Close() })
	defer stop()
	var dropped, droppedOld int
	for {
		body, err := readFrame(c, dockerMaxFrame)
		if errors.Is(err, io.EOF) {
			return true, nil
		}
		if err != nil {
			return true, err
		}
		var w WireLine
		dec := json.NewDecoder(bytes.NewReader(body))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&w); err != nil {
			dropped++
			logThrottled("docker reader: invalid line dropped", dropped)
			continue
		}
		l, err := w.toLine(cfg.Sources, time.Now(), cfg.MaxLineAge)
		switch {
		case errors.Is(err, errDropInvalid):
			dropped++
			logThrottled("docker reader: invalid line dropped", dropped)
			continue
		case errors.Is(err, errDropOld):
			droppedOld++
			logThrottled("docker reader: line older than max_line_age dropped", droppedOld)
			continue
		}
		if err := send(ctx, out, l); err != nil {
			return true, nil
		}
	}
}

// logThrottled logs at powers of two only.
func logThrottled(msg string, n int) {
	if n&(n-1) == 0 {
		slog.Warn(msg, "dropped", n)
	}
}
