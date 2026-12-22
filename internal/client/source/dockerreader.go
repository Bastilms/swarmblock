package source

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync/atomic"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/scenario"

	"golang.org/x/time/rate"
)

// The reader process is the only part with access to the Docker socket, which is root-equivalent. It does
// nothing else: it lists containers that match a selector, follows their logs, and sends the lines as frames
// to one connected daemon. There are no requests from the daemon to the reader.

const (
	dockerAPI          = "/v1.41" // endpoints used have been stable since Docker 20.10
	dockerScanInterval = 5 * time.Second
	dockerQueue        = 1024 // frames between the followers and the daemon connection
	dockerMaxFollowers = 256
	dockerListLimit    = 256
	dockerRawHeadMax   = 48 // space for the timestamp of a raw TTY line
	dockerRememberMax  = 1024
	dockerWriteTimeout = 30 * time.Second
	dockerMaxMuxFrame  = 1 << 20
)

// ReaderSelector selects containers by exact name or exact label "key=value" and names the logical source.
// Label selectors can be forged by anyone who may create containers on the host; names are preferable.
type ReaderSelector struct {
	Name   string
	Label  string
	Source string
}

// ReaderConfig configures the reader process.
type ReaderConfig struct {
	DockerSocket   string
	ReaderSocket   string
	PeerUID        uint32 // the daemon's user, the only permitted peer
	Selectors      []ReaderSelector
	ScanInterval   time.Duration // default 5 s
	MaxLinesPerSec int           // per container; excess is discarded and counted
}

func (s ReaderSelector) validate() error {
	if !scenario.ValidAppName(s.Source) {
		return fmt.Errorf("docker: invalid source name %q", s.Source)
	}
	switch {
	case s.Name != "" && s.Label == "":
		return nil
	case s.Name == "" && strings.Contains(s.Label, "=") && !strings.HasPrefix(s.Label, "="):
		return nil
	}
	return errors.New("docker: a selector needs exactly one of name or label key=value")
}

// matches checks the exact selection on the client side, after the server-side filter.
func (s ReaderSelector) matches(names []string, labels map[string]string) bool {
	if s.Name != "" {
		for _, n := range names {
			if strings.TrimPrefix(n, "/") == s.Name && strings.Count(n, "/") == 1 {
				return true // only the container's own name, not link aliases
			}
		}
		return false
	}
	k, v, _ := strings.Cut(s.Label, "=")
	got, ok := labels[k]
	return ok && got == v
}

// filters is the server-side pre-selection, as the Engine API expects it.
func (s ReaderSelector) filters() map[string][]string {
	if s.Name != "" {
		return map[string][]string{"name": {"^/" + regexpEscape(s.Name) + "$"}}
	}
	return map[string][]string{"label": {s.Label}}
}

// regexpEscape escapes everything but [A-Za-z0-9_-], because the Engine treats the name filter as a regex.
func regexpEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '_' || r == '-') {
			b.WriteByte('\\')
		}
		b.WriteRune(r)
	}
	return b.String()
}

// dockerContainer is the part of a container listing that is used.
type dockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Labels map[string]string `json:"Labels"`
}

// follower is one followed container. lastNs is the newest timestamp seen (ns), kept across restarts.
type follower struct {
	lastNs atomic.Int64
	done   chan struct{}
}

type dockerReader struct {
	cfg       ReaderConfig
	hc        *http.Client
	tx        chan []byte
	followers map[string]*follower
	healthy   bool
	// sem allows one daemon connection at a time; pending belongs to that connection.
	sem     chan struct{}
	pending []byte
}

// RunDockerReader listens on the reader socket and follows the matching containers until ctx ends.
func RunDockerReader(ctx context.Context, cfg ReaderConfig) error {
	if len(cfg.Selectors) == 0 {
		return errors.New("docker: no containers configured")
	}
	for _, s := range cfg.Selectors {
		if err := s.validate(); err != nil {
			return err
		}
	}
	if cfg.ScanInterval == 0 {
		cfg.ScanInterval = dockerScanInterval
	}
	if cfg.MaxLinesPerSec <= 0 {
		return errors.New("docker: max_lines_per_sec_per_container must be > 0")
	}
	ln, err := listenSocket(cfg.ReaderSocket)
	if err != nil {
		return err
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { _ = ln.Close() })
	defer stop()

	r := &dockerReader{
		cfg: cfg,
		hc: &http.Client{Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				var d net.Dialer
				return d.DialContext(ctx, "unix", cfg.DockerSocket)
			},
		}},
		tx:        make(chan []byte, dockerQueue),
		followers: make(map[string]*follower),
		healthy:   true,
		sem:       make(chan struct{}, 1),
	}
	go r.accept(ctx, ln)
	r.scanLoop(ctx)
	return nil
}

// listenSocket replaces a stale socket and creates the reader socket with mode 0660.
func listenSocket(path string) (*net.UnixListener, error) {
	if fi, err := os.Lstat(path); err == nil {
		if fi.Mode()&fs.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a socket", path)
		}
		if err := os.Remove(path); err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o660); err != nil {
		_ = ln.Close()
		return nil, err
	}
	return ln, nil
}

func (r *dockerReader) accept(ctx context.Context, ln *net.UnixListener) {
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			slog.Warn("reader accept failed", "error", err)
			time.Sleep(100 * time.Millisecond)
			continue
		}
		uid, err := peerUID(conn)
		if err != nil || uid != r.cfg.PeerUID {
			slog.Warn("connection from unauthorized peer rejected", "error", err)
			_ = conn.Close()
			continue
		}
		select {
		case r.sem <- struct{}{}:
			go func() {
				defer func() { <-r.sem }()
				r.serve(ctx, conn)
			}()
		default:
			slog.Warn("second connection to the reader socket rejected")
			_ = conn.Close()
		}
	}
}

// serve sends queued frames to the connected daemon. A frame that could not be written is kept for the next
// connection, so nothing is lost across a reconnect.
func (r *dockerReader) serve(ctx context.Context, conn *net.UnixConn) {
	defer conn.Close()
	gone := make(chan struct{})
	go func() {
		var b [1]byte
		_, _ = conn.Read(b[:]) // the daemon sends nothing; reading returns only at its end
		close(gone)
	}()
	for {
		frame := r.pending
		r.pending = nil
		if frame == nil {
			select {
			case frame = <-r.tx:
			case <-gone:
				return
			case <-ctx.Done():
				return
			}
		}
		_ = conn.SetWriteDeadline(time.Now().Add(dockerWriteTimeout))
		if err := writeFrame(conn, frame); err != nil {
			r.pending = frame
			return
		}
	}
}

// scanLoop lists the containers every interval and follows new ones.
func (r *dockerReader) scanLoop(ctx context.Context) {
	lastScan := time.Now()
	for {
		started := time.Now()
		if err := r.scan(ctx, lastScan); err != nil {
			if r.healthy {
				slog.Warn("cannot list docker containers", "error", err)
			}
			r.healthy = false
		} else {
			r.healthy = true
		}
		lastScan = started
		select {
		case <-ctx.Done():
			return
		case <-time.After(r.cfg.ScanInterval):
		}
	}
}

func (r *dockerReader) scan(ctx context.Context, lastScan time.Time) error {
	list, err := r.listContainers(ctx)
	if err != nil {
		return err
	}
	for _, c := range list {
		sel := r.selectorFor(c)
		if sel == nil {
			continue
		}
		name := containerName(c.Names)
		f := r.followers[c.ID]
		switch {
		case f != nil && !finished(f):
			continue
		case f != nil:
			// Restarted container, same ID: resume from the last timestamp seen.
			nf := &follower{done: make(chan struct{})}
			nf.lastNs.Store(f.lastNs.Load())
			f = nf
		default:
			if r.running() >= dockerMaxFollowers {
				slog.Warn("too many containers, ignoring", "container", name)
				continue
			}
			f = &follower{done: make(chan struct{})}
			f.lastNs.Store(lastScan.Add(-time.Second).UnixNano())
		}
		slog.Info("following container logs", "container", name)
		r.followers[c.ID] = f
		go r.follow(ctx, f, c.ID, name, sel.Source)
	}
	if len(r.followers) > dockerRememberMax {
		seen := make(map[string]bool, len(list))
		for _, c := range list {
			seen[c.ID] = true
		}
		for id, f := range r.followers {
			if !seen[id] && finished(f) {
				delete(r.followers, id)
			}
		}
	}
	return nil
}

func (r *dockerReader) running() int {
	n := 0
	for _, f := range r.followers {
		if !finished(f) {
			n++
		}
	}
	return n
}

func finished(f *follower) bool {
	select {
	case <-f.done:
		return true
	default:
		return false
	}
}

// selectorFor returns the first selector that matches the container, or nil.
func (r *dockerReader) selectorFor(c dockerContainer) *ReaderSelector {
	if c.ID == "" {
		return nil
	}
	for i := range r.cfg.Selectors {
		if r.cfg.Selectors[i].matches(c.Names, c.Labels) {
			return &r.cfg.Selectors[i]
		}
	}
	return nil
}

func containerName(names []string) string {
	for _, n := range names {
		if s := strings.TrimPrefix(n, "/"); s != "" && !strings.Contains(s, "/") {
			return s
		}
	}
	return "?"
}

// listContainers asks the Engine once per selector (server-side filter and cap), then merges the results.
func (r *dockerReader) listContainers(ctx context.Context) ([]dockerContainer, error) {
	var out []dockerContainer
	listed := make(map[string]bool)
	for _, sel := range r.cfg.Selectors {
		f, err := json.Marshal(sel.filters())
		if err != nil {
			return nil, err
		}
		q := url.Values{"all": {"0"}, "limit": {fmt.Sprint(dockerListLimit)}, "filters": {string(f)}}
		var page []dockerContainer
		if err := r.getJSON(ctx, "/containers/json?"+q.Encode(), &page); err != nil {
			return nil, err
		}
		for _, c := range page {
			if !listed[c.ID] {
				listed[c.ID] = true
				out = append(out, c)
			}
		}
	}
	return out, nil
}

func (r *dockerReader) getJSON(ctx context.Context, path string, v any) error {
	body, err := r.get(ctx, path)
	if err != nil {
		return err
	}
	defer body.Close()
	return json.NewDecoder(body).Decode(v)
}

// get performs a GET on the Engine API; a non-200 status is an error.
func (r *dockerReader) get(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+dockerAPI+path, nil)
	if err != nil {
		return nil, err
	}
	resp, err := r.hc.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("docker API %s: %s", path, resp.Status)
	}
	return resp.Body, nil
}

func (r *dockerReader) isTTY(ctx context.Context, id string) (bool, error) {
	var info struct {
		Config struct {
			Tty bool `json:"Tty"`
		} `json:"Config"`
	}
	if err := r.getJSON(ctx, "/containers/"+id+"/json", &info); err != nil {
		return false, err
	}
	return info.Config.Tty, nil
}

// follow reads the log of one container until the stream ends or ctx is done.
func (r *dockerReader) follow(ctx context.Context, f *follower, id, name, source string) {
	defer close(f.done)
	tty, err := r.isTTY(ctx, id)
	if err != nil {
		slog.Warn("docker inspect failed", "container", name, "error", err)
		return
	}
	since := f.lastNs.Load() / int64(time.Second)
	threshold := f.lastNs.Load()
	body, err := r.get(ctx, fmt.Sprintf("/containers/%s/logs?follow=1&stdout=1&stderr=1&timestamps=1&tail=all&since=%d", id, since))
	if err != nil {
		slog.Warn("docker log stream failed", "container", name, "error", err)
		return
	}
	defer body.Close()
	stop := context.AfterFunc(ctx, func() { _ = body.Close() })
	defer stop()

	fo := &followState{
		r: r, f: f, name: name, source: source, threshold: threshold,
		limiter: rate.NewLimiter(rate.Limit(r.cfg.MaxLinesPerSec), r.cfg.MaxLinesPerSec),
	}
	asm := [2]*frameAssembler{newFrameAssembler(DockerMaxLineLen), newFrameAssembler(DockerMaxLineLen)}
	if tty {
		fo.readTTY(ctx, body, asm[0])
	} else {
		fo.readMux(ctx, body, asm)
	}
}

// followState holds the state of one container stream.
type followState struct {
	r         *dockerReader
	f         *follower
	name      string
	source    string
	threshold int64
	limiter   *rate.Limiter
	dropped   int
}

// readMux reads Docker's multiplexed stream: an 8-byte header (stream type, 3 zero bytes, uint32 size).
func (fo *followState) readMux(ctx context.Context, body io.Reader, asm [2]*frameAssembler) {
	hdr := make([]byte, 8)
	for {
		if _, err := io.ReadFull(body, hdr); err != nil {
			return
		}
		size := binary.BigEndian.Uint32(hdr[4:])
		if size > dockerMaxMuxFrame {
			slog.Warn("docker log frame too large", "container", fo.name)
			return
		}
		payload := make([]byte, size)
		if _, err := io.ReadFull(body, payload); err != nil {
			return
		}
		var idx int
		switch hdr[0] {
		case 1:
			idx = 0
		case 2:
			idx = 1
		default:
			continue // stdin and unknown types are not logs
		}
		for _, l := range asm[idx].push(payload) {
			if !fo.emit(ctx, idx == 1, l) {
				return
			}
		}
	}
}

// readTTY reads the raw stream of a container with a TTY: lines with a timestamp header, no framing.
func (fo *followState) readTTY(ctx context.Context, body io.Reader, asm *frameAssembler) {
	raw := newRawLines(DockerMaxLineLen + dockerRawHeadMax)
	buf := make([]byte, 32<<10)
	for {
		n, err := body.Read(buf)
		for _, rl := range raw.push(buf[:n]) {
			for _, l := range asm.push(rl) {
				if !fo.emit(ctx, false, l) {
					return
				}
			}
		}
		if err != nil {
			return
		}
	}
}

// emit sends one line as a frame; false if ctx ends.
func (fo *followState) emit(ctx context.Context, stderr bool, l timedLine) bool {
	if l.ts <= fo.threshold { // the threshold is the newest line already sent: a restart must not repeat it
		return true
	}
	for {
		cur := fo.f.lastNs.Load()
		if l.ts <= cur || fo.f.lastNs.CompareAndSwap(cur, l.ts) {
			break
		}
	}
	if !fo.limiter.Allow() {
		fo.dropped++
		logThrottled("docker reader: rate limit exceeded, lines dropped", fo.dropped)
		return true
	}
	msg := strings.ToValidUTF8(string(l.text), "\uFFFD")
	if len(msg) > DockerMaxLineLen {
		return true
	}
	stream := "stdout"
	if stderr {
		stream = "stderr"
	}
	frame, err := json.Marshal(WireLine{Src: fo.source, Ctr: fo.name, Stream: stream, Msg: msg, TsMs: l.ts / int64(time.Millisecond)})
	if err != nil {
		return true
	}
	select {
	case fo.r.tx <- frame: // backpressure: blocks while the daemon does not consume
		return true
	case <-ctx.Done():
		return false
	}
}

// timedLine is a complete line with the Docker timestamp (ns).
type timedLine struct {
	ts   int64
	text []byte
}

// frameAssembler joins the content of Docker log frames into lines. Each frame starts with an RFC 3339
// timestamp; a line longer than a frame continues in the next frame.
type frameAssembler struct {
	maxLen     int
	buf        []byte
	discarding bool
}

func newFrameAssembler(maxLen int) *frameAssembler {
	return &frameAssembler{maxLen: maxLen}
}

func splitDockerTimestamp(frame []byte) (int64, []byte, bool) {
	sp := bytes.IndexByte(frame, ' ')
	if sp < 0 || sp < 20 || sp > 40 {
		return 0, nil, false
	}
	t, err := time.Parse(time.RFC3339Nano, string(frame[:sp]))
	if err != nil {
		return 0, nil, false
	}
	return t.UnixNano(), frame[sp+1:], true
}

func (a *frameAssembler) appendPiece(piece []byte) {
	if a.discarding {
		return
	}
	if len(a.buf)+len(piece) > a.maxLen {
		a.buf = nil
		a.discarding = true
		return
	}
	a.buf = append(a.buf, piece...)
}

// push processes one frame and returns the lines it completes.
func (a *frameAssembler) push(frame []byte) []timedLine {
	ts, content, ok := splitDockerTimestamp(frame)
	if !ok {
		a.buf = nil
		a.discarding = false
		return nil
	}
	var out []timedLine
	rest := content
	for {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		a.appendPiece(rest[:i])
		rest = rest[i+1:]
		wasDiscarding := a.discarding
		a.discarding = false
		line := a.buf
		a.buf = nil
		if wasDiscarding {
			continue
		}
		line = trimCR(line)
		if len(line) > 0 {
			out = append(out, timedLine{ts: ts, text: line})
		}
	}
	a.appendPiece(rest)
	return out
}

// rawLines assembles the raw stream of a TTY container into lines (each keeps its '\n').
type rawLines struct {
	maxLen     int
	buf        []byte
	discarding bool
}

func newRawLines(maxLen int) *rawLines {
	return &rawLines{maxLen: maxLen}
}

func (r *rawLines) push(chunk []byte) [][]byte {
	var out [][]byte
	rest := chunk
	for {
		i := bytes.IndexByte(rest, '\n')
		if i < 0 {
			break
		}
		if !r.discarding && len(r.buf)+i < r.maxLen {
			out = append(out, append(append([]byte(nil), r.buf...), rest[:i+1]...))
		}
		r.buf = r.buf[:0]
		r.discarding = false
		rest = rest[i+1:]
	}
	if !r.discarding && len(rest) > 0 {
		if len(r.buf)+len(rest) > r.maxLen {
			r.buf = r.buf[:0]
			r.discarding = true
		} else {
			r.buf = append(r.buf, rest...)
		}
	}
	return out
}
