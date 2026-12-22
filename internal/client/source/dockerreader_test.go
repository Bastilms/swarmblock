package source

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeEngine serves the Docker Engine endpoints the reader uses, on a Unix socket. Its logs are the same on
// every request, as after a restart of a container with the same ID.
type fakeEngine struct {
	mu        sync.Mutex
	logs      map[string][]byte // container ID -> log stream
	tty       map[string]bool
	logCalls  atomic.Int64
	listedIDs []string
}

func (e *fakeEngine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.mu.Lock()
	defer e.mu.Unlock()
	path := strings.TrimPrefix(r.URL.Path, dockerAPI)
	switch {
	case path == "/containers/json":
		var list []dockerContainer
		for _, id := range e.listedIDs {
			list = append(list, dockerContainer{ID: id, Names: []string{"/" + id}})
		}
		_ = jsonEncode(w, list)
	case strings.HasSuffix(path, "/json"):
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/json")
		_ = jsonEncode(w, map[string]any{"Config": map[string]any{"Tty": e.tty[id]}})
	case strings.HasSuffix(path, "/logs"):
		e.logCalls.Add(1)
		id := strings.TrimSuffix(strings.TrimPrefix(path, "/containers/"), "/logs")
		_, _ = w.Write(e.logs[id])
	default:
		http.NotFound(w, r)
	}
}

func jsonEncode(w io.Writer, v any) error {
	return json.NewEncoder(w).Encode(v)
}

// muxFrame is one frame of Docker's multiplexed log stream: stream type, 3 zero bytes, big-endian size.
func muxFrame(stream byte, payload string) []byte {
	hdr := make([]byte, 8)
	hdr[0] = stream
	binary.BigEndian.PutUint32(hdr[4:], uint32(len(payload)))
	return append(hdr, payload...)
}

// dockerTS is a Docker timestamp prefix (RFC 3339, nanoseconds) of t.
func dockerTS(t time.Time) string {
	return t.UTC().Format(time.RFC3339Nano)
}

// startEngine serves the fake Engine on a new Unix socket and returns the socket path.
func startEngine(t *testing.T, e *fakeEngine) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "d")
	if err := os.Mkdir(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	sock := filepath.Join(dir, "docker.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: e}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}

// TestDockerStreamsEndToEnd: a multiplexed container and a TTY container reach the daemon with source, container,
// stream and timestamp. A restarted container with the same ID does not send its last line again.
func TestDockerStreamsEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the reader scan and the daemon connection")
	}
	now := time.Now()
	mux := append(muxFrame(1, dockerTS(now)+" Failed password for root from 93.184.216.9 port 22 ssh2\n"),
		muxFrame(2, dockerTS(now.Add(time.Millisecond))+" warning on stderr\n")...)
	tty := []byte(dockerTS(now) + " first tty line\r\n" + dockerTS(now.Add(time.Millisecond)) + " second tty line\n")
	eng := &fakeEngine{logs: map[string][]byte{"web": mux, "term": tty}, tty: map[string]bool{"term": true},
		listedIDs: []string{"web", "term"}}
	dockerSock := startEngine(t, eng)

	dir := t.TempDir()
	readerSock := filepath.Join(dir, "reader.sock")
	uid := uint32(os.Getuid())
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() {
		_ = RunDockerReader(ctx, ReaderConfig{DockerSocket: dockerSock, ReaderSocket: readerSock, PeerUID: uid,
			Selectors:      []ReaderSelector{{Name: "web", Source: "web"}, {Name: "term", Source: "term"}},
			ScanInterval:   50 * time.Millisecond,
			MaxLinesPerSec: 1000})
	}()
	out := make(chan Line, 100)
	go RunDocker(ctx, DockerSourceConfig{Socket: readerSock, ReaderUID: uid,
		Sources: map[string]bool{"web": true, "term": true}, MaxLineAge: time.Hour}, out)

	got := map[string]Line{}
	counts := map[string]int{}
	deadline := time.After(10 * time.Second)
	for len(counts) < 4 || eng.logCalls.Load() < 3 {
		select {
		case l := <-out:
			counts[l.Text]++
			got[l.Text] = l
		case <-deadline:
			t.Fatalf("lines received: %v (log requests: %d)", counts, eng.logCalls.Load())
		}
	}
	// Let the followers restart once more and check that no line is sent twice.
	time.Sleep(300 * time.Millisecond)
	for drained := false; !drained; {
		select {
		case l := <-out:
			counts[l.Text]++
		default:
			drained = true
		}
	}
	for text, n := range counts {
		if n != 1 {
			t.Errorf("%q sent %d times", text, n)
		}
	}
	want := map[string]struct{ source, container, stream string }{
		"Failed password for root from 93.184.216.9 port 22 ssh2": {"docker:web", "web", "stdout"},
		"warning on stderr": {"docker:web", "web", "stderr"},
		"first tty line":    {"docker:term", "term", "stdout"},
		"second tty line":   {"docker:term", "term", "stdout"},
	}
	for text, w := range want {
		l, ok := got[text]
		if !ok {
			t.Errorf("%q not received", text)
			continue
		}
		if l.SourceID != w.source || l.Fields["container"] != w.container || l.Fields["stream"] != w.stream || l.Trust != Container {
			t.Errorf("%q: source %q fields %v trust %v", text, l.SourceID, l.Fields, l.Trust)
		}
	}
}

// startReader runs the reader with cfg on its own socket until the test ends.
func startReader(t *testing.T, cfg ReaderConfig) {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	go func() { _ = RunDockerReader(ctx, cfg) }()
	waitSocket(t, cfg.ReaderSocket)
}

// TestReaderRefusesOtherUsers: a peer of another user is closed at once.
func TestReaderRefusesOtherUsers(t *testing.T) {
	eng := &fakeEngine{logs: map[string][]byte{}, tty: map[string]bool{}}
	cfg := ReaderConfig{DockerSocket: startEngine(t, eng), ReaderSocket: filepath.Join(t.TempDir(), "r.sock"),
		PeerUID: uint32(os.Getuid()) + 1, Selectors: []ReaderSelector{{Name: "web", Source: "web"}},
		ScanInterval: time.Hour, MaxLinesPerSec: 10}
	startReader(t, cfg)
	if err := readUntilClosed(t, cfg.ReaderSocket); !errors.Is(err, io.EOF) {
		t.Fatalf("other user: read returned %v, want the connection closed", err)
	}
}

// TestReaderServesOneDaemon: the daemon's user is served; a second connection is closed while the first is served.
func TestReaderServesOneDaemon(t *testing.T) {
	eng := &fakeEngine{logs: map[string][]byte{}, tty: map[string]bool{}}
	cfg := ReaderConfig{DockerSocket: startEngine(t, eng), ReaderSocket: filepath.Join(t.TempDir(), "r.sock"),
		PeerUID: uint32(os.Getuid()), Selectors: []ReaderSelector{{Name: "web", Source: "web"}},
		ScanInterval: time.Hour, MaxLinesPerSec: 10}
	startReader(t, cfg)
	first := dialOnly(t, cfg.ReaderSocket)
	defer first.Close()
	time.Sleep(100 * time.Millisecond) // the first connection holds the only slot
	if err := readUntilClosed(t, cfg.ReaderSocket); !errors.Is(err, io.EOF) {
		t.Fatalf("second daemon connection: read returned %v, want the connection closed", err)
	}
}

// waitSocket waits until the reader has created its socket.
func waitSocket(t *testing.T, path string) {
	t.Helper()
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(10 * time.Millisecond) {
		if _, err := os.Stat(path); err == nil {
			return
		}
	}
	t.Fatalf("reader socket %s not created", path)
}

func dialOnly(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// readUntilClosed connects and returns the error of the first read; the daemon sends nothing.
func readUntilClosed(t *testing.T, path string) error {
	t.Helper()
	c := dialOnly(t, path)
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	var b [1]byte
	_, err := c.Read(b[:])
	return err
}
