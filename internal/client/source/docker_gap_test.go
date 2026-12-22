package source

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// fakeReaderSocket listens as the reader process; serve gets each accepted connection.
func fakeReaderSocket(t *testing.T, serve func(net.Conn)) string {
	t.Helper()
	sock := filepath.Join(t.TempDir(), "r.sock")
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go serve(c)
		}
	}()
	return sock
}

// sendLines writes one wire line per message to the daemon. It is called from goroutines, so it returns errors.
func sendLines(c net.Conn, msgs ...string) error {
	for _, m := range msgs {
		b, err := json.Marshal(WireLine{Src: "web", Ctr: "web", Stream: "stdout", Msg: m, TsMs: time.Now().UnixMilli()})
		if err != nil {
			return err
		}
		if err := writeFrame(c, b); err != nil {
			return err
		}
	}
	return nil
}

// TestDockerSessionRefusesReaderOfOtherUser: a reader socket served by another user is not used; the connection
// is closed at once and nothing is read from it.
func TestDockerSessionRefusesReaderOfOtherUser(t *testing.T) {
	closed := make(chan error, 1)
	sock := fakeReaderSocket(t, func(c net.Conn) {
		defer c.Close()
		_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
		var b [1]byte
		_, err := c.Read(b[:])
		closed <- err
	})
	cfg := DockerSourceConfig{Socket: sock, ReaderUID: uint32(os.Getuid()) + 1,
		Sources: map[string]bool{"web": true}, MaxLineAge: time.Hour}
	out := make(chan Line, 1)
	connected, err := dockerSession(context.Background(), cfg, out)
	if err == nil || connected {
		t.Fatalf("reader of another user accepted: connected=%v err=%v", connected, err)
	}
	if got := <-closed; !errors.Is(got, io.EOF) {
		t.Fatalf("connection not closed by the daemon: %v", got)
	}
}

// TestDockerWaitsForReaderThatStartsLater: the daemon retries with a backoff until the reader socket appears, then
// delivers its lines.
func TestDockerWaitsForReaderThatStartsLater(t *testing.T) {
	sock := filepath.Join(t.TempDir(), "late.sock")
	cfg := DockerSourceConfig{Socket: sock, ReaderUID: uint32(os.Getuid()),
		Sources: map[string]bool{"web": true}, MaxLineAge: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Line, 10)
	go RunDocker(ctx, cfg, out)

	time.Sleep(1500 * time.Millisecond) // the first attempts fail
	ln, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = sendLines(c, "hello from the late reader")
	}()
	select {
	case l := <-out:
		if l.Text != "hello from the late reader" {
			t.Fatalf("line = %q", l.Text)
		}
	case <-time.After(8 * time.Second):
		t.Fatal("no line from the reader that started later")
	}
}

// TestDockerLinesAreNotLostWhileTheConsumerIsSlow: the daemon side blocks while the outbox is full; no line is
// dropped and the order is kept.
func TestDockerLinesAreNotLostWhileTheConsumerIsSlow(t *testing.T) {
	const n = 200
	msgs := make([]string, n)
	for i := range msgs {
		msgs[i] = "line " + strings.Repeat("x", i%7) + string(rune('a'+i%26))
	}
	sock := fakeReaderSocket(t, func(c net.Conn) {
		defer c.Close()
		_ = sendLines(c, msgs...)
	})
	cfg := DockerSourceConfig{Socket: sock, ReaderUID: uint32(os.Getuid()),
		Sources: map[string]bool{"web": true}, MaxLineAge: time.Hour}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Line) // unbuffered: the session waits for every line
	go RunDocker(ctx, cfg, out)

	time.Sleep(300 * time.Millisecond)
	for i, want := range msgs {
		select {
		case l := <-out:
			if l.Text != want {
				t.Fatalf("line %d = %q, want %q", i, l.Text, want)
			}
		case <-time.After(5 * time.Second):
			t.Fatalf("line %d missing", i)
		}
	}
}

// TestNoisyContainerIsRateLimited: a container that writes far more than max_lines_per_sec only gets a burst of
// max_lines_per_sec at once and then the rate; the rest is dropped at the reader.
func TestNoisyContainerIsRateLimited(t *testing.T) {
	now := time.Now()
	var stream []byte
	for i := range 300 {
		stream = append(stream, muxFrame(1, dockerTS(now.Add(time.Duration(i)*time.Millisecond))+" noise\n")...)
	}
	done := make(chan struct{})
	t.Cleanup(func() { close(done) })
	dockerSock := startHoldingEngine(t, stream, done)

	readerSock := filepath.Join(t.TempDir(), "reader.sock")
	uid := uint32(os.Getuid())
	cfg := ReaderConfig{DockerSocket: dockerSock, ReaderSocket: readerSock, PeerUID: uid,
		Selectors: []ReaderSelector{{Name: "noisy", Source: "noisy"}}, ScanInterval: 50 * time.Millisecond,
		MaxLinesPerSec: 10}
	startReader(t, cfg)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	out := make(chan Line, 1000)
	go RunDocker(ctx, DockerSourceConfig{Socket: readerSock, ReaderUID: uid,
		Sources: map[string]bool{"noisy": true}, MaxLineAge: time.Hour}, out)

	time.Sleep(1500 * time.Millisecond)
	got := len(out)
	// Burst of 10 at once, then 10 per second: about 25 in 1.5 s.
	if got < 10 || got > 40 {
		t.Fatalf("lines through the rate limit in 1.5 s: %d of 300", got)
	}
}

// startHoldingEngine serves one container whose log stream holds the connection open after the lines, like a
// running container.
func startHoldingEngine(t *testing.T, logs []byte, done <-chan struct{}) string {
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
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path := strings.TrimPrefix(r.URL.Path, dockerAPI)
		switch {
		case path == "/containers/json":
			_ = jsonEncode(w, []dockerContainer{{ID: "noisy", Names: []string{"/noisy"}}})
		case strings.HasSuffix(path, "/json"):
			_ = jsonEncode(w, map[string]any{"Config": map[string]any{"Tty": false}})
		case strings.HasSuffix(path, "/logs"):
			_, _ = w.Write(logs)
			w.(http.Flusher).Flush()
			select {
			case <-done:
			case <-r.Context().Done():
			}
		default:
			http.NotFound(w, r)
		}
	})
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return sock
}
