package enforce

import (
	"bufio"
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
)

func TestReadLineLimit(t *testing.T) {
	r := bufio.NewReaderSize(strings.NewReader(strings.Repeat("a", 5000)+"\n"), 64)
	if _, err := ipc.ReadLine(r, 1024); !errors.Is(err, ipc.ErrTooLong) {
		t.Fatalf("long line: %v", err)
	}
	line, err := ipc.ReadLine(bufio.NewReader(strings.NewReader("ok\nnext")), 1024)
	if err != nil || string(line) != "ok" {
		t.Fatalf("short line: %q %v", line, err)
	}
}

func TestSocketAcceptsOwnUIDOnly(t *testing.T) {
	dir := t.TempDir()
	handle := func(_ context.Context, req ipc.Request) ipc.Response {
		return ipc.Response{Outcome: ipc.Applied, Detail: "got " + req.Kind}
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	own := filepath.Join(dir, "run", "own.sock")
	srv, err := ipc.Listen(own, uint32(os.Getuid()), 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv.Serve(ctx, handle) }()
	resp, err := ipc.Call(ctx, own, ipc.Request{Kind: ipc.KindStatus}, 1<<20)
	if err != nil || resp.Outcome != ipc.Applied || resp.Detail != "got status" {
		t.Fatalf("own uid: %+v %v", resp, err)
	}

	other := filepath.Join(dir, "run", "other.sock")
	srv2, err := ipc.Listen(other, uint32(os.Getuid())+1, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = srv2.Serve(ctx, handle) }()
	if _, err := ipc.Call(ctx, other, ipc.Request{Kind: ipc.KindStatus}, 1<<20); err == nil {
		t.Fatal("request of a foreign uid answered")
	}
}

func TestListenRefusesOpenDirectoryAndRegularFile(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	if _, err := ipc.Listen(filepath.Join(dir, "s.sock"), 1, 1024); err == nil {
		t.Fatal("world-writable socket directory accepted")
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	file := filepath.Join(dir, "plain")
	if err := os.WriteFile(file, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := ipc.Listen(file, 1, 1024); err == nil {
		t.Fatal("regular file replaced by a socket")
	}
}
