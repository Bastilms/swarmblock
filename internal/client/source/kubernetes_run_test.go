package source

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// TestKubernetesRunLoopFollowsAndPrunes: a pod that appears after the first scan is read from its beginning, a pod
// that goes away stops being followed, and the offsets of log files that have been gone for a week are deleted.
func TestKubernetesRunLoopFollowsAndPrunes(t *testing.T) {
	if testing.Short() {
		t.Skip("waits for the scan loop")
	}
	base := filepath.Join(t.TempDir(), "pods")
	if err := os.Mkdir(base, 0o700); err != nil {
		t.Fatal(err)
	}
	store := newMemStore()
	now := time.Now()
	stale := "file:" + base + "/default_gone-0_uid2/app/0.log"
	fresh := "file:" + base + "/default_gone-1_uid3/app/0.log"
	store.offsets[stale], store.times[stale] = Offset{Offset: 10}, now.Add(-8*24*time.Hour)
	store.offsets[fresh], store.times[fresh] = Offset{Offset: 10}, now.Add(-time.Hour)

	out := make(chan Line, 10)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		done <- RunKubernetes(ctx, KubernetesConfig{BaseDir: base, MaxFilesPerSelector: 4, MaxLineAge: time.Hour,
			ScanInterval: 50 * time.Millisecond,
			Selectors:    []PodSelector{{Namespace: "default", Pod: "web-*", Container: "app", Source: "web"}}}, store, out)
	}()

	// The pod appears after the first scan.
	time.Sleep(200 * time.Millisecond)
	podDir := filepath.Join(base, "default_web-1_uid1", "app")
	if err := os.MkdirAll(podDir, 0o700); err != nil {
		t.Fatal(err)
	}
	logFile := filepath.Join(podDir, "0.log")
	line := time.Now().UTC().Format(time.RFC3339Nano) + " stdout F Failed password for root from 93.184.216.9 port 22 ssh2\n"
	if err := os.WriteFile(logFile, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-out:
		if l.SourceID != "k8s:web" || l.Text != "Failed password for root from 93.184.216.9 port 22 ssh2" {
			t.Fatalf("line: %+v", l)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("line of the new pod not read")
	}

	// The stale offset is pruned, the recent one stays.
	for end := time.Now().Add(5 * time.Second); time.Now().Before(end); time.Sleep(20 * time.Millisecond) {
		if _, ok, _ := store.LoadOffset(ctx, stale); !ok {
			break
		}
	}
	if _, ok, _ := store.LoadOffset(ctx, stale); ok {
		t.Fatal("offset of a log file gone for a week is kept")
	}
	if _, ok, _ := store.LoadOffset(ctx, fresh); !ok {
		t.Fatal("recent offset of a missing log file is deleted")
	}

	// The pod is removed; another pod that appears later is still followed.
	if err := os.RemoveAll(filepath.Join(base, "default_web-1_uid1")); err != nil {
		t.Fatal(err)
	}
	second := filepath.Join(base, "default_web-2_uid4", "app")
	if err := os.MkdirAll(second, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(second, "0.log"), []byte(time.Now().UTC().Format(time.RFC3339Nano)+" stdout F second pod\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	select {
	case l := <-out:
		if l.Text != "second pod" {
			t.Fatalf("line of the second pod: %+v", l)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("second pod not followed after the first one was removed")
	}
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("run: %v", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("kubernetes source does not stop")
	}
}
