package master

import (
	"net/http"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/store"
)

// An idle stream must stay open longer than every deadline of the listener and of one written line.
func TestIdleStreamStaysOpen(t *testing.T) {
	if testing.Short() {
		t.Skip("waits longer than the write deadline")
	}
	e := newEnv(t)
	c := e.enroll("z1", store.KindClient)
	port := e.listen(e.m.ServeClients)
	cl := e.tlsClient(c, port)
	cl.Timeout = 0
	resp, err := cl.Get("https://localhost:" + port + "/v1/stream?from=0")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatal(resp.Status)
	}
	ended := make(chan error, 1)
	go func() {
		buf := make([]byte, 64<<10)
		for {
			if _, err := resp.Body.Read(buf); err != nil {
				ended <- err
				return
			}
		}
	}()
	start := time.Now()
	select {
	case err := <-ended:
		t.Fatalf("stream ended after %v: %v", time.Since(start), err)
	case <-time.After(writeDeadline + 10*time.Second):
	}
}
