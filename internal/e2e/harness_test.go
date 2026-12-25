// Package e2e runs a real master (listeners, SQLite file, jobs), real client daemons and real enforcer cores behind
// their Unix sockets. Only the firewall backend, the log file and the clock are simulated (the clock is real here).
package e2e

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/client"
	"git.ar21.de/sebleh/swarmblock/internal/enforce"
	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/master"
	"git.ar21.de/sebleh/swarmblock/internal/scoring"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/store"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

var operator = master.Actor{Name: "e2e", Role: store.RoleAdmin}

// maxFrame is the frame limit of the enforcer socket; it matches the client daemon.
const maxFrame = wire.MaxListBytes + 1<<20

// world is one master with its listeners. Its ports stay the same across restarts, so clients reconnect to it.
type world struct {
	t          *testing.T
	dir        string
	cfg        master.Config
	pass       []byte
	clientPort string
	enrollPort string
	m          *master.Master
	stopSrv    context.CancelFunc
	srvDone    sync.WaitGroup
	clients    []*proc
}

// proc is a client daemon with its enforcer core and the firewall it sets.
type proc struct {
	name   string
	id     string
	log    string // the log file the client tails
	fw     *firewall
	cancel context.CancelFunc
	done   chan error
}

// firewall is the simulated firewall backend: the set of blocked networks, as the enforcer makes it.
type firewall struct {
	mu      sync.Mutex
	entries map[netip.Prefix]bool
}

func (f *firewall) Name() string { return "fake" }

func (f *firewall) Sync(_ context.Context, want []enforce.Entry) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries = map[netip.Prefix]bool{}
	for _, e := range want {
		f.entries[e.Net] = true
	}
	return nil
}

func (f *firewall) AddTemporary(_ context.Context, p netip.Prefix, _ time.Duration) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.entries[p] = true
	return nil
}

func (f *firewall) Remove(_ context.Context, p netip.Prefix) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.entries, p)
	return nil
}

func (f *firewall) List(context.Context) ([]enforce.Entry, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []enforce.Entry
	for p := range f.entries {
		out = append(out, enforce.Entry{Net: p})
	}
	return out, nil
}

func (f *firewall) has(p netip.Prefix) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.entries[p]
}

func (f *firewall) snapshot() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []string
	for p := range f.entries {
		out = append(out, p.String())
	}
	return out
}

// listen returns a loopback listener on port (0: any).
func listen(t *testing.T, port string) (net.Listener, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:"+port)
	if err != nil {
		t.Fatal(err)
	}
	return ln, fmt.Sprint(ln.Addr().(*net.TCPAddr).Port)
}

// newWorld creates a master in a new directory with two zones, z1 and z2.
func newWorld(t *testing.T) *world { return newWorldCfg(t, nil) }

func newWorldCfg(t *testing.T, change func(*master.Config)) *world {
	t.Helper()
	dir := t.TempDir()
	pass := []byte("e2e-test-passphrase-0123")
	if err := os.WriteFile(filepath.Join(dir, "pass"), pass, 0o600); err != nil {
		t.Fatal(err)
	}
	ln, enrollPort := listen(t, "0")
	_ = ln.Close()
	cln, clientPort := listen(t, "0")
	_ = cln.Close()
	w := &world{t: t, dir: dir, pass: pass, enrollPort: enrollPort, clientPort: clientPort}
	w.cfg = master.DefaultConfig()
	w.cfg.MasterID = "m1"
	w.cfg.DataDir = filepath.Join(dir, "master")
	w.cfg.PassphraseFile = filepath.Join(dir, "pass")
	w.cfg.ServerNames = []string{"localhost", "127.0.0.1"}
	w.cfg.EnrollPublicEndpoint = "localhost:" + enrollPort
	w.cfg.ClientListen = "127.0.0.1:" + w.clientPort
	w.cfg.EnrollListen = "127.0.0.1:" + enrollPort
	w.cfg.CertValidity = master.Duration(time.Hour)
	if change != nil {
		change(&w.cfg)
	}
	if err := os.Mkdir(w.cfg.DataDir, 0o700); err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	if err := master.Init(ctx, w.cfg, pass); err != nil {
		t.Fatal(err)
	}
	w.start()
	t.Cleanup(w.shutdown)
	for _, z := range []string{"z1", "z2"} {
		pol := scoring.DefaultPolicy()
		if err := w.m.CreateZone(ctx, operator, z, pol); err != nil {
			t.Fatal(err)
		}
	}
	return w
}

// start opens the master and serves its listeners on the fixed ports.
func (w *world) start() {
	w.t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	m, err := master.Open(ctx, w.cfg, w.pass, nil)
	if err != nil {
		cancel()
		w.t.Fatal(err)
	}
	w.m = m
	w.stopSrv = cancel
	cl, el := listenFixed(w.t, w.clientPort), listenFixed(w.t, w.enrollPort)
	w.srvDone.Add(3)
	go func() { defer w.srvDone.Done(); _ = m.ServeClients(ctx, cl) }()
	go func() { defer w.srvDone.Done(); _ = m.ServeEnroll(ctx, el) }()
	go func() { defer w.srvDone.Done(); m.RunJobs(ctx) }()
}

// listenFixed listens on a port that the previous instance of the master just released.
func listenFixed(t *testing.T, port string) net.Listener {
	t.Helper()
	var err error
	for i := 0; i < 50; i++ {
		var ln net.Listener
		if ln, err = net.Listen("tcp", "127.0.0.1:"+port); err == nil {
			return ln
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal(err)
	return nil
}

// stop ends the listeners and the jobs and closes the store; the clients keep their state.
func (w *world) stop() {
	w.stopSrv()
	w.srvDone.Wait()
	_ = w.m.Close()
}

func (w *world) shutdown() {
	for _, c := range w.clients {
		c.cancel()
		<-c.done
	}
	if w.m != nil {
		w.stop()
	}
}

// clientOpts sets how a client reaches the master and whether its enforcer starts in local dry run.
type clientOpts struct {
	localIP  string // source address of the client's connections to the master; "" dials directly
	localDry bool
}

// newClient enrolls a client of zone with a token from the master and starts its daemon. The client is pending
// until approved.
func (w *world) newClient(zone, name string) *proc { return w.newClientWith(zone, name, clientOpts{}) }

// newClientWith is newClient with options.
func (w *world) newClientWith(zone, name string, o clientOpts) *proc {
	w.t.Helper()
	dir := filepath.Join(w.dir, name)
	if err := os.MkdirAll(filepath.Join(dir, "run"), 0o700); err != nil {
		w.t.Fatal(err)
	}
	logPath := filepath.Join(dir, "auth.log")
	if err := os.WriteFile(logPath, nil, 0o600); err != nil {
		w.t.Fatal(err)
	}
	addr := w.clientPort
	if o.localIP != "" {
		addr = forward(w.t, "127.0.0.1:"+w.clientPort, o.localIP)
	}
	cfg, err := client.ParseConfig(fmt.Sprintf(`
state_dir = %q
master_key_file = %q
enforcer_socket = %q
batch_interval_secs = 1

[master]
url = "https://localhost:%s"
addr = "127.0.0.1:%s"
reconnect_min_secs = 1
reconnect_max_secs = 1
heartbeat_interval_secs = 1
renew_remaining_fraction = 0.5

[sources]
files = [%q]
`, filepath.Join(dir, "state"), filepath.Join(dir, "master.pub"), filepath.Join(dir, "run", "enforcer.sock"),
		w.clientPort, addr, logPath))
	if err != nil {
		w.t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	token, err := w.m.CreateEnrollmentToken(ctx, operator, zone, store.KindClient, time.Hour)
	if err != nil {
		cancel()
		w.t.Fatal(err)
	}
	gotZone, id, err := client.Enroll(ctx, cfg, token, func(mk []byte) error {
		return os.WriteFile(cfg.MasterKeyFile, mk, 0o644)
	})
	if err != nil || gotZone != zone {
		cancel()
		w.t.Fatalf("enroll %s: zone %q, %v", name, gotZone, err)
	}
	fw := &firewall{entries: map[netip.Prefix]bool{}}
	ca, kp, err := master.OpenKeys(ctx, w.cfg, w.pass)
	if err != nil {
		cancel()
		w.t.Fatal(err)
	}
	_ = ca
	w.serveEnforcer(ctx, kp.Public(), fw, zone, id, cfg.EnforcerSocket, o.localDry)
	p := &proc{name: name, id: id, log: logPath, fw: fw, cancel: cancel, done: make(chan error, 1)}
	go func() { p.done <- client.Run(ctx, cfg, "") }()
	w.clients = append(w.clients, p)
	return p
}

// serveEnforcer runs the real enforcer core behind its local socket.
func (w *world) serveEnforcer(ctx context.Context, key *sign.PublicKey, fw *firewall, zone, id, socket string, localDry bool) {
	w.t.Helper()
	core := enforce.NewCore(enforce.Config{
		Zone: zone, ClientID: id, LocalDryRun: localDry, DryRunAlarmEvery: time.Hour, MasterSilence: time.Hour,
		MaxSetEntries: 1000, MaxParts: 1000, MaxWideBlocks: 16,
		ImmediateMaxTTL: time.Hour, ImmediateRate: 3, ImmediatePeriod: time.Minute, ImmediateMaxActive: 100,
	}, fw, key, nil)
	srv, err := ipc.Listen(socket, uint32(os.Getuid()), maxFrame)
	if err != nil {
		w.t.Fatal(err)
	}
	var mu sync.Mutex
	go func() {
		_ = srv.Serve(ctx, func(ctx context.Context, req ipc.Request) ipc.Response {
			mu.Lock()
			defer mu.Unlock()
			return core.Handle(ctx, req)
		})
	}()
}

// eventually fails the test unless cond holds within d.
func eventually(t *testing.T, d time.Duration, what string, cond func() bool) {
	t.Helper()
	for end := time.Now().Add(d); !cond(); {
		if time.Now().After(end) {
			t.Fatalf("timeout: %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func prefix(s string) netip.Prefix { return netip.MustParsePrefix(s) }

// describe lists a firewall for failure messages.
func describe(f *firewall) string { return strings.Join(f.snapshot(), " ") }

// newWorldWith is newWorld with a change of the master configuration.
func newWorldWith(t *testing.T, change func(*master.Config)) *world {
	t.Helper()
	return newWorldCfg(t, change)
}

// forward accepts connections on 127.0.0.1 and relays each to target, dialing it from localIP, so that the master
// sees the client at localIP. It returns the port to dial. The listener closes with the test.
func forward(t *testing.T, target, localIP string) string {
	t.Helper()
	ln, port := listen(t, "0")
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go relay(c, target, localIP)
		}
	}()
	return port
}

func relay(c net.Conn, target, localIP string) {
	defer c.Close()
	d := net.Dialer{LocalAddr: &net.TCPAddr{IP: net.ParseIP(localIP)}, Timeout: 5 * time.Second}
	up, err := d.Dial("tcp", target)
	if err != nil {
		return
	}
	defer up.Close()
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(up, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, up); done <- struct{}{} }()
	<-done
}

// setScenarios sets the master's scenario package. ssh-bruteforce counts each line from a log of the list (free
// text). http-exploit is unambiguous: a structured line gives the local immediate block.
func (w *world) setScenarios(logs ...string) {
	w.t.Helper()
	var src []string
	for _, l := range logs {
		src = append(src, fmt.Sprintf("%q", "file:"+l))
	}
	s := fmt.Sprintf(`
[[scenario]]
name = "ssh-bruteforce"
description = "test"
sources = [%[1]s]
patterns = ['^Failed password from (?P<ip>[0-9a-fA-F:.]+)$']
ip_field_trust = "free_text"
requires_tcp_handshake = false
protocol = "ssh"
threshold = 1
window_secs = 600
severity = 5

[[scenario]]
name = "http-exploit"
description = "test"
sources = [%[1]s]
patterns = ['^Exploit (?P<ip>[0-9a-fA-F:.]+)$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
threshold = 1
window_secs = 600
unambiguous = true
severity = 5
`, strings.Join(src, ", "))
	if err := w.m.SetScenarios(context.Background(), operator, []byte(s)); err != nil {
		w.t.Fatal(err)
	}
}

// appendLines writes lines to a client's log file, as a service would.
func appendLines(t *testing.T, path string, lines ...string) {
	t.Helper()
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			t.Fatal(err)
		}
	}
}
