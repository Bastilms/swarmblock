package agent

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/session"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
)

// Names of the files of the fetch process (identity) and of the apply process (state).
const (
	identityFile = "agent.json" // id and zone of the enrolled agent; no secret
	stateFile    = "state.json"
	localRefresh = 10 * time.Minute
)

// privSeparated is false where the local channel cannot tell its peer (no peer credentials on Windows). There the
// fetch and apply parts run in one process (RunInProcess); the report says so.
const privSeparated = runtime.GOOS != "windows"

// agentIdentity is what enrollment writes: the agent's name, its zone and the ID of its bouncer. The apply process
// accepts control frames made for the bouncer only.
type agentIdentity struct {
	ID      string `json:"id"`
	Zone    string `json:"zone"`
	Bouncer string `json:"bouncer"`
}

// RunApply is the privileged process: it accepts signed messages from the fetch process over the local socket,
// verifies them with the pinned master key, and sets the firewall to the desired blocks until ctx ends.
func RunApply(ctx context.Context, cfg Config) error {
	if !privSeparated {
		return RunInProcess(ctx, cfg)
	}
	a, id, err := newApplier(ctx, cfg)
	if err != nil {
		return err
	}
	ln, err := listenLocal(cfg.SocketPath)
	if err != nil {
		return err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	a.start(ctx)
	slog.Info("apply process started", "backend", a.backend.Kind(), "agent", id.ID)
	if err := a.serveLocal(ctx, ln, uint32(cfg.PeerUID)); err != nil && ctx.Err() == nil {
		return err
	}
	return nil
}

// serveLocal serves the connections of the fetch process one at a time: the next connection waits until the open one
// has been answered and closed. The fetch process makes its calls one after another.
func (a *applier) serveLocal(ctx context.Context, ln net.Listener, peer uint32) error {
	busy := make(chan struct{}, 1)
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return fmt.Errorf("accept: %w", err)
		}
		select {
		case busy <- struct{}{}:
		case <-ctx.Done():
			_ = conn.Close()
			return nil
		}
		go func() {
			defer func() { <-busy }()
			a.serve(ctx, conn, peer)
		}()
	}
}

// RunInProcess runs the fetch and the apply part in one process, for platforms without peer credentials. The fetch
// part hands its messages to the applier directly, without a socket.
func RunInProcess(ctx context.Context, cfg Config) error {
	a, id, err := newApplier(ctx, cfg)
	if err != nil {
		return err
	}
	a.start(ctx)
	f, err := newFetcher(cfg, a.send)
	if err != nil {
		return err
	}
	slog.Info("agent started in one process: no privilege separation on this platform", "agent", id.ID, "backend", a.backend.Kind())
	return f.loop(ctx, cfg.IntervalSecs)
}

// newApplier reads the identity and the pinned master key, opens the engine and the backend.
func newApplier(ctx context.Context, cfg Config) (*applier, agentIdentity, error) {
	if err := fsutil.EnsurePrivateDir(cfg.ApplyStateDir); err != nil {
		return nil, agentIdentity{}, err
	}
	id, err := readIdentity(cfg.ApplyStateDir)
	if err != nil {
		return nil, id, err
	}
	if id.Zone != cfg.Zone {
		return nil, id, fmt.Errorf("enrolled in zone %q, configuration says %q", id.Zone, cfg.Zone)
	}
	keyBytes, err := fsutil.ReadLimited(cfg.MasterKeyFile, 4096, fsutil.ForbidTrust)
	if err != nil {
		return nil, id, fmt.Errorf("master key: %w", err)
	}
	master, err := sign.ParsePublicKey(keyBytes)
	if err != nil {
		return nil, id, fmt.Errorf("master key: %w", err)
	}
	backend, err := newBackend(cfg)
	if err != nil {
		return nil, id, err
	}
	eng, err := bouncer.NewEngine(bouncer.EngineConfig{Zone: cfg.Zone, BouncerID: id.Bouncer, Master: master,
		LocalDry: cfg.DryRun, MaxParts: cfg.MaxParts, MaxWide: cfg.MaxWideBlocks,
		StateFile: filepath.Join(cfg.ApplyStateDir, stateFile), Base: staticProtection(cfg), MaxEntries: cfg.MaxEntries})
	if err != nil {
		return nil, id, err
	}
	a := &applier{cfg: cfg, eng: eng, backend: backend, kick: make(chan struct{}, 1)}
	a.readGW = func(ctx context.Context) ([]netip.Addr, error) { return readGateways(ctx, execRunner{}) }
	return a, id, nil
}

func readIdentity(dir string) (agentIdentity, error) {
	var id agentIdentity
	b, err := fsutil.ReadLimited(filepath.Join(dir, identityFile), 4096, fsutil.ForbidTrust)
	if err != nil {
		return id, fmt.Errorf("not enrolled: run `agent enroll` first: %w", err)
	}
	if err := json.Unmarshal(b, &id); err != nil || !session.ValidName(id.ID) || !session.ValidName(id.Zone) ||
		!session.ValidName(id.Bouncer) {
		return id, errors.New("agent identity file is corrupt")
	}
	return id, nil
}

// listenLocal binds the local socket of the apply process: the directory must be closed to others (ipc.PrepareSocket).
func listenLocal(path string) (*net.UnixListener, error) {
	if err := ipc.PrepareSocket(path); err != nil {
		return nil, err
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

// applier holds the apply process: the engine, the backend and the local protection.
type applier struct {
	cfg      Config
	eng      *bouncer.Engine
	backend  bouncer.Target
	kick     chan struct{}
	gateways []netip.Addr // last known default gateways
	// emptyReads counts the successive empty reads of the gateways: they drop the set only when confirmed.
	emptyReads int
	readGW     func(context.Context) ([]netip.Addr, error)
}

// emptyConfirmations is how many successive empty gateway reads drop the last known gateways (as the reference).
const emptyConfirmations = 3

// start runs the local protection, the reconcile loop and the refresh of the local addresses until ctx ends.
// The first reconcile runs at once: persisted entries and orphans of the target do not wait for the interval.
func (a *applier) start(ctx context.Context) {
	a.refreshLocal(ctx)
	a.reconcile(ctx)
	go a.localLoop(ctx)
	go a.reconcileLoop(ctx)
}

// serve answers the frames of one connection; only the configured peer UID is accepted.
func (a *applier) serve(ctx context.Context, conn net.Conn, peer uint32) {
	defer conn.Close()
	uc, ok := conn.(*net.UnixConn)
	if !ok {
		return
	}
	uid, err := peerUID(uc)
	if err != nil || uid != peer {
		slog.Warn("local connection refused", "peer_uid", uid, "err", err)
		return
	}
	_ = conn.SetDeadline(time.Now().Add(ioTimeout))
	req, err := readRequest(conn)
	if err != nil {
		slog.Warn("frame not read", "err", err)
		return
	}
	if err := writeFrame(conn, a.handle(req)); err != nil {
		slog.Warn("reply not written", "err", err)
	}
}

// send hands a request of the in-process fetch part to handle; it has the error contract of call.
func (a *applier) send(_ context.Context, req request) (reply, error) {
	rep := a.handle(req)
	if rep.Error != "" {
		return rep, errors.New(rep.Error)
	}
	return rep, nil
}

// handle answers one request: the signed message goes to the engine, the firewall is set after an accepted one.
func (a *applier) handle(req request) reply {
	var rep reply
	switch req.Op {
	case opVersion:
	case opMessage:
		if req.Message == nil {
			rep.Error = "message missing"
			break
		}
		needSnap, err := a.eng.Handle(*req.Message, time.Now(), time.Now())
		if err != nil {
			rep.Error = err.Error()
			slog.Warn("signed message refused", "err", err)
		}
		rep.NeedSnapshot = needSnap
		if err == nil {
			select {
			case a.kick <- struct{}{}:
			default:
			}
		}
	default:
		rep.Error = "unknown operation"
	}
	rep.Version = a.eng.Version()
	if req.Op == opVersion && !a.eng.ListAccepted(time.Now()) {
		rep.Version = 0 // only restored blocks: the fetch process asks for a snapshot
	}
	return rep
}

// reconcileLoop sets the firewall after every accepted message and at the configured interval.
func (a *applier) reconcileLoop(ctx context.Context) {
	t := time.NewTicker(time.Duration(a.cfg.IntervalSecs) * time.Second)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-a.kick:
		}
		a.reconcile(ctx)
	}
}

func (a *applier) reconcile(ctx context.Context) {
	now := time.Now()
	d := a.eng.DesiredBlocks(now)
	dry := a.eng.DryStatus(now, false) // no master link here: an expired control frame raises the alarm
	if err := a.eng.Persist(now); err != nil {
		slog.Error("cannot persist the apply state", "err", err)
	}
	// Without any known list the target is set to nothing: its own entries are orphans then.
	want, evicted := bouncer.Wanted(a.backend, d.Blocks)
	if evicted > 0 {
		slog.Error("ALARM: firewall table limit reached, lowest-score entries evicted", "evicted", evicted)
	}
	rep, err := bouncer.Reconcile(ctx, a.backend, want, dry.Active)
	if err != nil {
		slog.Warn("firewall sync failed", "err", err)
		return
	}
	if rep.Added+rep.Removed > 0 {
		slog.Info("firewall updated", "added", rep.Added, "removed", rep.Removed, "now", rep.Total)
	}
}

// localLoop refreshes the never-block addresses that the host derives (ADR-0016).
func (a *applier) localLoop(ctx context.Context) {
	t := time.NewTicker(localRefresh)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			a.refreshLocal(ctx)
		}
	}
}

// refreshLocal sets the never-block addresses: the host's own, and the default gateways. A failed read keeps the
// last known gateways, and so do empty reads until emptyConfirmations of them have come in a row.
func (a *applier) refreshLocal(ctx context.Context) {
	gws, err := a.readGW(ctx)
	switch {
	case err != nil:
		slog.Warn("default gateway not read; keeping the last known one", "err", err)
	case len(gws) == 0 && len(a.gateways) > 0:
		a.emptyReads++
		if a.emptyReads >= emptyConfirmations {
			slog.Warn("no default gateway for several reads; dropping the last known one")
			a.gateways, a.emptyReads = nil, 0
		}
	default:
		a.gateways, a.emptyReads = gws, 0
	}
	nets := localProtection(ctx, a.cfg.BouncerURL, resolvConf)
	for _, g := range a.gateways {
		nets = append(nets, netip.PrefixFrom(g, g.BitLen()))
	}
	a.eng.SetResolved(nets)
}
