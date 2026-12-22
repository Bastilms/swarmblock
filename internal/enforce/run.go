package enforce

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/enforce/ipc"
	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
)

// StateFile is the name of the state file in the state directory.
const StateFile = "blocklist-state.json"

// Run is the enforcer process: it serves the local socket and ticks until ctx ends. Existing blocks stay in the
// firewall after it stops; they expire by their own TTL.
func Run(ctx context.Context, configPath string) error {
	cfg, err := LoadEnforcerConfig(configPath)
	if err != nil {
		return err
	}
	ok, err := hasNetAdmin()
	if err != nil {
		return fmt.Errorf("cannot read privileges: %w", err)
	}
	if !ok {
		return errors.New("the enforcer needs CAP_NET_ADMIN (run it as a dedicated user with AmbientCapabilities=CAP_NET_ADMIN)")
	}
	key, err := cfg.LoadMasterKey()
	if err != nil {
		return err
	}
	masters, err := cfg.masterAddrs()
	if err != nil {
		return err
	}
	allow, err := cfg.allowlist()
	if err != nil {
		return err
	}
	if err := fsutil.EnsurePrivateDir(cfg.StateDir); err != nil {
		return err
	}
	core := NewCore(coreConfig(cfg, allow, masters), newBackend(cfg), key, Derive(SystemSources(masters)))
	if err := core.LoadState(); err != nil {
		return err
	}
	srv, err := ipc.Listen(cfg.IPC.SocketPath, *cfg.IPC.PeerUID, cfg.IPC.MaxFrameBytes)
	if err != nil {
		return err
	}
	defer os.Remove(cfg.IPC.SocketPath)

	var mu sync.Mutex
	handle := func(ctx context.Context, req ipc.Request) ipc.Response {
		mu.Lock()
		defer mu.Unlock()
		resp := core.Handle(ctx, req)
		if resp.Status != nil {
			resp.Status.Counters["peers_rejected"] = int64(srv.Rejected())
		}
		return resp
	}
	go tick(ctx, &mu, core, cfg, masters)

	slog.Info("enforcer started", "backend", cfg.Backend, "socket", cfg.IPC.SocketPath)
	err = srv.Serve(ctx, handle)
	slog.Info("enforcer stopped; existing blocks stay until their TTL expires")
	return err
}

// tick reconciles every tick and re-derives the never-block set every refresh interval.
func tick(ctx context.Context, mu *sync.Mutex, core *Core, cfg EnforcerConfig, masters []netip.Addr) {
	t := time.NewTicker(timeSecs(cfg.TickSecs))
	defer t.Stop()
	refresh := timeSecs(cfg.ProtectRefreshSecs)
	last := time.Now()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		mu.Lock()
		if time.Since(last) >= refresh {
			last = time.Now()
			core.SetDerived(ctx, Derive(SystemSources(masters)))
		}
		core.Tick(ctx)
		mu.Unlock()
	}
}

func coreConfig(cfg EnforcerConfig, allow []netip.Prefix, masters []netip.Addr) Config {
	return Config{
		Zone:               cfg.ZoneID,
		ClientID:           cfg.ClientID,
		Allowlist:          allow,
		Masters:            masters,
		LocalDryRun:        cfg.DryRun,
		DryRunMax:          timeSecs(cfg.DryRunMaxSecs),
		DryRunAlarmEvery:   timeSecs(cfg.DryRunAlarmSecs),
		MasterSilence:      timeSecs(cfg.MasterSilenceSecs),
		MaxSetEntries:      cfg.Limits.MaxSetEntries,
		MaxParts:           cfg.Limits.MaxParts,
		MaxWideBlocks:      cfg.Limits.MaxWideBlocks,
		ImmediateMaxTTL:    timeSecs(cfg.Immediate.MaxTTLSecs),
		ImmediateRate:      cfg.Immediate.RateLimit,
		ImmediatePeriod:    timeSecs(cfg.Immediate.RatePeriodSec),
		ImmediateMaxActive: cfg.Immediate.MaxActive,
		StateFile:          filepath.Join(cfg.StateDir, StateFile),
	}
}

func newBackend(cfg EnforcerConfig) Backend {
	switch cfg.Backend {
	case "iptables":
		return NewIPSet(cfg.Binaries.IPSet, cfg.Binaries.IPTables, cfg.Binaries.IP6Tables,
			uint32(cfg.Limits.MaxSetEntries), SystemExec)
	case "ufw":
		slog.Warn("the ufw backend is experimental (no TTL, no Docker forward path)")
		return NewUFW(cfg.Binaries.UFW, SystemExec)
	default:
		return NewNFT(cfg.Binaries.NFT, SystemExec)
	}
}

// timeSecs converts a configured number of seconds.
func timeSecs(s int64) time.Duration {
	return time.Duration(s) * time.Second
}
