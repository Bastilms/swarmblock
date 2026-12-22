package agent

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"os/exec"
	"strings"

	"git.ar21.de/sebleh/swarmblock/internal/bouncer"
)

// runner runs a firewall tool with fixed arguments and an empty environment apart from PATH and the C locale.
type runner interface {
	output(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error)
}

// execRunner runs the real tools. The error carries the first part of the tool's stderr.
type execRunner struct{}

func (execRunner) output(ctx context.Context, name string, args []string, stdin []byte) ([]byte, error) {
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Env = []string{"PATH=/usr/bin:/bin:/usr/sbin:/sbin", "LC_ALL=C"}
	cmd.Stdin = bytes.NewReader(stdin)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return nil, fmt.Errorf("%s: %w: %s", name, err, msg)
	}
	return out, nil
}

// newBackend returns the firewall backend of the configuration.
func newBackend(cfg Config) (bouncer.Target, error) {
	switch cfg.Backend.Type {
	case "pf":
		return &pfTable{name: cfg.Backend.Table, pfctl: cfg.Backend.PfctlPath, max: cfg.MaxEntries, run: execRunner{}}, nil
	case "windows_firewall":
		dirs := cfg.Backend.Directions
		if len(dirs) == 0 {
			dirs = []string{"inbound"}
		}
		return &windowsFirewall{powershell: cfg.Backend.PowerShell, dirs: dirs, max: cfg.MaxEntries, run: execRunner{}}, nil
	}
	return nil, fmt.Errorf("unknown backend %q", cfg.Backend.Type)
}

// parseAddresses reads one address or prefix per line, ignoring lines that are not entries.
func parseAddresses(text string) []netip.Prefix {
	var out []netip.Prefix
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if p, ok := bouncer.ParseEntry(fields[0]); ok {
			out = append(out, p)
		}
	}
	return out
}
