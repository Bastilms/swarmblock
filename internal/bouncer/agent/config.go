// Package agent is the bouncer agent for hosts with a local firewall but no remote API: BSD pf, the Windows
// firewall and, as test target, Linux. Two processes run on the host (ADR-0010): `fetch` (unprivileged) talks to
// the bouncer's agent endpoint, and `apply` (privileged) verifies the master's signed messages itself and sets
// the firewall. Fetch forwards the messages unchanged over a local socket.
package agent

import (
	"errors"
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"

	"github.com/BurntSushi/toml"
)

// Defaults and bounds.
const (
	defIntervalSecs = 30
	defMaxEntries   = 100_000
	defMaxParts     = 1000
	defMaxWide      = 16
	maxConfigBytes  = 1 << 20
)

// Config is agent.toml. Unknown keys are an error; the same file is read by both processes.
type Config struct {
	StateDir      string   `toml:"state_dir"`       // fetch process: identity and pinned CA
	ServiceUser   string   `toml:"service_user"`    // owns state_dir; root enrolls as this user
	ApplyStateDir string   `toml:"apply_state_dir"` // apply process: state file with rollback floor and blocks
	Zone          string   `toml:"zone"`
	BouncerURL    string   `toml:"bouncer_url"` // https://host:port of the agent endpoint (mutual TLS)
	MasterKeyFile string   `toml:"master_public_key_file"`
	IntervalSecs  int      `toml:"interval_secs"`
	DryRun        bool     `toml:"dry_run"`
	Allowlist     []string `toml:"allowlist"`
	NeverBlock    []string `toml:"never_block"`
	SocketPath    string   `toml:"socket_path"`
	PeerUID       int      `toml:"peer_uid"` // the unprivileged user of the fetch process
	MaxEntries    int      `toml:"max_entries"`
	MaxParts      int      `toml:"max_parts"`
	MaxWideBlocks int      `toml:"max_wide_blocks"`
	Backend       Backend  `toml:"backend"`
}

// Backend selects the firewall: "pf" (table in the pf ruleset) or "windows_firewall".
type Backend struct {
	Type       string   `toml:"type"`
	Table      string   `toml:"table"`      // pf table name
	PfctlPath  string   `toml:"pfctl"`      // absolute path of pfctl
	PowerShell string   `toml:"powershell"` // absolute path of powershell.exe
	Directions []string `toml:"directions"` // windows: "inbound", "outbound"
}

// LoadConfig reads and validates the agent configuration.
func LoadConfig(path string) (Config, error) {
	var c Config
	fi, err := os.Stat(path)
	if err != nil {
		return c, fmt.Errorf("configuration: %w", err)
	}
	if fi.Size() > maxConfigBytes {
		return c, errors.New("configuration file too large")
	}
	md, err := toml.DecodeFile(path, &c)
	if err != nil {
		return c, fmt.Errorf("configuration %s: %w", path, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return c, fmt.Errorf("configuration %s: unknown key %s", path, u[0])
	}
	c.applyDefaults()
	return c, c.validate()
}

func (c *Config) applyDefaults() {
	if c.IntervalSecs == 0 {
		c.IntervalSecs = defIntervalSecs
	}
	if c.MaxEntries == 0 {
		c.MaxEntries = defMaxEntries
	}
	if c.MaxParts == 0 {
		c.MaxParts = defMaxParts
	}
	if c.MaxWideBlocks == 0 {
		c.MaxWideBlocks = defMaxWide
	}
}

func (c Config) validate() error {
	var errs []error
	if c.StateDir == "" || c.ApplyStateDir == "" || c.Zone == "" || c.MasterKeyFile == "" || c.SocketPath == "" {
		errs = append(errs, errors.New("state_dir, apply_state_dir, zone, master_public_key_file and socket_path are required"))
	}
	if u, err := url.Parse(c.BouncerURL); err != nil || u.Scheme != "https" || u.Host == "" || u.Port() == "" {
		errs = append(errs, errors.New("bouncer_url must be an https URL with a port"))
	}
	for _, s := range append(append([]string{}, c.Allowlist...), c.NeverBlock...) {
		if _, ok := parseNet(s); !ok {
			errs = append(errs, fmt.Errorf("invalid network %q", s))
		}
	}
	switch c.Backend.Type {
	case "pf":
		if c.Backend.Table == "" || c.Backend.PfctlPath == "" {
			errs = append(errs, errors.New("backend pf needs table and pfctl"))
		}
		if !validPFTable(c.Backend.Table) {
			errs = append(errs, fmt.Errorf("pf table name %q: use 1 to 31 letters, digits or underscores", c.Backend.Table))
		}
		if !filepath.IsAbs(c.Backend.PfctlPath) {
			errs = append(errs, fmt.Errorf("pfctl must be an absolute path, got %q", c.Backend.PfctlPath))
		}
	case "windows_firewall":
		if c.Backend.PowerShell == "" {
			errs = append(errs, errors.New("backend windows_firewall needs powershell"))
		}
		for _, d := range c.Backend.Directions {
			if d != "inbound" && d != "outbound" {
				errs = append(errs, fmt.Errorf("direction %q: use inbound or outbound", d))
			}
		}
	default:
		errs = append(errs, fmt.Errorf("unknown backend type %q", c.Backend.Type))
	}
	if c.IntervalSecs < 1 {
		errs = append(errs, errors.New("interval_secs must be at least 1"))
	}
	return errors.Join(errs...)
}

// validPFTable: pf table names are at most 31 characters of letters, digits and underscores.
func validPFTable(s string) bool {
	if len(s) == 0 || len(s) > 31 {
		return false
	}
	for _, c := range s {
		if !(c == '_' || c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9') {
			return false
		}
	}
	return true
}

func parseNet(s string) (netip.Prefix, bool) {
	if p, err := netip.ParsePrefix(s); err == nil {
		return p, true
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, false
	}
	return netip.PrefixFrom(a, a.BitLen()), true
}
