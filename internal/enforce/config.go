package enforce

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"strconv"
	"strings"

	"github.com/BurntSushi/toml"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/sign"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// EnforcerConfig is enforcer.toml. Unknown keys are refused. Defaults are set before decoding.
type EnforcerConfig struct {
	ZoneID              string           `toml:"zone_id"`
	ClientID            string           `toml:"client_id"`
	MasterPublicKeyFile string           `toml:"master_public_key_file"`
	MasterEndpoints     []string         `toml:"master_endpoints"`
	Allowlist           []string         `toml:"allowlist"`
	Backend             string           `toml:"backend"`
	DryRun              bool             `toml:"dry_run"`
	DryRunMaxSecs       int64            `toml:"dry_run_max_secs"`
	DryRunAlarmSecs     int64            `toml:"dry_run_alarm_interval_secs"`
	MasterSilenceSecs   int64            `toml:"master_silence_secs"`
	TickSecs            int64            `toml:"tick_secs"`
	ProtectRefreshSecs  int64            `toml:"protect_refresh_secs"`
	StateDir            string           `toml:"state_dir"`
	IPC                 IPCSection       `toml:"ipc"`
	Limits              LimitsSection    `toml:"limits"`
	Immediate           ImmediateSection `toml:"immediate"`
	Binaries            BinariesSection  `toml:"binaries"`
}

// IPCSection configures the local socket to the daemon.
type IPCSection struct {
	SocketPath    string  `toml:"socket_path"`
	PeerUID       *uint32 `toml:"peer_uid"`
	MaxFrameBytes int     `toml:"max_frame_bytes"`
}

// LimitsSection bounds the block set.
type LimitsSection struct {
	MaxSetEntries int `toml:"max_set_entries"`
	MaxParts      int `toml:"max_parts"`
	MaxWideBlocks int `toml:"max_wide_blocks"`
}

// ImmediateSection bounds the local immediate blocks.
type ImmediateSection struct {
	MaxTTLSecs    int64 `toml:"max_ttl_secs"`
	RateLimit     int   `toml:"rate_limit"`
	RatePeriodSec int64 `toml:"rate_period_secs"`
	MaxActive     int   `toml:"max_active"`
}

// BinariesSection holds the absolute paths of the programs; there is no PATH lookup.
type BinariesSection struct {
	NFT       string `toml:"nft"`
	IPSet     string `toml:"ipset"`
	IPTables  string `toml:"iptables"`
	IP6Tables string `toml:"ip6tables"`
	UFW       string `toml:"ufw"`
}

// ufwMaxSet is the set limit of the ufw backend.
const ufwMaxSet = ufwMaxEntries

func defaultEnforcerConfig() EnforcerConfig {
	return EnforcerConfig{
		Backend:            "nftables",
		DryRunAlarmSecs:    300,
		MasterSilenceSecs:  300,
		TickSecs:           5,
		ProtectRefreshSecs: 60,
		StateDir:           "/var/lib/swarmblock-enforcer",
		IPC: IPCSection{
			SocketPath:    "/run/swarmblock/enforcer.sock",
			MaxFrameBytes: wire.MaxListBytes + 1<<20,
		},
		Limits:    LimitsSection{MaxSetEntries: 100_000, MaxParts: 4096, MaxWideBlocks: 16},
		Immediate: ImmediateSection{MaxTTLSecs: 3600, RateLimit: 20, RatePeriodSec: 60, MaxActive: 1000},
		Binaries: BinariesSection{
			NFT: "/usr/sbin/nft", IPSet: "/usr/sbin/ipset", IPTables: "/usr/sbin/iptables",
			IP6Tables: "/usr/sbin/ip6tables", UFW: "/usr/sbin/ufw",
		},
	}
}

// LoadEnforcerConfig reads and checks the file: no symlink, owned by root or the enforcer user, and not writable
// by group or others.
func LoadEnforcerConfig(path string) (EnforcerConfig, error) {
	data, err := fsutil.ReadLimited(path, 64<<10, fsutil.ForbidTrust)
	if err != nil {
		return EnforcerConfig{}, err
	}
	return ParseEnforcerConfig(string(data))
}

// ParseEnforcerConfig decodes and validates TOML text.
func ParseEnforcerConfig(text string) (EnforcerConfig, error) {
	cfg := defaultEnforcerConfig()
	md, err := toml.Decode(text, &cfg)
	if err != nil {
		return EnforcerConfig{}, fmt.Errorf("enforcer config: %w", err)
	}
	if keys := md.Undecoded(); len(keys) > 0 {
		return EnforcerConfig{}, fmt.Errorf("enforcer config: unknown key %v", keys[0])
	}
	if err := cfg.validate(); err != nil {
		return EnforcerConfig{}, fmt.Errorf("enforcer config: %w", err)
	}
	return cfg, nil
}

func (c EnforcerConfig) validate() error {
	switch {
	case c.ZoneID == "" || c.ClientID == "":
		return errors.New("zone_id and client_id are required")
	case c.TickSecs <= 0 || c.ProtectRefreshSecs <= 0:
		return errors.New("tick_secs and protect_refresh_secs must be > 0")
	case c.Limits.MaxSetEntries <= 0:
		return errors.New("limits.max_set_entries must be > 0")
	case c.IPC.PeerUID == nil:
		return errors.New("ipc.peer_uid is required")
	case c.IPC.MaxFrameBytes < 1024:
		return errors.New("ipc.max_frame_bytes too small")
	case c.Immediate.MaxTTLSecs <= 0 || c.Immediate.RatePeriodSec <= 0:
		return errors.New("immediate.max_ttl_secs and rate_period_secs must be > 0")
	}
	switch c.Backend {
	case "nftables", "iptables":
	case "ufw":
		if c.Limits.MaxSetEntries > ufwMaxSet {
			return fmt.Errorf("the ufw backend supports at most %d entries: set limits.max_set_entries accordingly", ufwMaxSet)
		}
	default:
		return fmt.Errorf("backend %q unknown (nftables, iptables or ufw)", c.Backend)
	}
	for name, p := range map[string]string{"nft": c.Binaries.NFT, "ipset": c.Binaries.IPSet,
		"iptables": c.Binaries.IPTables, "ip6tables": c.Binaries.IP6Tables, "ufw": c.Binaries.UFW} {
		if !strings.HasPrefix(p, "/") {
			return fmt.Errorf("binaries.%s must be an absolute path (got %q)", name, p)
		}
	}
	if _, err := c.masterAddrs(); err != nil {
		return err
	}
	if len(c.MasterEndpoints) == 0 {
		return errors.New("master_endpoints must list at least one master address: they form the never-block set, " +
			"and without it the enforcer could block the master and lock this host out")
	}
	_, err := c.allowlist()
	return err
}

func (c EnforcerConfig) masterAddrs() ([]netip.Addr, error) {
	return ParseMasterEndpoints(c.MasterEndpoints)
}

func (c EnforcerConfig) allowlist() ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(c.Allowlist))
	for _, s := range c.Allowlist {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("invalid allowlist entry %q", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// LoadMasterKey reads the pinned master key, a file owned by root or the enforcer user, not writable by others.
func (c EnforcerConfig) LoadMasterKey() (*sign.PublicKey, error) {
	data, err := fsutil.ReadLimited(c.MasterPublicKeyFile, 4096, fsutil.ForbidTrust)
	if err != nil {
		return nil, err
	}
	pk, err := sign.ParsePublicKey(data)
	if err != nil {
		return nil, fmt.Errorf("invalid master key: %w", err)
	}
	return pk, nil
}

// hasNetAdmin reports whether CAP_NET_ADMIN is in the effective set of this process.
func hasNetAdmin() (bool, error) {
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return false, err
	}
	for _, line := range strings.Split(string(status), "\n") {
		if v, ok := strings.CutPrefix(line, "CapEff:"); ok {
			caps, err := strconv.ParseUint(strings.TrimSpace(v), 16, 64)
			if err != nil {
				return false, err
			}
			const capNetAdmin = 12
			return caps&(1<<capNetAdmin) != 0, nil
		}
	}
	return false, errors.New("no CapEff in /proc/self/status")
}
