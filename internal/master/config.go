// Package master is the core of a swarmblock master: it authenticates clients, scores their signals per
// zone, stores block decisions, streams signed lists to clients and runs the jobs that keep them current.
// The admin API lives in internal/master/api and calls the exported administration functions of this package.
package master

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"github.com/BurntSushi/toml"
)

// Duration is a time.Duration that also accepts whole days ("7d") in configuration.
type Duration time.Duration

// UnmarshalText parses a Go duration or a number of days with suffix d.
func (d *Duration) UnmarshalText(text []byte) error {
	s := string(text)
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		if _, err := fmt.Sscanf(n, "%d", &days); err != nil || days < 0 {
			return fmt.Errorf("invalid duration %q", s)
		}
		*d = Duration(time.Duration(days) * 24 * time.Hour)
		return nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return fmt.Errorf("invalid duration %q: %w", s, err)
	}
	*d = Duration(v)
	return nil
}

// Config is master.toml. Unknown keys are refused.
type Config struct {
	MasterID      string   `toml:"master_id"`
	DataDir       string   `toml:"data_dir"`
	ClientListen  string   `toml:"client_listen"`
	EnrollListen  string   `toml:"enroll_listen"`
	MetricsListen string   `toml:"metrics_listen"`
	ServerNames   []string `toml:"server_names"` // names and addresses in the server certificate
	// EnrollPublicEndpoint is host:port of the enrollment listener as clients reach it; it goes into the token.
	// Its host must be one of server_names, because clients check the server certificate against it.
	EnrollPublicEndpoint string   `toml:"enroll_public_endpoint"`
	AdminNetworks        []string `toml:"admin_networks"` // never blocked; wider than /16 or /32 is refused
	PassphraseFile       string   `toml:"passphrase_file"`
	// OperatorID names the operator of this master in peer offers; masters of one operator count as one vote.
	OperatorID string `toml:"operator_id"`
	// PeerListen is the listener of the federation (mutual TLS); empty if the master is only dialled by peers.
	PeerListen string `toml:"peer_listen"`
	// PeerEndpoint is host:port of the peer listener as peers reach it; empty if peers must dial us.
	PeerEndpoint        string   `toml:"peer_endpoint"`
	AdminListen         string   `toml:"admin_listen"`          // empty: no admin API
	AdminAllowedOrigins []string `toml:"admin_allowed_origins"` // origins that may log in and write
	// AdminAllowedNetworks may hold the non-loopback admin_listen address; AdminAllowedSources are the client
	// addresses that may connect (empty: loopback and AdminAllowedNetworks); AdminTrustedProxies are the peers
	// whose X-Forwarded-For counts. Each is a list of CIDR prefixes.
	AdminAllowedNetworks []string `toml:"admin_allowed_networks"`
	AdminAllowedSources  []string `toml:"admin_allowed_sources"`
	AdminTrustedProxies  []string `toml:"admin_trusted_proxies"`
	// AdminCertFile and AdminKeyFile enable HTTPS on admin_listen; without them it is plain HTTP on loopback only.
	AdminCertFile string `toml:"admin_cert_file"`
	AdminKeyFile  string `toml:"admin_key_file"`
	AdminPanelDir string `toml:"admin_panel_dir"` // built web panel served by the admin listener
	// MetricsTokenFile holds the bearer token of /metrics; required when metrics_listen is not on loopback.
	MetricsTokenFile string `toml:"metrics_token_file"`
	// Access is the access master for small setups; off unless [access] enabled = true (access.go).
	Access AccessConfig `toml:"access"`
	// Community is the [community] section; enabled makes this master a community master (community.go).
	Community CommunityConfig `toml:"community"`
	// Postgres is the [postgres] section; with dsn_file the master uses PostgreSQL instead of SQLite (storage.go).
	Postgres PostgresConfig `toml:"postgres"`

	CertValidity    Duration `toml:"cert_validity"`  // client certificates
	ListValidity    Duration `toml:"list_validity"`  // valid_until of lists and control frames
	SignalWindow    Duration `toml:"signal_window"`  // allowed distance of observed_at from now
	DedupWindow     Duration `toml:"dedup_window"`   // repeated signal IDs of one client
	DedupCapacity   int      `toml:"dedup_capacity"` // signal IDs remembered per client; beyond it signals are refused
	MaxAdminWideTTL Duration `toml:"max_admin_wide_ttl"`
	MaxWideBlocks   int      `toml:"max_wide_blocks"`
	LogKeep         uint64   `toml:"log_keep"` // change log entries kept per zone
	// MaxConcurrentHandshakes bounds the TLS handshakes of each listener (client and enrollment).
	MaxConcurrentHandshakes int `toml:"max_concurrent_handshakes"`
	// MaxConnections bounds the open connections of each listener, MaxConnectionsPerIP those of one address (IPv6: /64).
	MaxConnections      int `toml:"max_connections"`
	MaxConnectionsPerIP int `toml:"max_connections_per_ip"`
	// MaxStreamsPerClient: above it the oldest stream of the client ends. MaxStreamsTotal: above it new streams
	// are refused with 429.
	MaxStreamsPerClient int      `toml:"max_streams_per_client"`
	MaxStreamsTotal     int      `toml:"max_streams_total"`
	AuditRetention      Duration `toml:"audit_retention"`

	Limits        Limits               `toml:"limits"`
	KnownServices []KnownServiceConfig `toml:"known_services"`
}

// PostgresConfig is [postgres], the large-mode database.
type PostgresConfig struct {
	// DSNFile holds the connection string, including the password. Its presence selects PostgreSQL.
	DSNFile string `toml:"dsn_file"`
	// CAFile is the CA of the server certificate; needed for a host that is not local.
	CAFile string `toml:"ca_file"`
}

// Enabled reports whether the master uses PostgreSQL.
func (p PostgresConfig) Enabled() bool { return p.DSNFile != "" }

// KnownServiceConfig is one [[known_services]] entry: a list of networks downloaded from its vendor (HTTPS only).
// Scope "global" puts the entries into the allowlist of all zones; "community" only protects locally.
type KnownServiceConfig struct {
	Name  string   `toml:"name"`
	Scope string   `toml:"scope"`
	URLs  []string `toml:"urls"`
}

// Limits are the rate limits per client and per source address.
type Limits struct {
	SignalsPerMinute   int `toml:"signals_per_minute"`
	SignalsBurst       int `toml:"signals_burst"`
	HeartbeatPerMinute int `toml:"heartbeat_per_minute"`
	HeartbeatBurst     int `toml:"heartbeat_burst"`
	StreamPerMinute    int `toml:"stream_per_minute"`
	StreamBurst        int `toml:"stream_burst"`
	RenewPerMinute     int `toml:"renew_per_minute"`
	RenewBurst         int `toml:"renew_burst"`
	EnrollPerMinute    int `toml:"enroll_per_minute"`
	EnrollBurst        int `toml:"enroll_burst"`
}

// DefaultConfig returns the defaults of the reference (ARCHITECTURE.md, config.rs).
func DefaultConfig() Config {
	return Config{
		ClientListen:            "0.0.0.0:7443",
		EnrollListen:            "0.0.0.0:7444",
		ServerNames:             []string{"localhost", "127.0.0.1"},
		EnrollPublicEndpoint:    "localhost:7444",
		MetricsListen:           "127.0.0.1:9464",
		CertValidity:            Duration(7 * 24 * time.Hour),
		ListValidity:            Duration(time.Hour),
		SignalWindow:            Duration(10 * time.Minute),
		DedupWindow:             Duration(time.Hour),
		DedupCapacity:           10_000,
		MaxAdminWideTTL:         Duration(7 * 24 * time.Hour),
		MaxWideBlocks:           100,
		LogKeep:                 100_000,
		MaxConcurrentHandshakes: 256,
		MaxConnections:          maxConnections,
		MaxConnectionsPerIP:     maxConnsPerAddr,
		MaxStreamsPerClient:     2,
		MaxStreamsTotal:         20_000,
		AuditRetention:          Duration(365 * 24 * time.Hour),
		Community:               defaultCommunityConfig(),
		Limits: Limits{
			SignalsPerMinute: 120, SignalsBurst: 30,
			HeartbeatPerMinute: 12, HeartbeatBurst: 4,
			StreamPerMinute: 12, StreamBurst: 4,
			RenewPerMinute: 6, RenewBurst: 3,
			EnrollPerMinute: 6, EnrollBurst: 3,
		},
	}
}

// LoadConfig reads and validates master.toml.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	md, err := toml.DecodeFile(path, &cfg)
	if err != nil {
		return Config{}, fmt.Errorf("read %s: %w", path, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return Config{}, fmt.Errorf("unknown key in %s: %v", path, u[0])
	}
	return cfg, cfg.Validate()
}

// Validate checks the values that do not depend on the environment.
func (c Config) Validate() error {
	if !validID(c.MasterID) {
		return errors.New("master_id must match [a-z0-9-]{1,64}")
	}
	if c.DataDir == "" {
		return errors.New("data_dir is required")
	}
	for _, s := range c.AdminNetworks {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("admin_networks: %w", err)
		}
	}
	for name, list := range map[string][]string{"admin_allowed_networks": c.AdminAllowedNetworks,
		"admin_allowed_sources": c.AdminAllowedSources, "admin_trusted_proxies": c.AdminTrustedProxies} {
		for _, s := range list {
			if _, err := netip.ParsePrefix(s); err != nil {
				return fmt.Errorf("%s: %w", name, err)
			}
		}
	}
	if (c.AdminCertFile == "") != (c.AdminKeyFile == "") {
		return errors.New("admin_cert_file and admin_key_file must be set together")
	}
	if err := validateKnownServices(c.KnownServices); err != nil {
		return err
	}
	if c.Postgres.CAFile != "" && c.Postgres.DSNFile == "" {
		return errors.New("postgres ca_file needs dsn_file")
	}
	if err := c.Community.Validate(); err != nil {
		return fmt.Errorf("community: %w", err)
	}
	if err := c.validateEnrollEndpoint(); err != nil {
		return err
	}
	if c.CertValidity <= 0 || c.ListValidity <= 0 || c.SignalWindow <= 0 || c.DedupWindow <= 0 {
		return errors.New("validity and window durations must be positive")
	}
	if c.DedupCapacity < 1 {
		return errors.New("dedup_capacity must be positive")
	}
	if c.MaxConcurrentHandshakes < 1 || c.MaxConcurrentHandshakes > 65_536 {
		return errors.New("max_concurrent_handshakes must be between 1 and 65536")
	}
	if c.MaxConnections < 1 || c.MaxConnectionsPerIP < 1 || c.MaxConnectionsPerIP > c.MaxConnections {
		return errors.New("max_connections_per_ip must be between 1 and max_connections")
	}
	if c.MaxStreamsPerClient < 1 || c.MaxStreamsTotal < 1 {
		return errors.New("max_streams_per_client and max_streams_total must be positive")
	}
	if c.MaxWideBlocks < 0 {
		return errors.New("max_wide_blocks must not be negative")
	}
	for _, v := range []int{c.Limits.SignalsPerMinute, c.Limits.SignalsBurst, c.Limits.HeartbeatPerMinute,
		c.Limits.HeartbeatBurst, c.Limits.StreamPerMinute, c.Limits.StreamBurst, c.Limits.RenewPerMinute,
		c.Limits.RenewBurst, c.Limits.EnrollPerMinute, c.Limits.EnrollBurst} {
		if v <= 0 {
			return errors.New("rate limits and bursts must be positive")
		}
	}
	return nil
}

// validateEnrollEndpoint checks enroll_public_endpoint: host:port with a non-zero port, and a host that is one of
// the names of the server certificate.
func (c Config) validateEnrollEndpoint() error {
	ep := c.EnrollPublicEndpoint
	host, port, err := net.SplitHostPort(ep)
	if err != nil || host == "" || len(ep) > 255 || !isASCIIGraphic(ep) {
		return errors.New("enroll_public_endpoint must be host:port (max 255 ASCII characters)")
	}
	if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
		return errors.New("enroll_public_endpoint: port must be 1 to 65535")
	}
	if !slices.Contains(c.ServerNames, host) {
		return fmt.Errorf("enroll_public_endpoint host %q must be one of server_names", host)
	}
	return nil
}

func isASCIIGraphic(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] <= ' ' || s[i] >= 0x7f {
			return false
		}
	}
	return true
}

// reservedZones are names that already mean something as a scope or an audit target. No zone may take them.
var reservedZones = []string{globalScope, "master"}

// ValidZoneID reports whether s is a usable zone ID: a valid ID that is not reserved.
func ValidZoneID(s string) bool {
	return validID(s) && !slices.Contains(reservedZones, s)
}

// validID reports whether s is a master, zone or client ID: [a-z0-9-], 1 to 64 characters.
func validID(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
			return false
		}
	}
	return true
}

// Passphrase returns the key store passphrase from the file in PassphraseFile or from the systemd credential
// "keystore_passphrase" (CREDENTIALS_DIRECTORY). It never comes from a command-line argument.
func (c Config) Passphrase() ([]byte, error) {
	path := c.PassphraseFile
	if path == "" {
		dir := os.Getenv("CREDENTIALS_DIRECTORY")
		if dir == "" {
			return nil, errors.New("no passphrase: set passphrase_file or use a systemd credential")
		}
		path = dir + "/keystore_passphrase"
	}
	b, err := fsutil.ReadLimited(path, 4<<10, 0o077) // refuses group or other access
	if err != nil {
		return nil, fmt.Errorf("read passphrase: %w", err)
	}
	return []byte(strings.TrimRight(string(b), "\r\n")), nil
}

// validateKnownServices checks the names, scopes and URLs of the known services. The URLs must be HTTPS with a host.
func validateKnownServices(svcs []KnownServiceConfig) error {
	seen := map[string]bool{}
	for _, s := range svcs {
		if !validID(s.Name) || len(s.Name) > maxKnownName || seen[s.Name] {
			return fmt.Errorf("known_services: name %q must be unique, [a-z0-9-], at most %d characters", s.Name, maxKnownName)
		}
		seen[s.Name] = true
		if s.Scope != globalScope && s.Scope != scopeCommunity {
			return fmt.Errorf("known_services %s: scope must be %q or %q", s.Name, globalScope, scopeCommunity)
		}
		if len(s.URLs) == 0 {
			return fmt.Errorf("known_services %s: at least one url is required", s.Name)
		}
		for _, u := range s.URLs {
			if _, err := splitHTTPS(u); err != nil {
				return fmt.Errorf("known_services %s: %w", s.Name, err)
			}
		}
	}
	return nil
}
