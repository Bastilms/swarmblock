package bouncer

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"slices"

	"github.com/BurntSushi/toml"
)

// Defaults of the configuration (the reference values).
const (
	defSyncSecs      = 30
	defMaxParts      = 1000
	defMaxWideBlocks = 4
	defReconnectMin  = 1
	defReconnectMax  = 60
	defHeartbeatSecs = 15
	defRenewFraction = 1.0 / 3.0
	defCFMax         = 10_000
	defAWSMax        = 10_000
	defOPNMax        = 50_000
	defAgentCertSecs = 7 * 86_400
	defServiceUser   = "swarmblock-bouncer"
	defRatePerMin    = 60
	defConnsPerIP    = 16
	maxConfigBytes   = 1 << 20
	targetCloudflare = "cloudflare"
	targetAWSWAF     = "aws_waf"
	targetOPNsense   = "opnsense"
)

// Config is the configuration of the remote bouncer (bouncer.toml). Unknown keys are an error.
type Config struct {
	StateDir         string       `toml:"state_dir"`
	ServiceUser      string       `toml:"service_user"` // owns state_dir; root enrolls as this user
	DryRun           bool         `toml:"dry_run"`
	Allowlist        []string     `toml:"allowlist"`
	NeverBlock       []string     `toml:"never_block"`
	SyncIntervalSecs int          `toml:"sync_interval_secs"`
	MaxParts         int          `toml:"max_parts"`
	MaxWideBlocks    int          `toml:"max_wide_blocks"`
	Master           MasterConfig `toml:"master"`
	Targets          []TargetCfg  `toml:"targets"`
	Pull             *PullConfig  `toml:"pull"`
	AgentPull        *AgentConfig `toml:"agent_pull"`
	Metrics          *MetricsCfg  `toml:"metrics"`
}

// MasterConfig is where the bouncer's master is reached.
type MasterConfig struct {
	URL                string  `toml:"url"`  // https://host[:port]; the host is the TLS server name
	Addr               string  `toml:"addr"` // host:port that is dialled
	ReconnectMinSecs   int     `toml:"reconnect_min_secs"`
	ReconnectMaxSecs   int     `toml:"reconnect_max_secs"`
	HeartbeatSecs      int     `toml:"heartbeat_interval_secs"`
	RenewRemainingFrac float64 `toml:"renew_remaining_fraction"`
}

// TargetCfg is one [[targets]] entry. The keys that apply depend on type; a key of another type is ignored.
type TargetCfg struct {
	Type            string    `toml:"type"`
	Name            string    `toml:"name"`
	MaxEntries      int       `toml:"max_entries"`
	AccountID       string    `toml:"account_id"`
	ListID          string    `toml:"list_id"`
	APITokenFile    string    `toml:"api_token_file"`
	Region          string    `toml:"region"`
	Scope           string    `toml:"scope"`
	IPSetV4         *IPSetCfg `toml:"ipset_v4"`
	IPSetV6         *IPSetCfg `toml:"ipset_v6"`
	CredentialsFile string    `toml:"credentials_file"`
	Endpoint        string    `toml:"endpoint"`
	TakeOwnership   bool      `toml:"take_ownership"`
	BaseURL         string    `toml:"base_url"`
	Alias           string    `toml:"alias"`
	APICredentials  string    `toml:"api_credentials_file"`
	CAFile          string    `toml:"ca_file"`
}

// IPSetCfg names an AWS WAF IP set.
type IPSetCfg struct {
	Name string `toml:"name"`
	ID   string `toml:"id"`
}

// PullConfig is the HTTPS pull endpoint for consumers with bearer tokens. Its certificate is an ordinary PEM
// certificate and its key exchange X25519MLKEM768 only: the one exception to the ML-DSA-65 rule for own paths
// (pki.PullServerConfig), because consumers are foreign programs.
type PullConfig struct {
	Listen      string   `toml:"listen"`
	CertFile    string   `toml:"cert_file"`
	KeyFile     string   `toml:"key_file"`
	AllowedNets []string `toml:"allowed_networks"`
	RatePerMin  int      `toml:"rate_limit_per_min"`
	ConnsPerIP  int      `toml:"max_connections_per_ip"`
}

// AgentConfig is the mutual TLS endpoint for bouncer agents.
type AgentConfig struct {
	Listen       string   `toml:"listen"`        // mutual TLS: snapshot, deltas, renewal
	EnrollListen string   `toml:"enroll_listen"` // TLS without client certificate: enrollment only
	CAPassphrase string   `toml:"ca_passphrase_file"`
	ServerNames  []string `toml:"server_names"`
	Endpoint     string   `toml:"endpoint"` // host:port written into enrollment tokens
	CertValidity int      `toml:"cert_validity_secs"`
	AllowedNets  []string `toml:"allowed_networks"`
	RatePerMin   int      `toml:"rate_limit_per_min"`
	ConnsPerIP   int      `toml:"max_connections_per_ip"`
}

// MetricsCfg is the loopback metrics endpoint.
type MetricsCfg struct {
	Listen string `toml:"listen"`
}

// LoadConfig reads and validates a configuration file.
func LoadConfig(path string) (Config, error) {
	var c Config
	data, err := readFileLimited(path, maxConfigBytes)
	if err != nil {
		return c, err
	}
	md, err := toml.Decode(string(data), &c)
	if err != nil {
		return c, fmt.Errorf("configuration %s: %w", path, err)
	}
	if u := md.Undecoded(); len(u) > 0 {
		return c, fmt.Errorf("configuration %s: unknown key %s", path, u[0])
	}
	c.applyDefaults()
	return c, c.validate()
}

func readFileLimited(path string, max int64) ([]byte, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("configuration: %w", err)
	}
	if fi.Size() > max {
		return nil, errors.New("configuration file too large")
	}
	return os.ReadFile(path)
}

func (c *Config) applyDefaults() {
	if c.ServiceUser == "" {
		c.ServiceUser = defServiceUser
	}
	if c.SyncIntervalSecs == 0 {
		c.SyncIntervalSecs = defSyncSecs
	}
	if c.MaxParts == 0 {
		c.MaxParts = defMaxParts
	}
	if c.MaxWideBlocks == 0 {
		c.MaxWideBlocks = defMaxWideBlocks
	}
	m := &c.Master
	if m.ReconnectMinSecs == 0 {
		m.ReconnectMinSecs = defReconnectMin
	}
	if m.ReconnectMaxSecs == 0 {
		m.ReconnectMaxSecs = defReconnectMax
	}
	if m.HeartbeatSecs == 0 {
		m.HeartbeatSecs = defHeartbeatSecs
	}
	if m.RenewRemainingFrac == 0 {
		m.RenewRemainingFrac = defRenewFraction
	}
	for i := range c.Targets {
		t := &c.Targets[i]
		if t.MaxEntries == 0 {
			t.MaxEntries = map[string]int{targetCloudflare: defCFMax, targetAWSWAF: defAWSMax, targetOPNsense: defOPNMax}[t.Type]
		}
		if t.Type == targetAWSWAF && t.Scope == "" {
			t.Scope = "REGIONAL"
		}
	}
	if p := c.Pull; p != nil {
		if p.RatePerMin == 0 {
			p.RatePerMin = defRatePerMin
		}
		if p.ConnsPerIP == 0 {
			p.ConnsPerIP = defConnsPerIP
		}
	}
	if a := c.AgentPull; a != nil {
		if a.CertValidity == 0 {
			a.CertValidity = defAgentCertSecs
		}
		if a.RatePerMin == 0 {
			a.RatePerMin = defRatePerMin
		}
		if a.ConnsPerIP == 0 {
			a.ConnsPerIP = defConnsPerIP
		}
	}
}

// validate checks everything that can be checked without the network.
func (c *Config) validate() error {
	var errs []error
	bad := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.StateDir == "" {
		bad("state_dir is required")
	}
	if !serviceUserRE.MatchString(c.ServiceUser) {
		bad("service_user must be a valid user name")
	}
	if u, err := url.Parse(c.Master.URL); err != nil || u.Scheme != "https" || u.Host == "" {
		bad("master.url must be an https URL")
	}
	if _, _, err := net.SplitHostPort(c.Master.Addr); err != nil {
		bad("master.addr must be host:port")
	}
	if c.SyncIntervalSecs < 1 {
		bad("sync_interval_secs must be at least 1")
	}
	if c.MaxParts < 0 || c.MaxWideBlocks < 0 {
		bad("max_parts and max_wide_blocks must not be negative")
	}
	for _, p := range append(slices.Clone(c.Allowlist), c.NeverBlock...) {
		if _, err := netip.ParsePrefix(p); err != nil {
			if _, err := netip.ParseAddr(p); err != nil {
				bad("invalid network %q", p)
			}
		}
	}
	names := map[string]bool{}
	for _, t := range c.Targets {
		if t.Name == "" || names[t.Name] {
			bad("target name %q is empty or used twice", t.Name)
		}
		names[t.Name] = true
		errs = append(errs, t.validate())
	}
	if p := c.Pull; p != nil {
		errs = append(errs, validListen("pull.listen", p.Listen), requireFiles(p.CertFile, p.KeyFile))
		errs = append(errs, validNets("pull.allowed_networks", p.AllowedNets))
	}
	if a := c.AgentPull; a != nil {
		errs = append(errs, validListen("agent_pull.listen", a.Listen), validListen("agent_pull.enroll_listen", a.EnrollListen),
			validNets("agent_pull.allowed_networks", a.AllowedNets))
		if a.CAPassphrase == "" {
			bad("agent_pull.ca_passphrase_file is required")
		}
		if len(a.ServerNames) == 0 || a.Endpoint == "" {
			bad("agent_pull needs server_names and endpoint")
		}
		if a.CertValidity < 3600 {
			bad("agent_pull.cert_validity_secs must be at least 3600")
		}
	}
	if m := c.Metrics; m != nil {
		errs = append(errs, validListen("metrics.listen", m.Listen))
		if h, _, err := net.SplitHostPort(m.Listen); err == nil && h != "127.0.0.1" && h != "localhost" && h != "::1" {
			bad("metrics.listen must be a loopback address")
		}
	}
	return errors.Join(errs...)
}

func (t TargetCfg) validate() error {
	// need reports the first empty value; the names of the keys are the arguments in pairs.
	need := func(pairs ...string) error {
		for i := 0; i < len(pairs); i += 2 {
			if pairs[i+1] == "" {
				return fmt.Errorf("target %s: %s is required", t.Name, pairs[i])
			}
		}
		return nil
	}
	switch t.Type {
	case targetCloudflare:
		return need("account_id", t.AccountID, "list_id", t.ListID, "api_token_file", t.APITokenFile)
	case targetAWSWAF:
		if t.IPSetV4 == nil {
			return fmt.Errorf("target %s: ipset_v4 is required", t.Name)
		}
		if err := need("region", t.Region, "ipset_v4.name", t.IPSetV4.Name, "ipset_v4.id", t.IPSetV4.ID); err != nil {
			return err
		}
		if t.Scope != "REGIONAL" && t.Scope != "CLOUDFRONT" {
			return fmt.Errorf("target %s: scope must be REGIONAL or CLOUDFRONT", t.Name)
		}
		if t.CredentialsFile == "" {
			return fmt.Errorf("target %s: credentials_file is required", t.Name)
		}
		return nil
	case targetOPNsense:
		if err := need("base_url", t.BaseURL, "alias", t.Alias, "api_credentials_file", t.APICredentials); err != nil {
			return err
		}
		if u, err := url.Parse(t.BaseURL); err != nil || u.Scheme != "https" {
			return fmt.Errorf("target %s: base_url must be https", t.Name)
		}
		return nil
	}
	return fmt.Errorf("target %s: unknown type %q", t.Name, t.Type)
}

func validListen(key, addr string) error {
	if _, _, err := net.SplitHostPort(addr); err != nil {
		return fmt.Errorf("%s must be host:port", key)
	}
	return nil
}

func requireFiles(cert, key string) error {
	if cert == "" || key == "" {
		return errors.New("cert_file and key_file are required")
	}
	return nil
}

func validNets(key string, nets []string) error {
	for _, n := range nets {
		if _, err := netip.ParsePrefix(n); err != nil {
			return fmt.Errorf("%s: invalid network %q", key, n)
		}
	}
	return nil
}
