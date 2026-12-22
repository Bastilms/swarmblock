package client

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"github.com/BurntSushi/toml"

	"git.ar21.de/sebleh/swarmblock/internal/fsutil"
	"git.ar21.de/sebleh/swarmblock/internal/wire"
)

// Config is client.toml. Unknown keys are refused; defaults are set before decoding.
type Config struct {
	StateDir        string          `toml:"state_dir"`
	ServiceUser     string          `toml:"service_user"`
	Master          MasterConfig    `toml:"master"`
	MasterKeyFile   string          `toml:"master_key_file"`
	ScenarioPackage string          `toml:"scenario_package"`
	EnforcerSocket  string          `toml:"enforcer_socket"`
	Allowlist       []string        `toml:"allowlist"`
	TrustedProxies  []string        `toml:"trusted_proxies"`
	BatchSecs       int             `toml:"batch_interval_secs"`
	BatchMax        int             `toml:"batch_max"`
	Sources         SourcesConfig   `toml:"sources"`
	Immediate       ImmediateConfig `toml:"immediate"`
}

// MasterConfig is the master connection. URL is https://host[:port] and gives the TLS server name; Addr is the
// host:port that is dialled.
type MasterConfig struct {
	URL              string  `toml:"url"`
	Addr             string  `toml:"addr"`
	ReconnectMinSecs int     `toml:"reconnect_min_secs"`
	ReconnectMaxSecs int     `toml:"reconnect_max_secs"`
	HeartbeatSecs    int     `toml:"heartbeat_interval_secs"`
	RenewFraction    float64 `toml:"renew_remaining_fraction"`
}

// SourcesConfig selects the log sources.
type SourcesConfig struct {
	Files          []string          `toml:"files"`
	JournaldUnits  []string          `toml:"journald_units"`
	JournalctlPath string            `toml:"journalctl_path"`
	Syslog         *SyslogConfig     `toml:"syslog"`
	Docker         *DockerConfig     `toml:"docker"`
	Kubernetes     *KubernetesConfig `toml:"kubernetes"`
}

// SyslogConfig is a syslog receiver over TCP, plain or TLS.
type SyslogConfig struct {
	Listen         string   `toml:"listen"`
	AllowedSenders []string `toml:"allowed_senders"`
	TLSCertFile    string   `toml:"tls_cert_file"`
	TLSKeyFile     string   `toml:"tls_key_file"`
	TLSClientCA    string   `toml:"tls_client_ca_file"`
	PQOnly         bool     `toml:"tls_pq_only"`
}

// DockerConfig reads containers through the docker-reader process.
type DockerConfig struct {
	DockerSocket   string            `toml:"docker_socket"`
	ReaderSocket   string            `toml:"reader_socket"`
	ReaderUser     string            `toml:"reader_user"`
	Containers     []DockerContainer `toml:"containers"`
	MaxLineAgeSecs int               `toml:"max_line_age_secs"`
	MaxLinesPerSec int               `toml:"max_lines_per_sec_per_container"`
}

// DockerContainer names one container (exact name) or label selector (key=value) with its source name.
type DockerContainer struct {
	Name       string `toml:"name"`
	Label      string `toml:"label"`
	SourceName string `toml:"source_name"`
}

// KubernetesConfig reads pod logs from the node's CRI log files.
type KubernetesConfig struct {
	BasePath            string   `toml:"base_path"`
	Pods                []PodSel `toml:"pods"`
	MaxFilesPerSelector int      `toml:"max_files_per_selector"`
	MaxLineAgeSecs      int      `toml:"max_line_age_secs"`
}

// PodSel selects pods by namespace, pod name (or prefix ending in *) and container.
type PodSel struct {
	Namespace  string `toml:"namespace"`
	Pod        string `toml:"pod"`
	Container  string `toml:"container"`
	SourceName string `toml:"source_name"`
}

// ImmediateConfig bounds the local immediate blocks.
type ImmediateConfig struct {
	TTLSecs    int `toml:"ttl_secs"`
	Limit      int `toml:"limit"`
	PeriodSecs int `toml:"period_secs"`
}

func defaultConfig() Config {
	return Config{
		ServiceUser:    "swarmblock",
		MasterKeyFile:  "/etc/swarmblock/master.pub",
		EnforcerSocket: "/run/swarmblock/enforcer.sock",
		BatchSecs:      2,
		BatchMax:       100,
		Master:         MasterConfig{ReconnectMinSecs: 1, ReconnectMaxSecs: 60, HeartbeatSecs: 30, RenewFraction: 1.0 / 3.0},
		Sources:        SourcesConfig{JournalctlPath: "/usr/bin/journalctl"},
		Immediate:      ImmediateConfig{TTLSecs: 3600, Limit: 3, PeriodSecs: 3600},
	}
}

// LoadConfig reads and checks client.toml.
func LoadConfig(path string) (Config, error) {
	data, err := fsutil.ReadLimited(path, 256<<10, fsutil.ForbidTrust)
	if err != nil {
		return Config{}, err
	}
	return ParseConfig(string(data))
}

// ParseConfig decodes and validates the TOML text.
func ParseConfig(text string) (Config, error) {
	cfg := defaultConfig()
	md, err := toml.Decode(text, &cfg)
	if err != nil {
		return Config{}, fmt.Errorf("client config: %w", err)
	}
	if keys := md.Undecoded(); len(keys) > 0 {
		return Config{}, fmt.Errorf("client config: unknown key %v", keys[0])
	}
	if err := cfg.validate(); err != nil {
		return Config{}, fmt.Errorf("client config: %w", err)
	}
	return cfg, nil
}

var (
	userRE      = regexp.MustCompile(`^[a-z_][a-z0-9_-]{0,31}$`)
	sourceRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,47}$`)
	containerRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,47}$`)
)

func (c Config) validate() error {
	switch {
	case c.StateDir == "" || c.Master.Addr == "":
		return errors.New("state_dir and master.addr are required")
	case !validMasterURL(c.Master.URL):
		return fmt.Errorf("master.url must be https://host[:port] without path, query or user info, got %q", c.Master.URL)
	case !validHostPort(c.Master.Addr):
		return fmt.Errorf("master.addr must be host:port, got %q", c.Master.Addr)
	case c.Master.ReconnectMinSecs <= 0 || c.Master.ReconnectMaxSecs < c.Master.ReconnectMinSecs:
		return errors.New("master.reconnect_min_secs must be > 0 and <= reconnect_max_secs")
	case c.Master.HeartbeatSecs <= 0:
		return errors.New("master.heartbeat_interval_secs must be > 0")
	case !(c.Master.RenewFraction > 0 && c.Master.RenewFraction <= 1):
		return errors.New("master.renew_remaining_fraction must be in (0, 1]")
	case c.BatchSecs < 1 || c.BatchSecs > 5:
		return errors.New("batch_interval_secs must be between 1 and 5")
	case c.BatchMax < 1 || c.BatchMax > 500:
		return errors.New("batch_max must be between 1 and 500")
	case c.Immediate.TTLSecs <= 0 || c.Immediate.PeriodSecs <= 0 || c.Immediate.Limit <= 0:
		return errors.New("immediate.ttl_secs, period_secs and limit must be > 0")
	case !userRE.MatchString(c.ServiceUser):
		return errors.New("service_user must be a valid user name")
	case !strings.HasPrefix(c.Sources.JournalctlPath, "/"):
		return errors.New("sources.journalctl_path must be an absolute path")
	case !strings.HasPrefix(c.EnforcerSocket, "/") || !strings.HasPrefix(c.MasterKeyFile, "/"):
		return errors.New("enforcer_socket and master_key_file must be absolute paths")
	}
	for _, f := range c.Sources.Files {
		if !strings.HasPrefix(f, "/") {
			return errors.New("sources.files must be absolute paths")
		}
	}
	if _, err := parsePrefixes(c.Allowlist); err != nil {
		return fmt.Errorf("allowlist: %w", err)
	}
	if _, err := parsePrefixes(c.TrustedProxies); err != nil {
		return fmt.Errorf("trusted_proxies: %w", err)
	}
	if s := c.Sources.Syslog; s != nil {
		if len(s.AllowedSenders) == 0 {
			return errors.New("sources.syslog.allowed_senders must not be empty")
		}
		if (s.TLSCertFile == "") != (s.TLSKeyFile == "") || (s.TLSCertFile == "" && (s.TLSClientCA != "" || s.PQOnly)) {
			return errors.New("sources.syslog: tls_cert_file and tls_key_file go together; client CA and pq_only need them")
		}
	}
	if d := c.Sources.Docker; d != nil {
		if err := validateDocker(d); err != nil {
			return err
		}
	}
	if k := c.Sources.Kubernetes; k != nil {
		if err := validateKubernetes(k); err != nil {
			return err
		}
	}
	return nil
}

func validateDocker(d *DockerConfig) error {
	if len(d.Containers) == 0 {
		return errors.New("sources.docker.containers must list at least one container")
	}
	if d.MaxLineAgeSecs < 1 || d.MaxLineAgeSecs > 86400 || d.MaxLinesPerSec < 1 || d.MaxLinesPerSec > 100_000 {
		return errors.New("sources.docker: max_line_age_secs 1..86400, max_lines_per_sec_per_container 1..100000")
	}
	if !userRE.MatchString(d.ReaderUser) {
		return errors.New("sources.docker.reader_user must be a valid user name")
	}
	for _, c := range d.Containers {
		switch {
		case (c.Name == "") == (c.Label == ""):
			return errors.New("sources.docker.containers: set exactly one of name and label")
		case c.Name != "" && !containerRE.MatchString(c.Name):
			return fmt.Errorf("sources.docker.containers: %q is not an exact container name", c.Name)
		case c.Label != "" && (!strings.Contains(c.Label, "=") || strings.HasSuffix(c.Label, "=") || c.SourceName == ""):
			return fmt.Errorf("sources.docker.containers: label %q must be key=value with a source_name", c.Label)
		}
		src := c.SourceName
		if src == "" {
			src = c.Name
		}
		if !sourceRE.MatchString(src) {
			return fmt.Errorf("sources.docker.containers: invalid source name %q", src)
		}
	}
	return nil
}

func validateKubernetes(k *KubernetesConfig) error {
	if len(k.Pods) == 0 {
		return errors.New("sources.kubernetes.pods must list at least one selector")
	}
	if !strings.HasPrefix(k.BasePath, "/") || k.MaxLineAgeSecs < 1 || k.MaxLineAgeSecs > 86400 ||
		k.MaxFilesPerSelector < 1 || k.MaxFilesPerSelector > 256 {
		return errors.New("sources.kubernetes: base_path must be absolute; max_line_age_secs 1..86400; max_files_per_selector 1..256")
	}
	for _, p := range k.Pods {
		src := p.SourceName
		if src == "" {
			src = p.Container
		}
		if p.Namespace == "" || p.Container == "" || p.Pod == "" || strings.Contains(p.Namespace+p.Container, "*") ||
			strings.Count(p.Pod, "*") > 1 || (strings.Contains(p.Pod, "*") && !strings.HasSuffix(p.Pod, "*")) ||
			!sourceRE.MatchString(src) {
			return fmt.Errorf("sources.kubernetes.pods: invalid selector %+v", p)
		}
	}
	return nil
}

// validMasterURL accepts only the origin of the master: https://host[:port].
func validMasterURL(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != "" && u.Opaque == "" && u.User == nil &&
		u.Path == "" && u.RawQuery == "" && u.Fragment == "" && (u.Port() == "" || validHostPort(u.Host))
}

func validHostPort(s string) bool {
	h, port, err := net.SplitHostPort(s)
	return err == nil && h != "" && port != ""
}

func parsePrefixes(items []string) ([]netip.Prefix, error) {
	out := make([]netip.Prefix, 0, len(items))
	for _, s := range items {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			a, aerr := netip.ParseAddr(s)
			if aerr != nil {
				return nil, fmt.Errorf("invalid entry %q", s)
			}
			p = netip.PrefixFrom(a, a.BitLen())
		}
		out = append(out, p.Masked())
	}
	return out, nil
}

// maxFrame is the largest message from the master or to the enforcer.
const maxFrame = wire.MaxListBytes + 1<<20

var errNoDocker = errors.New("sources.docker is not configured")
