//! Configuration of the client daemon and enrollment (TOML).
//!
//! The local dry-run switch does not belong here but in the
//! configuration of the enforcer.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;

use crate::error::{ClientError, Result};

/// Master connection.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterSection {
    /// URI of the client listener, e.g. `http://master.example.org:7443`.
    /// The scheme is always `http://` (TLS is handled by the connector itself); the
    /// host is the TLS server name.
    pub url: String,
    /// TCP address as `host:port` (hostname or IP literal).
    pub addr: String,
    /// Shortest wait before a connection attempt (seconds).
    #[serde(default = "d_reconnect_min")]
    pub reconnect_min_secs: u64,
    /// Longest wait (seconds).
    #[serde(default = "d_reconnect_max")]
    pub reconnect_max_secs: u64,
    /// Interval of the heartbeat (seconds).
    #[serde(default = "d_heartbeat")]
    pub heartbeat_interval_secs: u64,
    /// The client certificate is renewed as soon as less than this fraction
    /// of its total lifetime remains (with jitter, up to 20 % earlier).
    #[serde(default = "d_renew_fraction")]
    pub renew_remaining_fraction: f64,
}

/// Syslog receiver (TCP, plaintext or TLS).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogSection {
    /// Lauschadresse.
    pub listen: SocketAddr,
    /// Allowed sender IPs (must not be empty).
    pub allowed_senders: Vec<IpAddr>,
    /// Server certificate (PEM, optionally with chain); enables TLS. Only together with
    /// `tls_key_file`.
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    /// Private key (PEM). Permission check: no symlink, owner root
    /// or the service user, not group- or world-readable.
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
    /// CA (PEM) for the client certificates of the senders (mTLS). When set, senders
    /// must present a certificate and receive trust level
    /// `SyslogTls` (immediate block allowed). When not set: TLS without
    /// client authentication, no immediate block.
    #[serde(default)]
    pub tls_client_ca_file: Option<PathBuf>,
    /// Forces X25519MLKEM768 as the only key exchange (5.11). Default
    /// (`false`): TLS 1.3 with X25519MLKEM768 and X25519.
    #[serde(default)]
    pub tls_pq_only: bool,
}

/// A Docker container source to read: exactly one of `name` and `label`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerContainer {
    /// Exact container name (without leading `/`).
    #[serde(default)]
    pub name: Option<String>,
    /// Label selector `key=value` (exact match, not a pattern).
    #[serde(default)]
    pub label: Option<String>,
    /// Logical source name (`docker:<source_name>` in scenarios). Default for
    /// `name`: the container name; required for `label`.
    #[serde(default)]
    pub source_name: Option<String>,
}

impl DockerContainer {
    /// The effective logical source name.
    #[must_use]
    pub fn effective_source_name(&self) -> Option<&str> {
        self.source_name.as_deref().or(self.name.as_deref())
    }
}

/// Docker source: the daemon reads via the Unix socket of the
/// `docker-reader` process (never directly from the Docker socket).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerSection {
    /// Socket of the Docker daemon (used only by the reader process).
    #[serde(default = "d_docker_socket")]
    pub docker_socket: PathBuf,
    /// Socket of the reader process (the reader listens, the daemon connects).
    #[serde(default = "d_reader_socket")]
    pub reader_socket: PathBuf,
    /// User of the reader process: the daemon accepts only this peer.
    #[serde(default = "d_reader_user")]
    pub reader_user: String,
    /// Containers to read (must not be empty; no "all").
    #[serde(default)]
    pub containers: Vec<DockerContainer>,
    /// Maximum age of a log line by its Docker timestamp, in seconds;
    /// older lines (e.g. after a backlog) are discarded and counted.
    #[serde(default = "d_max_line_age_secs")]
    pub max_line_age_secs: u64,
    /// Maximum number of lines per second and container (token bucket in the reader);
    /// the excess is discarded and counted.
    #[serde(default = "d_max_lines_per_sec")]
    pub max_lines_per_sec_per_container: u32,
}

/// Selection of pod logs under `base_path`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodSelector {
    /// Exakter Namespace.
    pub namespace: String,
    /// Pod name: exact, or with a trailing `*` as prefix (`web-*`).
    pub pod: String,
    /// Exakter Containername.
    pub container: String,
    /// Logischer Quellname (`k8s:<source_name>` in Szenarien); Standard: `container`.
    #[serde(default)]
    pub source_name: Option<String>,
}

impl PodSelector {
    /// The effective logical source name.
    #[must_use]
    pub fn effective_source_name(&self) -> &str {
        self.source_name.as_deref().unwrap_or(&self.container)
    }
}

/// Kubernetes source: pod logs from the node file system (CRI format).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesSection {
    /// Base directory of the pod logs.
    #[serde(default = "d_pods_dir")]
    pub base_path: PathBuf,
    /// Selection (must not be empty).
    #[serde(default)]
    pub pods: Vec<PodSelector>,
    /// Maximum number of log files read concurrently per selector (in addition
    /// to the global cap); the most recently modified files count.
    #[serde(default = "d_max_files_per_selector")]
    pub max_files_per_selector: usize,
    /// Maximum age of a log line by its CRI timestamp, in seconds;
    /// older lines are discarded and counted.
    #[serde(default = "d_max_line_age_secs")]
    pub max_line_age_secs: u64,
}

/// Log-Quellen.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesSection {
    /// Log files to read (absolute paths).
    #[serde(default)]
    pub files: Vec<PathBuf>,
    /// journald-Units.
    #[serde(default)]
    pub journald_units: Vec<String>,
    /// Optional syslog receiver.
    #[serde(default)]
    pub syslog: Option<SyslogSection>,
    /// Absolute path to `journalctl` (no `PATH` lookup).
    #[serde(default = "d_journalctl")]
    pub journalctl_path: PathBuf,
    /// Docker containers (via the `docker-reader` process).
    #[serde(default)]
    pub docker: Option<DockerSection>,
    /// Kubernetes pod logs from the node file system.
    #[serde(default)]
    pub kubernetes: Option<KubernetesSection>,
}

impl Default for SourcesSection {
    fn default() -> Self {
        Self {
            files: Vec::new(),
            journald_units: Vec::new(),
            syslog: None,
            journalctl_path: d_journalctl(),
            docker: None,
            kubernetes: None,
        }
    }
}

fn d_docker_socket() -> PathBuf {
    "/var/run/docker.sock".into()
}
fn d_reader_socket() -> PathBuf {
    "/run/swarmblock-docker/reader.sock".into()
}
fn d_reader_user() -> String {
    "swarmblock-docker".into()
}
fn d_pods_dir() -> PathBuf {
    "/var/log/pods".into()
}

fn d_journalctl() -> PathBuf {
    "/usr/bin/journalctl".into()
}

/// Lokale Sofortsperren.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ImmediateSection {
    /// Duration of an immediate block (seconds); the enforcer caps it.
    pub ttl_secs: u32,
    /// Maximum number of immediate blocks per IP/aggregate and period.
    pub limit: u32,
    /// Length of the period (seconds).
    pub period_secs: u64,
}

impl Default for ImmediateSection {
    fn default() -> Self {
        Self {
            ttl_secs: 3600,
            limit: 3,
            period_secs: 3600,
        }
    }
}

/// Configuration of the client daemon.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// State directory (SQLite database, keys under `keys/`).
    pub state_dir: PathBuf,
    /// Service user of the daemon; `enroll` (as root) passes `state_dir`
    /// to this user.
    #[serde(default = "d_service_user")]
    pub service_user: String,
    /// Master.
    pub master: MasterSection,
    /// Storage location of the pinned master key for the enforcer (raw bytes,
    /// `master_public_key_file` of the enforcer configuration); written by the
    /// enrollment (mode 0644, the key is public).
    #[serde(default = "d_master_key_file")]
    pub master_key_file: PathBuf,
    /// Signed scenario package.
    pub scenario_package: PathBuf,
    /// Socket of the enforcer.
    #[serde(default = "d_socket")]
    pub enforcer_socket: PathBuf,
    /// Local allowlist (CIDR).
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Trusted reverse proxies (CIDR) for `X-Forwarded-For`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Send interval of the signal batches (seconds, 1 to 5).
    #[serde(default = "d_interval")]
    pub batch_interval_secs: u64,
    /// Maximum number of signals per batch; a full batch is sent immediately.
    #[serde(default = "d_batch_max")]
    pub batch_max: usize,
    /// Log-Quellen.
    #[serde(default)]
    pub sources: SourcesSection,
    /// Sofortsperren.
    #[serde(default)]
    pub immediate: ImmediateSection,
}

fn d_reconnect_min() -> u64 {
    1
}
fn d_reconnect_max() -> u64 {
    60
}
fn d_heartbeat() -> u64 {
    30
}
fn d_renew_fraction() -> f64 {
    swarmblock_core::renewal::DEFAULT_RENEW_FRACTION
}
fn d_service_user() -> String {
    "swarmblock".into()
}
fn d_master_key_file() -> PathBuf {
    "/etc/swarmblock/master.pub".into()
}
fn d_socket() -> PathBuf {
    "/run/swarmblock/enforcer.sock".into()
}
fn d_interval() -> u64 {
    2
}
fn d_batch_max() -> usize {
    100
}

/// Upper limit for `batch_max` (the master's default limit: 500 per batch).
pub const MAX_BATCH: usize = 500;

fn parse_nets(what: &str, items: &[String]) -> Result<Vec<IpNet>> {
    items
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| ClientError::Config(format!("invalid {what} entry: {s}")))
        })
        .collect()
}

fn check_host_port(what: &str, s: &str) -> Result<()> {
    let ok = s
        .rsplit_once(':')
        .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok());
    if ok {
        Ok(())
    } else {
        Err(ClientError::Config(format!(
            "{what} must be host:port, got {s:?}"
        )))
    }
}

impl ClientConfig {
    /// Loads and validates the file.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ClientError::Config(format!("cannot read {}: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).map_err(|e| ClientError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(ClientError::Config(m.to_owned()));
        if !self.master.url.starts_with("http://") {
            return bad("master.url must start with http:// (TLS is handled by the connector)");
        }
        check_host_port("master.addr", &self.master.addr)?;
        if self.master.reconnect_min_secs == 0
            || self.master.reconnect_max_secs < self.master.reconnect_min_secs
        {
            return bad("master.reconnect_min_secs must be > 0 and <= reconnect_max_secs");
        }
        if self.master.heartbeat_interval_secs == 0 {
            return bad("master.heartbeat_interval_secs must be > 0");
        }
        if !(self.master.renew_remaining_fraction > 0.0
            && self.master.renew_remaining_fraction <= 1.0)
        {
            return bad("master.renew_remaining_fraction must be in (0, 1]");
        }
        if !(1..=5).contains(&self.batch_interval_secs) {
            return bad("batch_interval_secs must be between 1 and 5");
        }
        if !(1..=MAX_BATCH).contains(&self.batch_max) {
            return bad("batch_max must be between 1 and 500");
        }
        if self.immediate.ttl_secs == 0 || self.immediate.period_secs == 0 {
            return bad("immediate.ttl_secs and immediate.period_secs must be > 0");
        }
        if let Some(sys) = &self.sources.syslog {
            if sys.allowed_senders.is_empty() {
                return bad("sources.syslog.allowed_senders must not be empty");
            }
            if sys.tls_cert_file.is_some() != sys.tls_key_file.is_some() {
                return bad("sources.syslog.tls_cert_file and tls_key_file must be set together");
            }
            if sys.tls_cert_file.is_none() && (sys.tls_client_ca_file.is_some() || sys.tls_pq_only)
            {
                return bad(
                    "sources.syslog.tls_client_ca_file and tls_pq_only require tls_cert_file and tls_key_file",
                );
            }
            for f in [
                &sys.tls_cert_file,
                &sys.tls_key_file,
                &sys.tls_client_ca_file,
            ]
            .into_iter()
            .flatten()
            {
                if !f.is_absolute() {
                    return bad("sources.syslog.tls_* files must be absolute paths");
                }
            }
        }
        if !valid_user_name(&self.service_user) {
            return bad(
                "service_user must be a valid user name ([a-z_][a-z0-9_-]*, up to 32 characters)",
            );
        }
        if !self.sources.journalctl_path.is_absolute() {
            return bad("sources.journalctl_path must be an absolute path");
        }
        for f in &self.sources.files {
            if !f.is_absolute() {
                return bad("sources.files must be absolute paths");
            }
        }
        if let Some(d) = &self.sources.docker {
            validate_docker(d)?;
        }
        if let Some(k) = &self.sources.kubernetes {
            validate_kubernetes(k)?;
        }
        self.allowlist_nets()?;
        self.trusted_proxy_nets()?;
        Ok(())
    }

    /// Local allowlist as networks.
    pub fn allowlist_nets(&self) -> Result<Vec<IpNet>> {
        parse_nets("allowlist", &self.allowlist)
    }

    /// Trusted proxies as networks.
    pub fn trusted_proxy_nets(&self) -> Result<Vec<IpNet>> {
        parse_nets("trusted_proxies", &self.trusted_proxies)
    }

    /// Path of the SQLite database.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join(DB_FILE)
    }

    /// Directory of the key files.
    #[must_use]
    pub fn keys_dir(&self) -> PathBuf {
        self.state_dir.join("keys")
    }
}

/// Logical source name: syslog program name, starts with a letter or digit.
fn valid_source_name(s: &str) -> bool {
    swarmblock_scenario::valid_app_name(s) && s.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// Docker container name (`[a-zA-Z0-9][a-zA-Z0-9_.-]*`, here up to 48 characters).
fn valid_container_name(s: &str) -> bool {
    valid_source_name(s)
}

fn d_max_line_age_secs() -> u64 {
    crate::source::DEFAULT_MAX_LINE_AGE.as_secs()
}

fn d_max_lines_per_sec() -> u32 {
    500
}

fn d_max_files_per_selector() -> usize {
    64
}

fn valid_max_line_age(secs: u64) -> bool {
    (1..=86_400).contains(&secs)
}

fn validate_docker(d: &DockerSection) -> Result<()> {
    let bad = |m: &str| Err(ClientError::Config(m.to_owned()));
    if !valid_max_line_age(d.max_line_age_secs) {
        return bad("sources.docker.max_line_age_secs must be between 1 and 86400");
    }
    if !(1..=100_000).contains(&d.max_lines_per_sec_per_container) {
        return bad("sources.docker.max_lines_per_sec_per_container must be between 1 and 100000");
    }
    if d.containers.is_empty() {
        return bad("sources.docker.containers must list at least one container");
    }
    if !d.docker_socket.is_absolute() || !d.reader_socket.is_absolute() {
        return bad("sources.docker.docker_socket and reader_socket must be absolute paths");
    }
    if !valid_user_name(&d.reader_user) {
        return bad("sources.docker.reader_user must be a valid user name");
    }
    for c in &d.containers {
        match (&c.name, &c.label) {
            (Some(n), None) => {
                if !valid_container_name(n) {
                    return bad(
                        "sources.docker.containers.name must be an exact container name \
                         ([A-Za-z0-9][A-Za-z0-9_.-]*, up to 48 characters)",
                    );
                }
            }
            (None, Some(l)) => {
                let ok = l.split_once('=').is_some_and(|(k, v)| {
                    !k.is_empty()
                        && !v.is_empty()
                        && l.len() <= 256
                        && !l.chars().any(char::is_control)
                });
                if !ok {
                    return bad("sources.docker.containers.label must be key=value");
                }
                if c.source_name.is_none() {
                    return bad("sources.docker.containers.source_name is required with label");
                }
            }
            _ => return bad("sources.docker.containers: set exactly one of name and label"),
        }
        if c.effective_source_name()
            .is_none_or(|s| !valid_source_name(s))
        {
            return bad(
                "sources.docker.containers.source_name must be [A-Za-z0-9][A-Za-z0-9._-]* \
                 (up to 48 characters)",
            );
        }
    }
    Ok(())
}

fn validate_kubernetes(k: &KubernetesSection) -> Result<()> {
    use crate::source::kubernetes::{valid_k8s_name, PodPattern};
    let bad = |m: &str| Err(ClientError::Config(m.to_owned()));
    if k.pods.is_empty() {
        return bad("sources.kubernetes.pods must list at least one selector");
    }
    if !k.base_path.is_absolute() {
        return bad("sources.kubernetes.base_path must be an absolute path");
    }
    if !valid_max_line_age(k.max_line_age_secs) {
        return bad("sources.kubernetes.max_line_age_secs must be between 1 and 86400");
    }
    if !(1..=crate::source::kubernetes::MAX_TAILERS).contains(&k.max_files_per_selector) {
        return bad("sources.kubernetes.max_files_per_selector must be between 1 and 256");
    }
    for p in &k.pods {
        if !valid_k8s_name(&p.namespace) || !valid_k8s_name(&p.container) {
            return bad(
                "sources.kubernetes.pods: namespace and container must be exact names \
                 ([a-z0-9][a-z0-9.-]*, no wildcards)",
            );
        }
        if PodPattern::parse(&p.pod).is_none() {
            return bad(
                "sources.kubernetes.pods.pod must be an exact name or a prefix ending in * \
                 (at least one character before the *)",
            );
        }
        if !valid_source_name(p.effective_source_name()) {
            return bad("sources.kubernetes.pods.source_name must be [A-Za-z0-9][A-Za-z0-9._-]*");
        }
    }
    Ok(())
}

/// Checks a user name (`[a-z_][a-z0-9_-]{0,31}`).
#[must_use]
pub fn valid_user_name(s: &str) -> bool {
    let mut it = s.bytes();
    s.len() <= 32
        && it
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && it.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Name of the database file in the state directory.
pub const DB_FILE: &str = "state.db";

/// Resolves `host:port` to socket addresses.
pub async fn resolve_addrs(host_port: &str) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(host_port)
        .await
        .map_err(|e| ClientError::Network(format!("cannot resolve {host_port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(ClientError::Network(format!(
            "{host_port} resolves to no address"
        )));
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
state_dir = "/var/lib/swarmblock"
scenario_package = "/etc/swarmblock/scenarios.pkg"
[master]
url = "http://master.example.org:7443"
addr = "master.example.org:7443"
"#;

    #[test]
    fn minimal_config_gets_defaults() {
        let c = ClientConfig::parse(MIN).unwrap();
        assert_eq!(c.batch_interval_secs, 2);
        assert_eq!(c.batch_max, 100);
        assert_eq!(
            c.enforcer_socket,
            PathBuf::from("/run/swarmblock/enforcer.sock")
        );
        assert_eq!(c.master.reconnect_max_secs, 60);
        assert!(c.sources.files.is_empty());
    }

    #[test]
    fn example_file_parses() {
        let text = include_str!("../examples/client.toml");
        let c = ClientConfig::parse(text).unwrap();
        assert!(c.sources.syslog.is_some());
        assert!(!c.allowlist_nets().unwrap().is_empty());
        let d = c.sources.docker.unwrap();
        assert_eq!(d.containers.len(), 2);
        assert_eq!(d.containers[0].effective_source_name(), Some("nginx"));
        let k = c.sources.kubernetes.unwrap();
        assert_eq!(k.pods[0].effective_source_name(), "nginx");
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(ClientConfig::parse(&format!("{MIN}\nbogus = 1\n")).is_err());
        let with_dry = format!("dry_run = true\n{MIN}");
        assert!(ClientConfig::parse(&with_dry).is_err());
    }

    #[test]
    fn validation() {
        for extra in [
            "batch_interval_secs = 0\n",
            "batch_interval_secs = 6\n",
            "batch_max = 0\n",
            "batch_max = 501\n",
            "allowlist = [\"nonsense\"]\n",
            "trusted_proxies = [\"1.2.3\"]\n",
        ] {
            assert!(
                ClientConfig::parse(&format!("{extra}{MIN}")).is_err(),
                "{extra}"
            );
        }
        let ok = ClientConfig::parse(&format!(
            "batch_interval_secs = 5\nbatch_max = 500\nallowlist = [\"192.0.2.1\", \"2001:db8::/32\"]\n{MIN}"
        ))
        .unwrap();
        assert_eq!(ok.allowlist_nets().unwrap().len(), 2);
        let bad_url = MIN.replace("http://", "https://");
        assert!(ClientConfig::parse(&bad_url).is_err());
        let bad_addr = MIN.replace("master.example.org:7443\"\n", "master.example.org\"\n");
        assert!(ClientConfig::parse(&bad_addr).is_err());
    }

    const SYS: &str = r#"
[sources.syslog]
listen = "0.0.0.0:6514"
allowed_senders = ["198.51.100.10"]
"#;

    #[test]
    fn syslog_tls_validation() {
        let cert = "tls_cert_file = \"/etc/swarmblock/syslog.crt\"\n";
        let key = "tls_key_file = \"/etc/swarmblock/syslog.key\"\n";
        let ca = "tls_client_ca_file = \"/etc/swarmblock/senders-ca.pem\"\n";
        let ok = |extra: &str| ClientConfig::parse(&format!("{MIN}{SYS}{extra}"));
        assert!(ok("").is_ok());
        let c = ok(&format!("{cert}{key}")).unwrap();
        let s = c.sources.syslog.unwrap();
        assert!(s.tls_client_ca_file.is_none() && !s.tls_pq_only);
        assert!(ok(&format!("{cert}{key}{ca}tls_pq_only = true\n")).is_ok());
        // Individually, without certificate, relative paths.
        assert!(ok(cert).is_err());
        assert!(ok(key).is_err());
        assert!(ok(ca).is_err());
        assert!(ok("tls_pq_only = true\n").is_err());
        assert!(ok(&format!("{cert}tls_key_file = \"k.pem\"\n")).is_err());
    }

    fn with_docker(body: &str) -> Result<ClientConfig> {
        ClientConfig::parse(&format!("{MIN}\n[sources.docker]\n{body}"))
    }

    #[test]
    fn docker_section_validation() {
        let ok = with_docker("[[sources.docker.containers]]\nname = \"web\"\n").unwrap();
        let d = ok.sources.docker.unwrap();
        assert_eq!(d.reader_user, "swarmblock-docker");
        assert_eq!(d.max_line_age_secs, 600);
        assert_eq!(d.max_lines_per_sec_per_container, 500);
        assert_eq!(d.containers[0].effective_source_name(), Some("web"));
        assert!(with_docker(
            "[[sources.docker.containers]]\nlabel = \"app=api\"\nsource_name = \"api\"\n"
        )
        .is_ok());
        for bad in [
            // no containers
            "",
            // neither name nor label / both
            "[[sources.docker.containers]]\nsource_name = \"x\"\n",
            "[[sources.docker.containers]]\nname = \"a\"\nlabel = \"k=v\"\n",
            // wildcards and special characters
            "[[sources.docker.containers]]\nname = \"*\"\n",
            "[[sources.docker.containers]]\nname = \"web*\"\n",
            "[[sources.docker.containers]]\nname = \"/web\"\n",
            "[[sources.docker.containers]]\nname = \"\"\n",
            // label without value / without source name
            "[[sources.docker.containers]]\nlabel = \"app\"\nsource_name = \"a\"\n",
            "[[sources.docker.containers]]\nlabel = \"app=\"\nsource_name = \"a\"\n",
            "[[sources.docker.containers]]\nlabel = \"app=api\"\n",
            // invalid source name
            "[[sources.docker.containers]]\nname = \"web\"\nsource_name = \"a b\"\n",
            // paths / users
            "reader_socket = \"r.sock\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            "docker_socket = \"d.sock\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            "reader_user = \"Root\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            // unbekanntes Feld
            "tcp = \"1.2.3.4:2375\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            // age and rate limit outside the allowed range
            "max_line_age_secs = 0\n[[sources.docker.containers]]\nname = \"w\"\n",
            "max_lines_per_sec_per_container = 0\n[[sources.docker.containers]]\nname = \"w\"\n",
        ] {
            assert!(with_docker(bad).is_err(), "{bad}");
        }
    }

    fn with_k8s(body: &str) -> Result<ClientConfig> {
        ClientConfig::parse(&format!("{MIN}\n[sources.kubernetes]\n{body}"))
    }

    #[test]
    fn kubernetes_section_validation() {
        let pod = |ns: &str, p: &str, c: &str| {
            format!("[[sources.kubernetes.pods]]\nnamespace = \"{ns}\"\npod = \"{p}\"\ncontainer = \"{c}\"\n")
        };
        let ok = with_k8s(&pod("prod", "web-*", "nginx")).unwrap();
        let k = ok.sources.kubernetes.unwrap();
        assert_eq!(k.base_path, PathBuf::from("/var/log/pods"));
        assert_eq!(k.max_files_per_selector, 64);
        assert_eq!(k.max_line_age_secs, 600);
        assert_eq!(k.pods[0].effective_source_name(), "nginx");
        assert!(with_k8s(&pod("prod", "web-1", "nginx")).is_ok());
        for bad in [
            String::new(),
            pod("*", "web", "nginx"),
            pod("prod", "*", "nginx"),
            pod("prod", "*web", "nginx"),
            pod("prod", "w*b", "nginx"),
            pod("prod", "web", "*"),
            pod("pr_od", "web", "nginx"),
            pod("prod", "web", "ngi nx"),
            pod("prod", "../x", "nginx"),
            pod("Prod", "web", "nginx"),
            format!("base_path = \"pods\"\n{}", pod("prod", "web", "nginx")),
            format!("{}source_name = \"a b\"\n", pod("prod", "web", "nginx")),
            format!(
                "max_files_per_selector = 0\n{}",
                pod("prod", "web", "nginx")
            ),
            format!(
                "max_files_per_selector = 257\n{}",
                pod("prod", "web", "nginx")
            ),
            format!("max_line_age_secs = 0\n{}", pod("prod", "web", "nginx")),
        ] {
            assert!(with_k8s(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn service_user_validation() {
        assert_eq!(ClientConfig::parse(MIN).unwrap().service_user, "swarmblock");
        let with = |u: &str| ClientConfig::parse(&format!("service_user = \"{u}\"\n{MIN}"));
        assert!(with("svc-user_1").is_ok());
        for bad in ["", "Root", "1abc", "a b", "a:b", &"a".repeat(33)] {
            assert!(with(bad).is_err(), "{bad}");
        }
    }
}
