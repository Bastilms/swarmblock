//! Master configuration: TOML file, overridable by environment variables
//! with prefix `SWARMBLOCK_` (nested with `__`, e.g.
//! `SWARMBLOCK_LIMITS__ENROLL_BURST=2`).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

use figment::providers::{Env, Format, Toml};
use figment::Figment;
use serde::{Deserialize, Deserializer};
use swarmblock_core::enroll_token::MAX_ENDPOINT_LEN;
use swarmblock_core::pki::MAX_ID_LEN;

use crate::access::portal::MAX_LINKS_PER_ADDRESS;
use crate::access::{parse_email, CanonRules};
use crate::keystore::PassphraseSource;

/// Default environment variable for the keystore passphrase.
pub const DEFAULT_PASSPHRASE_ENV: &str = "SWARMBLOCK_KEYSTORE_PASSPHRASE";
/// Passphrase of the keystore file that [`MasterConfig::for_tests`] creates (tests only).
pub const TEST_PASSPHRASE: &str = "correct horse battery staple";
/// Name of the SQLite file in the data directory.
pub const DB_FILE_NAME: &str = "master.db";

/// Largest accepted `community.allowlist_file` (one line per network; generously sized,
/// so that large lists work, but a growing or wrong target does not fill memory).
const MAX_ALLOWLIST_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Configuration error.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    /// Loading/deserialization failed.
    #[error("cannot load configuration: {0}")]
    Load(Box<figment::Error>),
    /// Validation failed.
    #[error("invalid configuration: {0}")]
    Invalid(String),
}

fn invalid<T>(msg: impl Into<String>) -> Result<T, ConfigError> {
    Err(ConfigError::Invalid(msg.into()))
}

/// Parses a duration such as `90s`, `15m`, `12h`, `7d` (integer + unit).
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("duration '{text}' needs a unit (s, m, h, d)"))?;
    let (num, unit) = text.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration '{text}'"))?;
    let factor: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => {
            return Err(format!(
                "unknown duration unit in '{text}' (use s, m, h, d)"
            ));
        }
    };
    n.checked_mul(factor)
        .map(Duration::from_secs)
        .ok_or_else(|| format!("duration '{text}' too large"))
}

fn de_duration<'de, D: Deserializer<'de>>(d: D) -> Result<Duration, D::Error> {
    let s = String::deserialize(d)?;
    parse_duration(&s).map_err(serde::de::Error::custom)
}

fn de_opt_duration<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Duration>, D::Error> {
    Option::<String>::deserialize(d)?
        .map(|s| parse_duration(&s).map_err(serde::de::Error::custom))
        .transpose()
}

fn default_cert_validity() -> Duration {
    Duration::from_secs(7 * 86_400)
}

fn default_handshake_timeout() -> Duration {
    Duration::from_secs(10)
}

fn default_max_handshakes() -> usize {
    256
}

fn default_enroll_per_minute() -> u32 {
    6
}

fn default_enroll_burst() -> u32 {
    3
}

fn default_admin_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 8443))
}

fn default_api_auth_fail_per_minute() -> u32 {
    10
}

fn default_api_auth_fail_burst() -> u32 {
    5
}

fn default_api_auth_name_fail_per_minute() -> u32 {
    3
}

fn default_api_auth_name_fail_burst() -> u32 {
    30
}

fn default_api_write_per_minute() -> u32 {
    60
}

fn default_api_write_burst() -> u32 {
    20
}

fn default_metrics_listen() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 9464))
}

/// Keystore configuration.
#[derive(Debug, Clone, Deserialize)]
pub struct KeystoreConfig {
    /// Directory of the keystore (default: `<data_dir>/keys`).
    pub dir: Option<PathBuf>,
    /// Name of the environment variable holding the passphrase.
    pub passphrase_env: Option<String>,
    /// File with the passphrase (not readable by group/others).
    pub passphrase_file: Option<PathBuf>,
}

/// Limits.
#[derive(Debug, Clone, Deserialize)]
pub struct LimitsConfig {
    /// Enrollment attempts per minute and source IP (sustained rate).
    #[serde(default = "default_enroll_per_minute")]
    pub enroll_per_minute: u32,
    /// Enrollment burst per source IP.
    #[serde(default = "default_enroll_burst")]
    pub enroll_burst: u32,
    /// Failed authentications of the admin API per minute and source IP.
    #[serde(default = "default_api_auth_fail_per_minute")]
    pub api_auth_fail_per_minute: u32,
    /// Burst of failed authentications per source IP (afterwards blocked).
    #[serde(default = "default_api_auth_fail_burst")]
    pub api_auth_fail_burst: u32,
    /// Failed logins per minute per user name, counted only for source addresses
    /// from which the user has not logged in successfully in the last 30 days.
    #[serde(default = "default_api_auth_name_fail_per_minute")]
    pub api_auth_name_fail_per_minute: u32,
    /// Burst of such failed attempts per user name (afterwards new source addresses are
    /// blocked for this name; known addresses remain usable).
    #[serde(default = "default_api_auth_name_fail_burst")]
    pub api_auth_name_fail_burst: u32,
    /// Write admin API calls per minute and token or source IP.
    #[serde(default = "default_api_write_per_minute")]
    pub api_write_per_minute: u32,
    /// Burst of write admin API calls.
    #[serde(default = "default_api_write_burst")]
    pub api_write_burst: u32,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            enroll_per_minute: default_enroll_per_minute(),
            enroll_burst: default_enroll_burst(),
            api_auth_fail_per_minute: default_api_auth_fail_per_minute(),
            api_auth_fail_burst: default_api_auth_fail_burst(),
            api_auth_name_fail_per_minute: default_api_auth_name_fail_per_minute(),
            api_auth_name_fail_burst: default_api_auth_name_fail_burst(),
            api_write_per_minute: default_api_write_per_minute(),
            api_write_burst: default_api_write_burst(),
        }
    }
}

fn d_secs(s: u64) -> Duration {
    Duration::from_secs(s)
}

/// Configurable allowlist (global and per zone): IP addresses or CIDR networks.
#[derive(Debug, Clone, Default, Deserialize)]
pub struct AllowlistConfig {
    /// Applies to all zones.
    #[serde(default)]
    pub global: Vec<String>,
    /// Additionally per zone.
    #[serde(default)]
    pub zones: std::collections::BTreeMap<String, Vec<String>>,
}

/// Maximum number of `[[known_services]]` entries.
pub const MAX_KNOWN_SERVICES: usize = 32;

/// A list of known services (table `[[known_services]]`, TECH_STACK 5.5): downloaded over HTTPS
/// from the vendor and adopted into the allowlist (see `crate::known_services`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KnownServiceConfig {
    /// Unique name (`[a-z0-9-]{1,48}`), used in the API, the CLI and the metrics.
    pub name: String,
    /// HTTPS URLs of the list (1 to 4). All of them must succeed.
    pub urls: Vec<String>,
    /// `global`: allowlist of all zones; `community`: community allowlist.
    pub scope: KnownServiceScope,
}

/// Scope of a known-service list (see [`KnownServiceConfig::scope`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum KnownServiceScope {
    /// Allowlist of all zones.
    Global,
    /// Community allowlist.
    Community,
}

impl KnownServiceScope {
    /// Name in the configuration and the API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Global => "global",
            Self::Community => "community",
        }
    }
}

/// Checks `[[known_services]]`: count, names, and HTTPS URLs without user info.
fn validate_known_services(services: &[KnownServiceConfig]) -> Result<(), ConfigError> {
    if services.len() > MAX_KNOWN_SERVICES {
        return invalid(format!(
            "at most {MAX_KNOWN_SERVICES} known_services are allowed"
        ));
    }
    let mut names = std::collections::HashSet::new();
    for s in services {
        // At most 48 characters: the allowlist scope `known:<name>:pending` must fit the store.
        let name_ok = (1..=48).contains(&s.name.len())
            && s.name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            return invalid("known_services.name must match [a-z0-9-]{1,48}");
        }
        if !names.insert(s.name.as_str()) {
            return invalid(format!("known_services.name '{}' is not unique", s.name));
        }
        if s.urls.is_empty() || s.urls.len() > 4 {
            return invalid(format!("known_services '{}' needs 1 to 4 urls", s.name));
        }
        for u in &s.urls {
            // The URL itself is not echoed: it could carry credentials.
            let ok = reqwest::Url::parse(u).is_ok_and(|url| {
                url.scheme() == "https"
                    && url.host_str().is_some()
                    && url.username().is_empty()
                    && url.password().is_none()
            });
            if !ok {
                return invalid(format!(
                    "known_services '{}': urls must be https URLs without user info",
                    s.name
                ));
            }
        }
    }
    Ok(())
}

/// Configuration of the client service, evaluation, distribution and
/// background jobs (table `[service]`).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct ServiceConfig {
    /// Maximum size of the signed batch payload in bytes.
    pub max_push_bytes: usize,
    /// Maximum signals per batch.
    pub max_signals_per_batch: usize,
    /// `PushSignals` calls per minute and client (sustained rate).
    pub push_per_minute: u32,
    /// Burst of `PushSignals` calls per client.
    pub push_burst: u32,
    /// Verification cost budget: signature verifications per minute and client.
    pub verify_per_minute: u32,
    /// Burst of the verification cost budget.
    pub verify_burst: u32,
    /// Minimum interval between two abuse reports (trust deduction, audit) per client.
    #[serde(deserialize_with = "de_duration")]
    pub abuse_report_interval: Duration,
    /// Permitted deviation of `observed_at` from master time (+/-).
    #[serde(deserialize_with = "de_duration")]
    pub signal_window: Duration,
    /// Highest permitted `severity` of a signal.
    pub max_severity: u32,
    /// Allowlist hits per batch from which the client loses trust.
    pub abuse_allowlist_hits: u32,
    /// Validity (`valid_until`) of snapshots, deltas and control information.
    #[serde(deserialize_with = "de_duration")]
    pub blocklist_valid_for: Duration,
    /// Interval in which a stream renews the snapshot (must be < `blocklist_valid_for`).
    #[serde(deserialize_with = "de_duration")]
    pub snapshot_renew_interval: Duration,
    /// Interval of the control information and the status check of running streams.
    #[serde(deserialize_with = "de_duration")]
    pub control_interval: Duration,
    /// Maximum decisions in a snapshot (lowest scores are dropped first).
    pub snapshot_max_entries: usize,
    /// Capacity of the decision bus per zone.
    pub bus_capacity: usize,
    /// Maximum TTL of manual blocks/allows.
    #[serde(deserialize_with = "de_duration")]
    pub manual_max_ttl: Duration,
    /// Maximum TTL of broad admin blocks (`ADMIN_WIDE`).
    #[serde(deserialize_with = "de_duration")]
    pub admin_wide_max_ttl: Duration,
    /// Maximum number of concurrently active broad admin blocks (actions, not
    /// partial decisions) per zone.
    pub max_admin_wide_blocks: usize,
    /// Shortest prefix length without admin exception (IPv4); only 24..=32.
    pub prefix_width_v4: u8,
    /// Shortest prefix length without admin exception (IPv6); only 64..=128.
    pub prefix_width_v6: u8,
    /// Absolute floor for admin blocks (IPv4); only 16..=`prefix_width_v4`.
    pub admin_floor_v4: u8,
    /// Absolute floor for admin blocks (IPv6); only 32..=`prefix_width_v6`.
    pub admin_floor_v6: u8,
    /// Maximum number of partial prefixes into which a manual block may be split.
    pub max_block_parts: usize,
    /// Interval: remove expired decisions.
    #[serde(deserialize_with = "de_duration")]
    pub expire_interval: Duration,
    /// Interval: compact the decision log.
    #[serde(deserialize_with = "de_duration")]
    pub compact_interval: Duration,
    /// Interval: cleanup (replay state, strikes, score boards, audit).
    #[serde(deserialize_with = "de_duration")]
    pub prune_interval: Duration,
    /// Interval: write trust values back to the database.
    #[serde(deserialize_with = "de_duration")]
    pub trust_flush_interval: Duration,
    /// Retention of seen batch IDs (must be >= 2 x `signal_window`).
    #[serde(deserialize_with = "de_duration")]
    pub seen_batch_retention: Duration,
    /// Window in which an already seen `signal_id` of the same client is discarded as a duplicate.
    #[serde(deserialize_with = "de_duration")]
    pub signal_dedup_window: Duration,
    /// Maximum remembered `signal_id`s per client (oldest are dropped first).
    pub signal_dedup_capacity: usize,
    /// Retention of strikes after expiry of the last decision.
    #[serde(deserialize_with = "de_duration")]
    pub strike_retention: Duration,
    /// Retention of audit events.
    #[serde(deserialize_with = "de_duration")]
    pub audit_retention: Duration,
    /// Concurrent subscribe streams per client (above this the oldest is ended).
    pub max_streams_per_client: usize,
    /// Concurrent subscribe streams in total (above this `resource_exhausted`).
    pub max_streams_total: usize,
    /// `Subscribe` calls per minute and client (sustained rate).
    pub subscribe_per_minute: u32,
    /// Burst of `Subscribe` calls per client.
    pub subscribe_burst: u32,
    /// `Heartbeat` calls per minute and client (sustained rate).
    pub heartbeat_per_minute: u32,
    /// Burst of `Heartbeat` calls per client.
    pub heartbeat_burst: u32,
    /// Minimum interval between two certificate renewals of a client/bouncer.
    #[serde(deserialize_with = "de_duration")]
    pub cert_renew_min_interval: Duration,
    /// How long after a renewal the previous certificate serial number remains
    /// valid (at the latest until the first connection with the new serial number).
    #[serde(deserialize_with = "de_duration")]
    pub prev_cert_grace: Duration,
    /// The master's server certificate is reissued as soon as its
    /// remaining lifetime falls below this value.
    #[serde(deserialize_with = "de_duration")]
    pub server_cert_renew_before: Duration,
    /// Interval for checking the server certificate (in addition to the check at startup).
    #[serde(deserialize_with = "de_duration")]
    pub server_cert_check_interval: Duration,
}

impl Default for ServiceConfig {
    fn default() -> Self {
        Self {
            max_push_bytes: 1024 * 1024,
            max_signals_per_batch: 500,
            push_per_minute: 60,
            push_burst: 20,
            verify_per_minute: 60,
            verify_burst: 20,
            abuse_report_interval: d_secs(300),
            signal_window: d_secs(600),
            max_severity: 10,
            abuse_allowlist_hits: 10,
            blocklist_valid_for: d_secs(3_600),
            snapshot_renew_interval: d_secs(1_800),
            control_interval: d_secs(300),
            snapshot_max_entries: 100_000,
            bus_capacity: 1_024,
            manual_max_ttl: d_secs(30 * 86_400),
            admin_wide_max_ttl: d_secs(7 * 86_400),
            max_admin_wide_blocks: 20,
            prefix_width_v4: 24,
            prefix_width_v6: 64,
            admin_floor_v4: 16,
            admin_floor_v6: 32,
            max_block_parts: 64,
            expire_interval: d_secs(10),
            compact_interval: d_secs(300),
            prune_interval: d_secs(600),
            trust_flush_interval: d_secs(60),
            seen_batch_retention: d_secs(3_600),
            signal_dedup_window: d_secs(3_600),
            signal_dedup_capacity: 10_000,
            strike_retention: d_secs(30 * 86_400),
            audit_retention: d_secs(90 * 86_400),
            max_streams_per_client: 2,
            max_streams_total: 20_000,
            subscribe_per_minute: 10,
            subscribe_burst: 5,
            heartbeat_per_minute: 12,
            heartbeat_burst: 4,
            cert_renew_min_interval: d_secs(600),
            prev_cert_grace: d_secs(24 * 3_600),
            server_cert_renew_before: d_secs(30 * 86_400),
            server_cert_check_interval: d_secs(6 * 3_600),
        }
    }
}

impl ServiceConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let pos = |name: &str, v: u64| {
            if v == 0 {
                invalid(format!("service.{name} must be > 0"))
            } else {
                Ok(())
            }
        };
        pos("max_push_bytes", self.max_push_bytes as u64)?;
        if self.max_push_bytes > 16 * 1024 * 1024 {
            return invalid("service.max_push_bytes must be <= 16 MiB");
        }
        pos("max_signals_per_batch", self.max_signals_per_batch as u64)?;
        pos("push_per_minute", u64::from(self.push_per_minute))?;
        pos("push_burst", u64::from(self.push_burst))?;
        pos("verify_per_minute", u64::from(self.verify_per_minute))?;
        pos("verify_burst", u64::from(self.verify_burst))?;
        pos("abuse_allowlist_hits", u64::from(self.abuse_allowlist_hits))?;
        pos("snapshot_max_entries", self.snapshot_max_entries as u64)?;
        pos("bus_capacity", self.bus_capacity as u64)?;
        pos("max_block_parts", self.max_block_parts as u64)?;
        pos("signal_dedup_capacity", self.signal_dedup_capacity as u64)?;
        pos("max_streams_per_client", self.max_streams_per_client as u64)?;
        pos("max_streams_total", self.max_streams_total as u64)?;
        pos("subscribe_per_minute", u64::from(self.subscribe_per_minute))?;
        pos("subscribe_burst", u64::from(self.subscribe_burst))?;
        pos("heartbeat_per_minute", u64::from(self.heartbeat_per_minute))?;
        pos("heartbeat_burst", u64::from(self.heartbeat_burst))?;
        for (name, d) in [
            ("abuse_report_interval", self.abuse_report_interval),
            ("signal_window", self.signal_window),
            ("blocklist_valid_for", self.blocklist_valid_for),
            ("snapshot_renew_interval", self.snapshot_renew_interval),
            ("control_interval", self.control_interval),
            ("manual_max_ttl", self.manual_max_ttl),
            ("admin_wide_max_ttl", self.admin_wide_max_ttl),
            ("expire_interval", self.expire_interval),
            ("compact_interval", self.compact_interval),
            ("prune_interval", self.prune_interval),
            ("trust_flush_interval", self.trust_flush_interval),
            ("seen_batch_retention", self.seen_batch_retention),
            ("signal_dedup_window", self.signal_dedup_window),
            ("strike_retention", self.strike_retention),
            ("audit_retention", self.audit_retention),
            ("prev_cert_grace", self.prev_cert_grace),
            ("server_cert_renew_before", self.server_cert_renew_before),
            (
                "server_cert_check_interval",
                self.server_cert_check_interval,
            ),
        ] {
            if d.is_zero() {
                return invalid(format!("service.{name} must be > 0"));
            }
        }
        if self.snapshot_renew_interval >= self.blocklist_valid_for
            || self.control_interval >= self.blocklist_valid_for
        {
            return invalid(
                "service.snapshot_renew_interval and control_interval must be shorter than blocklist_valid_for",
            );
        }
        if self.seen_batch_retention < self.signal_window * 2 {
            return invalid("service.seen_batch_retention must be >= 2 x signal_window");
        }
        if self.admin_wide_max_ttl > self.manual_max_ttl {
            return invalid("service.admin_wide_max_ttl must be <= manual_max_ttl");
        }
        self.prefix_limits()?;
        Ok(())
    }

    /// Prefix limits for decisions (only narrower values than the defaults are allowed).
    pub fn prefix_limits(&self) -> Result<swarmblock_core::net::PrefixLimits, ConfigError> {
        swarmblock_core::net::PrefixLimits::new(
            self.prefix_width_v4,
            self.prefix_width_v6,
            self.admin_floor_v4,
            self.admin_floor_v6,
        )
        .map_err(|e| ConfigError::Invalid(format!("service prefix limits: {e}")))
    }
}

/// Peering (master <-> master, TECH_STACK 1.3 "Data flows", 5.2 "Signal integrity and origin",
/// 5.7 "Local decision authority and peer evaluation"), table `[peer]`. The
/// peer listener itself is enabled via `peer_listen` (top level).
#[derive(Debug, Clone, Deserialize)]
#[serde(default)]
pub struct PeerConfig {
    /// Public `host:port` of the peer listener (required for `peer export`).
    pub public_endpoint: Option<String>,
    /// TLS server name in the peer offer (default: first entry of `server_names`).
    pub tls_server_name: Option<String>,
    /// Maximum number of hops of an incoming decision (hop limit, 5.7); more is discarded.
    pub hop_limit: usize,
    /// Validity period of outgoing envelopes (`valid_until - valid_from`).
    #[serde(deserialize_with = "de_duration")]
    pub envelope_validity: Duration,
    /// Permitted lead time of `valid_from` relative to the own clock.
    #[serde(deserialize_with = "de_duration")]
    pub clock_skew_tolerance: Duration,
    /// Maximum size of a peer message (payload) in bytes (cap for
    /// `rate_limits.max_message_bytes` per peer).
    pub max_message_bytes: usize,
    /// Default rate limit per peer: messages per minute (sustained rate).
    pub messages_per_minute: u32,
    /// Default burst per peer.
    pub message_burst: u32,
    /// Default verification cost budget per peer: signature verifications per minute.
    pub verify_per_minute: u32,
    /// Burst of the verification cost budget.
    pub verify_burst: u32,
    /// Smallest waiting time between two connection attempts (backoff).
    #[serde(deserialize_with = "de_duration")]
    pub dial_backoff_min: Duration,
    /// Largest waiting time between two connection attempts.
    #[serde(deserialize_with = "de_duration")]
    pub dial_backoff_max: Duration,
    /// Retention of the `peer_inbox` incoming queue.
    #[serde(deserialize_with = "de_duration")]
    pub inbox_retention: Duration,
    /// Minimum interval between two audit entries per peer and rejection reason.
    #[serde(deserialize_with = "de_duration")]
    pub audit_throttle: Duration,
    /// Default source limit per peer: newly adopted decisions per hour (5.7).
    pub source_max_new_per_hour: u32,
    /// Default source limit per peer: covered address units of active
    /// decisions (IPv4 /32 = 1, /24 = 256; IPv6 at most 256 per entry).
    pub source_max_covered: u64,
    /// Trust deduction of a peer if a decision adopted from it is
    /// discarded or removed locally.
    pub trust_penalty: f64,
    /// Trust increase of a peer per locally confirmed decision.
    pub trust_gain: f64,
    /// Cap of the automatic trust increase.
    pub trust_cap: f64,
    /// Floor of the automatic trust deduction.
    pub trust_floor: f64,
    /// Interval of the periodic sync of outgoing decisions to peers.
    #[serde(deserialize_with = "de_duration")]
    pub forward_interval: Duration,
    /// Retention of withdrawn or expired foreign decisions
    /// (dedup, auditability).
    #[serde(deserialize_with = "de_duration")]
    pub decision_retention: Duration,
    /// Maximum number of rows per peer in the `peer_inbox` incoming queue; above this
    /// the peer's oldest rows are evicted.
    pub inbox_max_rows_per_peer: usize,
    /// Maximum number of concurrently collected quorum contributions per direct sender
    /// and zone; further contributions from this sender are rejected.
    pub quorum_max_per_sender: usize,
    /// Maximum number of concurrently collected quorum contributions per vote
    /// (`operator_id` or origin master) and zone.
    pub quorum_max_per_voter: usize,
    /// Minimum interval between two trust deductions per peer due to incoming
    /// decisions that are discarded locally (allowlist, own client, local allow).
    #[serde(deserialize_with = "de_duration")]
    pub trust_penalty_interval: Duration,
    /// Maximum number of entries of an incoming `AggregateBatch` (larger ones are
    /// discarded before signature verification) and of an outgoing batch.
    pub aggregate_max_batch: usize,
    /// Maximum number of concurrently held foreign aggregates per peer (memory limit).
    pub aggregate_max_entries_per_peer: usize,
    /// Minimum interval between two outgoing aggregate transmissions per peer.
    #[serde(deserialize_with = "de_duration")]
    pub aggregate_send_interval: Duration,
    /// How long the revocation of a (still) unknown decision is kept as a tombstone,
    /// so that a late-arriving decision is rejected.
    #[serde(deserialize_with = "de_duration")]
    pub revocation_tombstone_ttl: Duration,
}

impl Default for PeerConfig {
    fn default() -> Self {
        Self {
            public_endpoint: None,
            tls_server_name: None,
            hop_limit: 3,
            envelope_validity: d_secs(300),
            clock_skew_tolerance: d_secs(60),
            max_message_bytes: 1024 * 1024,
            messages_per_minute: 600,
            message_burst: 100,
            verify_per_minute: 600,
            verify_burst: 100,
            dial_backoff_min: d_secs(1),
            dial_backoff_max: d_secs(60),
            inbox_retention: d_secs(7 * 86_400),
            audit_throttle: d_secs(60),
            source_max_new_per_hour: 100,
            source_max_covered: 65_536,
            trust_penalty: 0.1,
            trust_gain: 0.02,
            trust_cap: 0.8,
            trust_floor: 0.0,
            forward_interval: d_secs(30),
            decision_retention: d_secs(7 * 86_400),
            inbox_max_rows_per_peer: 10_000,
            quorum_max_per_sender: 1_000,
            quorum_max_per_voter: 1_000,
            trust_penalty_interval: d_secs(600),
            aggregate_max_batch: 256,
            aggregate_max_entries_per_peer: 1_000,
            aggregate_send_interval: d_secs(300),
            revocation_tombstone_ttl: d_secs(48 * 3_600),
        }
    }
}

impl PeerConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ep) = &self.public_endpoint {
            let ok = !ep.is_empty()
                && ep.len() <= MAX_ENDPOINT_LEN
                && ep.bytes().all(|b| b.is_ascii_graphic())
                && ep
                    .rsplit_once(':')
                    .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0));
            if !ok {
                return invalid("peer.public_endpoint must be host:port (max 255 ASCII chars)");
            }
        }
        if let Some(n) = &self.tls_server_name {
            if n.parse::<IpAddr>().is_err() && !valid_dns_name(n) {
                return invalid("peer.tls_server_name is neither IP nor DNS name");
            }
        }
        if !(1..=16).contains(&self.hop_limit) {
            return invalid("peer.hop_limit must be between 1 and 16");
        }
        for (name, d) in [
            ("envelope_validity", self.envelope_validity),
            ("dial_backoff_min", self.dial_backoff_min),
            ("dial_backoff_max", self.dial_backoff_max),
            ("inbox_retention", self.inbox_retention),
            ("audit_throttle", self.audit_throttle),
            ("forward_interval", self.forward_interval),
            ("decision_retention", self.decision_retention),
            ("trust_penalty_interval", self.trust_penalty_interval),
            ("aggregate_send_interval", self.aggregate_send_interval),
            ("revocation_tombstone_ttl", self.revocation_tombstone_ttl),
        ] {
            if d.is_zero() {
                return invalid(format!("peer.{name} must be > 0"));
            }
        }
        if self.dial_backoff_min > self.dial_backoff_max {
            return invalid("peer.dial_backoff_min must be <= dial_backoff_max");
        }
        if self.max_message_bytes == 0 || self.max_message_bytes > 16 * 1024 * 1024 {
            return invalid("peer.max_message_bytes must be between 1 and 16 MiB");
        }
        for (name, v) in [
            ("messages_per_minute", self.messages_per_minute),
            ("message_burst", self.message_burst),
            ("verify_per_minute", self.verify_per_minute),
            ("verify_burst", self.verify_burst),
            ("source_max_new_per_hour", self.source_max_new_per_hour),
        ] {
            if v == 0 {
                return invalid(format!("peer.{name} must be > 0"));
            }
        }
        if self.source_max_covered == 0 {
            return invalid("peer.source_max_covered must be > 0");
        }
        for (name, v) in [
            ("inbox_max_rows_per_peer", self.inbox_max_rows_per_peer),
            ("quorum_max_per_sender", self.quorum_max_per_sender),
            ("quorum_max_per_voter", self.quorum_max_per_voter),
            ("aggregate_max_batch", self.aggregate_max_batch),
            (
                "aggregate_max_entries_per_peer",
                self.aggregate_max_entries_per_peer,
            ),
        ] {
            if v == 0 {
                return invalid(format!("peer.{name} must be > 0"));
            }
        }
        for (name, v) in [
            ("trust_penalty", self.trust_penalty),
            ("trust_gain", self.trust_gain),
            ("trust_cap", self.trust_cap),
            ("trust_floor", self.trust_floor),
        ] {
            if !v.is_finite() || v < 0.0 {
                return invalid(format!("peer.{name} must be a finite number >= 0"));
            }
        }
        if self.trust_floor > self.trust_cap {
            return invalid("peer.trust_floor must be <= peer.trust_cap");
        }
        Ok(())
    }
}

/// Community role (TECH_STACK 2.4 "Community master", 5.8), table `[community]`: the master
/// issues a key directory of its sub-masters and distributes it to peers with role
/// `downstream_submaster`, and forms the independence quorum `k_c` together with the
/// canary stage and dispute handling. `auto_dispute` also applies on sub-masters.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct CommunityConfig {
    /// Role `community` active.
    pub enabled: bool,
    /// Validity period of an issued directory; after half of it
    /// it is reissued.
    #[serde(deserialize_with = "de_duration")]
    pub directory_validity: Duration,
    /// Minimum number of independent operators (`operator_id`) without `single_source`.
    pub k_c: u32,
    /// Threshold `t_c` for the sum of the weighted votes.
    pub t_c: f64,
    /// Time window in which contributions count together.
    #[serde(deserialize_with = "de_duration")]
    pub window: Duration,
    /// Maximum weight of a single vote (must be less than `t_c`: no
    /// single party alone forms a quorum).
    pub max_weight_per_vote: f64,
    /// Maximum weight of a contribution with `single_source = true`.
    pub single_source_weight: f64,
    /// Maximum number of concurrently collected candidate contributions (memory limit).
    pub max_candidates: usize,
    /// Maximum number of concurrently active community decisions (memory limit).
    pub max_decisions: usize,
    /// Maximum TTL of a community decision.
    #[serde(deserialize_with = "de_duration")]
    pub max_ttl: Duration,
    /// Observation period of the canary stage (`action = observe`) before promotion
    /// (at least 10 minutes; counted from the verified delivery to a
    /// canary peer, if `canary_required`).
    #[serde(deserialize_with = "de_duration")]
    pub canary_period: Duration,
    /// Promotion only if at least one canary peer has demonstrably received the observe
    /// version (dispatch log); otherwise it waits and raises an alarm.
    pub canary_required: bool,
    /// Floor for `canary_period`. Only tests set it smaller programmatically;
    /// it cannot be set from the configuration file.
    #[serde(skip)]
    pub canary_period_min: Duration,
    /// Time-limited distribution pause after a single dispute.
    #[serde(deserialize_with = "de_duration")]
    pub dispute_pause: Duration,
    /// Maximum total duration of the pause per decision, counted from the first dispute
    /// (further disputes do not extend the pause beyond this).
    #[serde(deserialize_with = "de_duration")]
    pub dispute_pause_max: Duration,
    /// Minimum trust of a sub-master whose disputes may pause the decision
    /// (lower trust: the dispute is rejected).
    pub dispute_min_trust: f64,
    /// Minimum number of independent operators forming a dispute quorum (withdraws the
    /// decision); also the number of confirming reports after which a dispute counts as
    /// false. Between 2 and `k_c`: fewer disputers than reporters
    /// must not withdraw a decision.
    pub k_dispute: u32,
    /// Threshold for the sum of the weighted disputes of a dispute quorum or
    /// of the confirmations (must be greater than `max_weight_per_vote`).
    pub t_dispute: f64,
    /// Maximum number of disputes per `operator_id` and hour.
    pub dispute_max_per_hour: u32,
    /// Sub-master: on a local allowlist/allow match of a received
    /// community decision, automatically send a dispute.
    pub auto_dispute: bool,
    /// Community allowlist (CIDR list; protection against cutting, 5.8): addresses from it
    /// never become community decisions.
    pub allowlist: Vec<String>,
    /// File with further networks of the community allowlist (one CIDR per line,
    /// `#` starts a comment). It is re-read periodically.
    pub allowlist_file: Option<std::path::PathBuf>,
    /// Maximum number of newly created community decisions per hour (in total).
    pub max_new_per_hour: u32,
    /// Maximum number of newly created community decisions per hour in which an
    /// operator (`operator_id`) is involved.
    pub max_new_per_operator_per_hour: u32,
    /// Maximum number of covered address units of all active community decisions
    /// (IPv4 /32 = 1, /24 = 256).
    pub max_covered_addresses: u64,
    /// Block period for a target after withdrawal by a dispute quorum: new
    /// candidates for it are rejected.
    #[serde(deserialize_with = "de_duration")]
    pub withdraw_cooldown: Duration,
    /// Contributors (sub-masters of the participating operators) of a decision
    /// withdrawn by dispute quorum that was not confirmed receive a (throttled)
    /// trust deduction.
    pub penalize_contributors_on_withdraw: bool,
}

impl Default for CommunityConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            directory_validity: d_secs(7 * 86_400),
            k_c: 3,
            t_c: 1.0,
            window: d_secs(3_600),
            max_weight_per_vote: 0.6,
            single_source_weight: 0.1,
            max_candidates: 10_000,
            max_decisions: 10_000,
            max_ttl: d_secs(86_400),
            canary_period: d_secs(3_600),
            canary_required: true,
            canary_period_min: d_secs(600),
            dispute_pause: d_secs(1_800),
            dispute_pause_max: d_secs(86_400),
            dispute_min_trust: 0.2,
            k_dispute: 3,
            t_dispute: 0.8,
            dispute_max_per_hour: 10,
            auto_dispute: true,
            allowlist: Vec::new(),
            allowlist_file: None,
            max_new_per_hour: 200,
            max_new_per_operator_per_hour: 50,
            max_covered_addresses: 20_000,
            withdraw_cooldown: d_secs(86_400),
            penalize_contributors_on_withdraw: true,
        }
    }
}

impl CommunityConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if self.directory_validity < Duration::from_secs(60) {
            return invalid("community.directory_validity must be >= 60s");
        }
        if self.k_c < 2 {
            return invalid("community.k_c must be >= 2 (no single operator may form a quorum)");
        }
        if self.k_dispute < 2 {
            return invalid("community.k_dispute must be >= 2 (no single operator may withdraw)");
        }
        if self.k_dispute > self.k_c {
            return invalid(
                "community.k_dispute must be <= community.k_c (fewer disputers than reporters \
                 must not withdraw a decision, but never more are required)",
            );
        }
        if !self.dispute_min_trust.is_finite() || self.dispute_min_trust < 0.0 {
            return invalid("community.dispute_min_trust must be a finite number >= 0");
        }
        for (name, v) in [
            ("t_c", self.t_c),
            ("max_weight_per_vote", self.max_weight_per_vote),
            ("t_dispute", self.t_dispute),
        ] {
            if !v.is_finite() || v <= 0.0 {
                return invalid(format!("community.{name} must be a finite number > 0"));
            }
        }
        if !self.single_source_weight.is_finite() || self.single_source_weight < 0.0 {
            return invalid("community.single_source_weight must be a finite number >= 0");
        }
        if self.max_weight_per_vote >= self.t_c {
            return invalid(
                "community.max_weight_per_vote must be < community.t_c (a single vote must \
                 never reach the threshold alone)",
            );
        }
        if self.t_dispute <= self.max_weight_per_vote {
            return invalid(
                "community.t_dispute must be > community.max_weight_per_vote (a single dispute \
                 must never reach the threshold alone)",
            );
        }
        if self.canary_period < self.canary_period_min {
            return invalid(format!(
                "community.canary_period must be >= {}s",
                self.canary_period_min.as_secs()
            ));
        }
        if self.dispute_pause_max < self.dispute_pause {
            return invalid("community.dispute_pause_max must be >= community.dispute_pause");
        }
        for (name, d) in [
            ("window", self.window),
            ("max_ttl", self.max_ttl),
            ("canary_period", self.canary_period),
            ("dispute_pause", self.dispute_pause),
            ("dispute_pause_max", self.dispute_pause_max),
            ("withdraw_cooldown", self.withdraw_cooldown),
        ] {
            if d < Duration::from_secs(1) {
                return invalid(format!("community.{name} must be >= 1s"));
            }
        }
        for (name, n) in [
            ("max_candidates", self.max_candidates),
            ("max_decisions", self.max_decisions),
            (
                "max_new_per_hour",
                usize::try_from(self.max_new_per_hour).unwrap_or(usize::MAX),
            ),
            (
                "max_new_per_operator_per_hour",
                usize::try_from(self.max_new_per_operator_per_hour).unwrap_or(usize::MAX),
            ),
            (
                "max_covered_addresses",
                usize::try_from(self.max_covered_addresses).unwrap_or(usize::MAX),
            ),
            (
                "dispute_max_per_hour",
                usize::try_from(self.dispute_max_per_hour).unwrap_or(usize::MAX),
            ),
        ] {
            if n == 0 {
                return invalid(format!("community.{name} must be >= 1"));
            }
        }
        parse_nets("community.allowlist", &self.allowlist)?;
        Ok(())
    }

    /// Is the community allowlist unmaintained (neither `allowlist` nor `allowlist_file`)?
    /// Then only the built-in list of reserved/private networks protects.
    #[must_use]
    pub fn allowlist_unconfigured(&self) -> bool {
        self.allowlist.is_empty() && self.allowlist_file.is_none()
    }

    /// All networks of the community allowlist (list and file).
    ///
    /// # Errors
    /// Invalid entry or unreadable file.
    pub fn allowlist_nets(&self) -> Result<Vec<ipnet::IpNet>, ConfigError> {
        let mut entries = self.allowlist.clone();
        if let Some(path) = &self.allowlist_file {
            let text = crate::util::read_regular_file_to_string(path, MAX_ALLOWLIST_FILE_BYTES)
                .map_err(|e| {
                    ConfigError::Invalid(format!(
                        "community.allowlist_file {}: {e}",
                        path.display()
                    ))
                })?;
            entries.extend(
                text.lines()
                    .map(|l| l.split('#').next().unwrap_or("").trim())
                    .filter(|l| !l.is_empty())
                    .map(str::to_owned),
            );
        }
        parse_nets("community.allowlist", &entries)
    }
}

/// Parses a CIDR list (single addresses are allowed as /32 or /128).
fn parse_nets(name: &str, list: &[String]) -> Result<Vec<ipnet::IpNet>, ConfigError> {
    list.iter()
        .map(|n| {
            n.parse::<ipnet::IpNet>()
                .or_else(|_| n.parse::<IpAddr>().map(ipnet::IpNet::from))
                .map_err(|_| ConfigError::Invalid(format!("{name}: '{n}' is not a CIDR network")))
        })
        .collect()
}

/// Access master role (TECH_STACK 2.12 "Access master"), table `[access]`: accepts signals of small
/// masters (account = counting unit), issues enrollment tokens and reports the
/// quorum result to the community only. Only useful together with a peer of the role
/// `upstream_community`.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct AccessConfig {
    /// Role `access` active.
    pub enabled: bool,
    /// Zone in which the contributions of the accounts are evaluated (is created).
    pub zone_id: String,
    /// Public `host:port` of the client/data path listener (`grpc_listen`) through which
    /// small masters connect after joining (goes into the join response).
    pub data_endpoint: String,
    /// Peer ID of the community master whose key goes into the tokens; if not given,
    /// exactly one enabled `upstream_community` peer must exist.
    pub community_peer: Option<String>,
    /// Validity of an enrollment token.
    #[serde(deserialize_with = "de_duration")]
    pub token_ttl: Duration,
    /// Floor for `token_ttl`. Only tests set it smaller programmatically; from the
    /// configuration file it cannot be set.
    #[serde(skip)]
    pub token_ttl_min: Duration,
    /// Share of the total lifetime below which the small master renews its
    /// `small_setup` certificate. Only tests change it; it cannot be set from the
    /// configuration file.
    #[serde(skip)]
    pub renew_fraction: f64,
    /// Maximum number of open (not redeemed) tokens per account.
    pub max_open_tokens: u32,
    /// Maximum number of registered (not revoked) keys per account.
    pub max_keys_per_account: u32,
    /// Grace period of new keys: until then only minimum weight.
    #[serde(deserialize_with = "de_duration")]
    pub key_grace: Duration,
    /// Trust weight of a key during the grace period (minimum weight).
    pub grace_weight: f64,
    /// Starting trust of a new account.
    pub initial_trust: f64,
    /// Cap of the account trust.
    pub max_trust: f64,
    /// Minimum number of independent accounts for a quorum without `single_source` (>= 2).
    pub min_accounts: u32,
    /// Rate limit per account: decisions per minute.
    pub account_decisions_per_minute: u32,
    /// Rate limit per account: burst.
    pub account_decision_burst: u32,
    /// Source limit per account: new targets per hour.
    pub account_new_targets_per_hour: u32,
    /// Retention period of the block entries (`access_bans`); not set: unlimited.
    #[serde(deserialize_with = "de_opt_duration")]
    pub ban_retention: Option<Duration>,
    /// ASN bonus per vote (hook; without an ASN database it has no effect, default 0).
    pub asn_bonus: f64,
    /// Public portal for self-registration and token issuance (`[access.portal]`).
    pub portal: PortalConfig,
}

/// Encryption of the connection to the SMTP relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SmtpTls {
    /// Plaintext connection, then `STARTTLS` (mandatory; without success nothing is sent).
    Starttls,
    /// Implicit TLS (SMTPS, usually port 465).
    Implicit,
}

/// SMTP relay of the operator (`[access.portal.smtp]`). The connection is always
/// encrypted; the relay's certificate is always checked (web PKI roots, plus
/// optionally `ca_file`). TLS 1.3 with `X25519MLKEM768` is preferred, a classical
/// fallback is allowed (5.11, best effort).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SmtpConfig {
    /// Host name of the relay (also the name expected in the certificate).
    pub host: String,
    /// Port.
    pub port: u16,
    /// `starttls` or `implicit`.
    pub tls: SmtpTls,
    /// User name (login via `PLAIN`/`LOGIN` over the encrypted connection).
    #[serde(default)]
    pub username: Option<String>,
    /// File with the password (permissions 0600, no rights for group/others).
    #[serde(default)]
    pub password_file: Option<PathBuf>,
    /// Sender address (`From`), e.g. `swarmblock <noreply@example.org>`.
    pub from: String,
    /// Additional trust anchors (PEM) for a relay with a private CA.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Time limit per SMTP operation.
    #[serde(default = "default_smtp_timeout", deserialize_with = "de_duration")]
    pub timeout: Duration,
}

fn default_smtp_timeout() -> Duration {
    Duration::from_secs(30)
}

fn default_oidc_scopes() -> Vec<String> {
    vec!["openid".to_owned(), "email".to_owned()]
}

/// OIDC providers for login at the access portal (`[[access.portal.oidc]]`, any number).
/// Only providers with OIDC discovery (Google, Microsoft Entra, GitLab, Keycloak, ...). GitHub
/// does not belong here: it offers no OIDC for user logins, only OAuth2.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OidcProviderConfig {
    /// Slug `[a-z0-9-]` (1 to 32 characters): unique, part of the URLs
    /// (`/oidc/<name>/start`, callback `{public_url}/oidc/<name>/callback`) and button label.
    pub name: String,
    /// Issuer URL (`https://...`); `.well-known/openid-configuration` is located under it.
    pub issuer_url: String,
    /// Client ID at this provider.
    pub client_id: String,
    /// File with the client secret (one line; regular file only, limited size). The
    /// secret is never stored in the configuration, in logs or in the audit.
    pub client_secret_file: PathBuf,
    /// Requested scopes; `openid` is required, `email` is needed for the login.
    #[serde(default = "default_oidc_scopes")]
    pub scopes: Vec<String>,
    /// Allowed e-mail domains of this provider: domains exactly as written (`example.com`,
    /// without subdomains), or only `"*"` for all domains. Required field, no default value.
    /// `"*"` only for providers that really verify addresses (e.g. Google for gmail.com).
    pub allowed_email_domains: Vec<String>,
    /// Trusts this provider to verify addresses, even if it does not return `email_verified` or
    /// returns it as `false` (e.g. Microsoft Entra ID). Only with a concrete domain list,
    /// never with `"*"`; intended only for own company tenants.
    #[serde(default)]
    pub trust_unverified_email: bool,
    /// Whether this provider connects via the environment variables `HTTP(S)_PROXY` (default:
    /// off, direct connection). With a proxy, the proxy resolves the target addresses; the
    /// protection against internal addresses (SSRF) then lies with the proxy, not the master.
    #[serde(default)]
    pub use_proxy: bool,
}

/// Normalizes a domain like the e-mail addresses (IDNA, lowercase); `None` if it is
/// not a valid domain.
pub(crate) fn normalize_email_domain(raw: &str) -> Option<String> {
    parse_email(&format!("user@{raw}"), &CanonRules::default()).map(|p| p.domain)
}

impl OidcProviderConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        let name_ok = !self.name.is_empty()
            && self.name.len() <= 32
            && self
                .name
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !name_ok {
            return invalid(
                "access.portal.oidc.name must be a slug of [a-z0-9-] with 1 to 32 characters",
            );
        }
        let issuer = &self.issuer_url;
        let rest = issuer.strip_prefix("https://").unwrap_or("");
        if rest.is_empty()
            || issuer.len() > 255
            || !issuer.is_ascii()
            || issuer.contains(['?', '#', '@'])
            || issuer.chars().any(char::is_whitespace)
        {
            return invalid(format!(
                "access.portal.oidc '{}': issuer_url must be an https URL without query or fragment",
                self.name
            ));
        }
        if self.client_id.is_empty()
            || self.client_id.len() > 512
            || self.client_id.chars().any(char::is_control)
        {
            return invalid(format!(
                "access.portal.oidc '{}': client_id must be 1 to 512 characters",
                self.name
            ));
        }
        if self.client_secret_file.as_os_str().is_empty() {
            return invalid(format!(
                "access.portal.oidc '{}': client_secret_file is required",
                self.name
            ));
        }
        let scopes_ok = self.scopes.iter().all(|s| {
            !s.is_empty()
                && s.len() <= 64
                && !s.chars().any(|c| c.is_whitespace() || c.is_control())
        });
        if !scopes_ok || !self.scopes.iter().any(|s| s == "openid") {
            return invalid(format!(
                "access.portal.oidc '{}': scopes must contain \"openid\" and only plain scope names",
                self.name
            ));
        }
        self.validate_allowed_domains()
    }

    fn validate_allowed_domains(&self) -> Result<(), ConfigError> {
        let domains = &self.allowed_email_domains;
        if domains.is_empty() {
            return invalid(format!(
                "access.portal.oidc '{}': allowed_email_domains must not be empty",
                self.name
            ));
        }
        if domains.iter().any(|d| d == "*") {
            if domains.len() != 1 {
                return invalid(format!(
                    "access.portal.oidc '{}': \"*\" must be the only entry in allowed_email_domains",
                    self.name
                ));
            }
            if self.trust_unverified_email {
                return invalid(format!(
                    "access.portal.oidc[{}].trust_unverified_email requires a concrete allowed_email_domains list, not \"*\"",
                    self.name
                ));
            }
            return Ok(());
        }
        let mut seen: Vec<String> = Vec::with_capacity(domains.len());
        for d in domains {
            let Some(domain) = normalize_email_domain(d) else {
                return invalid(format!(
                    "access.portal.oidc '{}': allowed_email_domains entry '{d}' is not a valid domain",
                    self.name
                ));
            };
            if seen.contains(&domain) {
                return invalid(format!(
                    "access.portal.oidc '{}': allowed_email_domains entry '{d}' is listed more than once",
                    self.name
                ));
            }
            seen.push(domain);
        }
        Ok(())
    }
}

/// Public access portal (TECH_STACK 2.12 "Access master", 5.9 "Admin access, roles and sessions",
/// 5.11 "Post-quantum security"), table `[access.portal]`:
/// own HTTPS listener with server-rendered HTML without JavaScript.
#[derive(Debug, Clone, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct PortalConfig {
    /// Enable the portal (only together with `[access] enabled`).
    pub enabled: bool,
    /// Address of the public listener.
    pub listen: SocketAddr,
    /// Public address (`https://host[:port]`, without path): base of the links in the
    /// e-mails and the only allowed `Origin` of write requests.
    pub public_url: String,
    /// Server certificate (PEM chain, leaf first) from the public web PKI.
    pub cert_file: Option<PathBuf>,
    /// Private key (PEM, PKCS#8) for the certificate.
    pub key_file: Option<PathBuf>,
    /// Trusted reverse proxies (CIDR): only their `X-Forwarded-For` counts.
    pub trusted_proxies: Vec<String>,
    /// Validity of a login link.
    #[serde(deserialize_with = "de_duration")]
    pub link_ttl: Duration,
    /// Maximum duration of a portal session.
    #[serde(deserialize_with = "de_duration")]
    pub session_ttl: Duration,
    /// Idle timeout of a portal session.
    #[serde(deserialize_with = "de_duration")]
    pub session_idle: Duration,
    /// Domains for which dots in the local part are meaningless (canonicalization);
    /// `googlemail.com` always counts as an alias of `gmail.com`.
    pub dot_insensitive_domains: Vec<String>,
    /// `+tag` in the local part is an alias for all domains (canonicalization,
    /// TECH_STACK 6.7 "Access account").
    /// Note: e-mail identities do not prevent Sybil attacks in principle (an own
    /// domain with catch-all yields arbitrarily many addresses); the protection comes from quorum
    /// and trust (5.8), not from canonicalization.
    pub plus_insensitive: bool,
    /// Waiting time after a self-deletion before the same identity can register again
    /// (`0s` = no waiting time). Prevents an account from resetting its counters and grace
    /// periods by deleting and re-creating itself.
    #[serde(deserialize_with = "de_duration")]
    pub reregister_cooldown: Duration,
    /// File with disposable domains (one per line, `#` comment); subdomains are included.
    pub disposable_domains_file: Option<PathBuf>,
    /// Interval for checking the certificate and disposable-domain files for changes.
    #[serde(deserialize_with = "de_duration")]
    pub reload_interval: Duration,
    /// Concurrent connections in total.
    pub max_connections: usize,
    /// Concurrent connections per client IP (IPv6: /64).
    pub max_connections_per_ip: usize,
    /// Concurrently remembered portal sessions.
    pub max_sessions: usize,
    /// Length of the queue of outgoing e-mails.
    pub mail_queue: usize,
    /// Login links per client IP (IPv6: /64) and hour.
    pub link_ip_per_hour: u32,
    /// Login links per target address and hour.
    pub link_address_per_hour: u32,
    /// Login links per target domain and hour: alarm threshold only (metric + throttled
    /// warning), never blocks (large providers legitimately have many users); `0` = off.
    pub link_domain_per_hour: u32,
    /// Login links per client network (IPv4 /24, IPv6 /48) and hour.
    pub link_net_per_hour: u32,
    /// Outgoing login e-mails in total per hour (notifications count, but are
    /// never rejected).
    pub mail_per_hour: u32,
    /// Enrollment tokens issued per account and hour.
    pub token_account_per_hour: u32,
    /// Enrollment tokens issued per client IP and hour.
    pub token_ip_per_hour: u32,
    /// Requests per client IP and minute (all pages).
    pub request_ip_per_minute: u32,
    /// SMTP relay for the login links and notifications.
    pub smtp: Option<SmtpConfig>,
    /// OIDC providers (`[[access.portal.oidc]]`); none = no OIDC login.
    pub oidc: Vec<OidcProviderConfig>,
}

impl Default for PortalConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            listen: SocketAddr::from(([127, 0, 0, 1], 8445)),
            public_url: String::new(),
            cert_file: None,
            key_file: None,
            trusted_proxies: Vec::new(),
            link_ttl: d_secs(900),
            session_ttl: d_secs(8 * 3_600),
            session_idle: d_secs(1_800),
            dot_insensitive_domains: vec!["gmail.com".to_owned()],
            plus_insensitive: true,
            reregister_cooldown: d_secs(7 * 86_400),
            disposable_domains_file: None,
            reload_interval: d_secs(60),
            max_connections: 512,
            max_connections_per_ip: 32,
            max_sessions: 10_000,
            mail_queue: 256,
            link_ip_per_hour: 10,
            link_address_per_hour: 3,
            link_domain_per_hour: 60,
            link_net_per_hour: 60,
            mail_per_hour: 500,
            token_account_per_hour: 6,
            token_ip_per_hour: 20,
            request_ip_per_minute: 120,
            smtp: None,
            oidc: Vec::new(),
        }
    }
}

impl PortalConfig {
    /// Parsed `trusted_proxies`.
    pub fn trusted_proxy_nets(&self) -> Result<Vec<ipnet::IpNet>, ConfigError> {
        parse_nets("access.portal.trusted_proxies", &self.trusted_proxies)
    }

    /// Allowed `Origin` of write requests (`public_url`).
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.public_url
    }

    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            return Ok(());
        }
        let url = &self.public_url;
        let host = url.strip_prefix("https://").unwrap_or("");
        let host_ok = !host.is_empty()
            && !host.contains(['/', '?', '#', '@'])
            && host.rsplit_once(':').map_or_else(
                || valid_dns_name(host),
                |(h, p)| valid_dns_name(h) && p.parse::<u16>().is_ok_and(|p| p != 0),
            );
        if !host_ok
            || url.len() > 255
            || !url.is_ascii()
            || url.ends_with('/')
            || *url != url.to_ascii_lowercase()
        {
            return invalid(
                "access.portal.public_url must look like https://host[:port] (no path)",
            );
        }
        if self.cert_file.is_none() || self.key_file.is_none() {
            return invalid("access.portal.cert_file and access.portal.key_file are required");
        }
        let Some(smtp) = &self.smtp else {
            return invalid("access.portal.smtp is required (sign-in links are sent by e-mail)");
        };
        if !valid_dns_name(&smtp.host) || smtp.port == 0 {
            return invalid("access.portal.smtp.host must be a DNS name and port must be > 0");
        }
        if smtp.from.is_empty() || smtp.from.len() > 254 || smtp.from.chars().any(char::is_control)
        {
            return invalid("access.portal.smtp.from must be a mail address");
        }
        if smtp.username.is_some() != smtp.password_file.is_some() {
            return invalid("access.portal.smtp: username and password_file must be set together");
        }
        if smtp.timeout.is_zero() {
            return invalid("access.portal.smtp.timeout must be > 0");
        }
        self.trusted_proxy_nets()?;
        if self.link_ttl < Duration::from_secs(60) || self.link_ttl > Duration::from_secs(86_400) {
            return invalid("access.portal.link_ttl must be between 1m and 24h");
        }
        if self.session_ttl.is_zero()
            || self.session_idle.is_zero()
            || self.session_idle > self.session_ttl
            || self.session_ttl > Duration::from_secs(7 * 86_400)
        {
            return invalid(
                "access.portal.session_idle must be > 0 and <= session_ttl (at most 7d)",
            );
        }
        if self.reload_interval < Duration::from_secs(1) {
            return invalid("access.portal.reload_interval must be >= 1s");
        }
        if self.max_connections == 0
            || self.max_connections_per_ip == 0
            || self.max_sessions == 0
            || self.mail_queue == 0
            || [
                self.link_ip_per_hour,
                self.link_address_per_hour,
                self.link_net_per_hour,
                self.mail_per_hour,
                self.token_account_per_hour,
                self.token_ip_per_hour,
                self.request_ip_per_minute,
            ]
            .contains(&0)
        {
            return invalid("access.portal limits must be > 0");
        }
        if self.link_address_per_hour > MAX_LINKS_PER_ADDRESS {
            return invalid(format!(
                "access.portal.link_address_per_hour must be <= {MAX_LINKS_PER_ADDRESS} (open links per address); otherwise third parties can evict a valid link"
            ));
        }
        if self.reregister_cooldown > Duration::from_secs(365 * 86_400) {
            return invalid("access.portal.reregister_cooldown must be at most 365d");
        }
        for d in &self.dot_insensitive_domains {
            if !valid_dns_name(d) || d.bytes().any(|b| b.is_ascii_uppercase()) {
                return invalid(format!(
                    "access.portal.dot_insensitive_domains: '{d}' must be a lowercase ASCII domain"
                ));
            }
        }
        let mut names: Vec<&str> = Vec::new();
        for p in &self.oidc {
            p.validate()?;
            if names.contains(&p.name.as_str()) {
                return invalid(format!(
                    "access.portal.oidc: the name '{}' is used more than once",
                    p.name
                ));
            }
            names.push(&p.name);
        }
        Ok(())
    }
}

impl Default for AccessConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            zone_id: "access".to_owned(),
            data_endpoint: String::new(),
            community_peer: None,
            token_ttl: d_secs(3_600),
            token_ttl_min: d_secs(60),
            renew_fraction: 1.0 / 3.0,
            max_open_tokens: 3,
            max_keys_per_account: 3,
            key_grace: d_secs(86_400),
            grace_weight: 0.02,
            initial_trust: 0.1,
            max_trust: 0.9,
            min_accounts: 2,
            account_decisions_per_minute: 60,
            account_decision_burst: 120,
            account_new_targets_per_hour: 500,
            ban_retention: None,
            asn_bonus: 0.0,
            portal: PortalConfig::default(),
        }
    }
}

impl AccessConfig {
    fn validate(&self) -> Result<(), ConfigError> {
        if !self.enabled {
            if self.portal.enabled {
                return invalid("access.portal.enabled requires access.enabled");
            }
            return Ok(());
        }
        self.portal.validate()?;
        crate::store::validate_id(&self.zone_id)
            .or_else(|_| invalid::<()>("access.zone_id must match [a-z0-9-]{1,64}"))?;
        let data_ok = self.data_endpoint.len() <= 255
            && self.data_endpoint.bytes().all(|b| b.is_ascii_graphic())
            && self
                .data_endpoint
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0));
        if !data_ok {
            return invalid(
                "access.data_endpoint must be host:port (the public grpc_listen address)",
            );
        }
        if let Some(p) = &self.community_peer {
            if crate::store::validate_id(p).is_err() {
                return invalid("access.community_peer must match [a-z0-9-]{1,64}");
            }
        }
        if self.token_ttl < self.token_ttl_min || self.token_ttl > Duration::from_secs(86_400) {
            return invalid("access.token_ttl must be between 60s and 24h");
        }
        if self.max_open_tokens == 0 || self.max_keys_per_account == 0 {
            return invalid("access.max_open_tokens and access.max_keys_per_account must be > 0");
        }
        if self.min_accounts < 2 {
            return invalid("access.min_accounts must be >= 2 (one account is no quorum)");
        }
        for (name, v) in [
            ("grace_weight", self.grace_weight),
            ("initial_trust", self.initial_trust),
            ("max_trust", self.max_trust),
            ("asn_bonus", self.asn_bonus),
        ] {
            if !v.is_finite() || v < 0.0 {
                return invalid(format!("access.{name} must be a finite number >= 0"));
            }
        }
        if self.max_trust > 1.0 || self.initial_trust > self.max_trust {
            return invalid("access.initial_trust must be <= access.max_trust <= 1");
        }
        if self.grace_weight > self.initial_trust {
            return invalid("access.grace_weight must be <= access.initial_trust");
        }
        if self.ban_retention.is_some_and(|d| d.is_zero()) {
            return invalid("access.ban_retention must be > 0 (or unset for unlimited)");
        }
        if self.account_decisions_per_minute == 0
            || self.account_decision_burst == 0
            || self.account_new_targets_per_hour == 0
        {
            return invalid("access rate limits must be > 0");
        }
        Ok(())
    }
}

/// Configuration of the master.
#[derive(Debug, Clone, Deserialize)]
pub struct MasterConfig {
    /// Master ID (`[a-z0-9-]{1,64}`).
    pub master_id: String,
    /// Data directory (SQLite DB, keystore).
    pub data_dir: PathBuf,
    /// Listener for the client/bouncer data path (strict mTLS).
    pub grpc_listen: SocketAddr,
    /// Listener for enrollment.
    pub enroll_listen: SocketAddr,
    /// Listener of the REST admin API (TLS, token authentication). Non-loopback
    /// addresses only if they lie in `admin_allowed_networks`.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: SocketAddr,
    /// Networks (CIDR) in which a non-loopback address of `admin_listen` may lie.
    #[serde(default)]
    pub admin_allowed_networks: Vec<String>,
    /// Allowed `Origin` values of write admin API requests (e.g. `https://panel.example.com`).
    #[serde(default)]
    pub admin_allowed_origins: Vec<String>,
    /// Trusted reverse proxies (CIDR) of the admin API: `X-Forwarded-For` is evaluated (right
    /// to left) only for requests from these direct peers. Default: empty.
    #[serde(default)]
    pub admin_trusted_proxies: Vec<String>,
    /// Source IPs (CIDR, after trusted-proxy evaluation) that may use the admin API;
    /// all others receive 403 before the token check. Empty = only loopback
    /// and `admin_allowed_networks`.
    #[serde(default)]
    pub admin_allowed_sources: Vec<String>,
    /// Directory with the built web panel (`web/dist`). If set, the
    /// admin listener serves the static files under `/` (SPA fallback to
    /// `index.html` for paths outside `/api/`).
    #[serde(default)]
    pub admin_panel_dir: Option<PathBuf>,
    /// Listener for `/metrics` and `/healthz` (HTTP). Non-loopback addresses only
    /// if they lie in `admin_allowed_networks`.
    #[serde(default = "default_metrics_listen")]
    pub metrics_listen: SocketAddr,
    /// File with the bearer token for `/metrics` (not readable by group/others);
    /// if set, the token is mandatory.
    #[serde(default)]
    pub metrics_token_file: Option<PathBuf>,
    /// Listener for master-to-master connections (peering, own port). Without
    /// a setting, peering is off (no listener, no outgoing connections).
    #[serde(default)]
    pub peer_listen: Option<SocketAddr>,
    /// Peering settings.
    #[serde(default)]
    pub peer: PeerConfig,
    /// Community role (key directory).
    #[serde(default)]
    pub community: CommunityConfig,
    /// Access master role.
    #[serde(default)]
    pub access: AccessConfig,
    /// Lists of known services (CDNs, crawlers, root servers), off unless configured.
    #[serde(default)]
    pub known_services: Vec<KnownServiceConfig>,
    /// Public `host:port` of the enrollment listener (goes into the token).
    pub enroll_public_endpoint: String,
    /// DNS names and IP addresses in the server certificate.
    pub server_names: Vec<String>,
    /// Keystore.
    pub keystore: KeystoreConfig,
    /// Validity of issued client/bouncer certificates.
    #[serde(default = "default_cert_validity", deserialize_with = "de_duration")]
    pub cert_validity_client: Duration,
    /// Timeout for the TLS and binding handshake.
    #[serde(
        default = "default_handshake_timeout",
        deserialize_with = "de_duration"
    )]
    pub handshake_timeout: Duration,
    /// Maximum concurrent handshakes per listener.
    #[serde(default = "default_max_handshakes")]
    pub max_concurrent_handshakes: usize,
    /// Limits.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Client service, evaluation, distribution, background jobs.
    #[serde(default)]
    pub service: ServiceConfig,
    /// Configurable allowlists.
    #[serde(default)]
    pub allowlist: AllowlistConfig,
}

pub(crate) fn valid_dns_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
}

impl MasterConfig {
    /// Test helper (used across crates, therefore not behind `cfg(test)`; not
    /// for production operation): complete configuration with default values, all
    /// listeners on `127.0.0.1:0` and relaxed rate limits. The keystore passphrase
    /// ([`TEST_PASSPHRASE`]) is stored with mode 0600 in the file `<data_dir>.passphrase`
    /// next to the data directory (the directory of the `data_dir` must exist).
    /// Individual fields are overridden via
    /// `MasterConfig { field: value, ..MasterConfig::for_tests(..) }`,
    /// so that new fields do not break the tests.
    ///
    /// # Panics
    /// If the passphrase file cannot be written.
    #[must_use]
    #[allow(clippy::expect_used)] // Test helper: errors when creating the file are fatal
    pub fn for_tests(master_id: &str, data_dir: PathBuf) -> Self {
        use std::os::unix::fs::PermissionsExt;
        let mut pass = data_dir.clone().into_os_string();
        pass.push(".passphrase");
        let pass = PathBuf::from(pass);
        std::fs::write(&pass, TEST_PASSPHRASE).expect("cannot write test passphrase file");
        std::fs::set_permissions(&pass, std::fs::Permissions::from_mode(0o600))
            .expect("cannot restrict test passphrase file");
        let any: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 0));
        Self {
            master_id: master_id.to_owned(),
            data_dir,
            grpc_listen: any,
            enroll_listen: any,
            admin_listen: any,
            admin_allowed_networks: Vec::new(),
            admin_allowed_origins: Vec::new(),
            admin_trusted_proxies: Vec::new(),
            admin_allowed_sources: Vec::new(),
            admin_panel_dir: None,
            metrics_listen: any,
            metrics_token_file: None,
            peer_listen: None,
            peer: PeerConfig::default(),
            community: CommunityConfig::default(),
            access: AccessConfig::default(),
            known_services: Vec::new(),
            enroll_public_endpoint: "localhost:7444".to_owned(),
            server_names: vec!["localhost".to_owned(), "127.0.0.1".to_owned()],
            keystore: KeystoreConfig {
                dir: None,
                passphrase_env: None,
                passphrase_file: Some(pass),
            },
            cert_validity_client: default_cert_validity(),
            handshake_timeout: default_handshake_timeout(),
            max_concurrent_handshakes: 16,
            limits: LimitsConfig {
                enroll_per_minute: 600,
                enroll_burst: 100,
                ..LimitsConfig::default()
            },
            service: ServiceConfig::default(),
            allowlist: AllowlistConfig::default(),
        }
    }

    /// Loads the configuration from `path` (TOML) and overlays `SWARMBLOCK_*`.
    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let figment = Figment::new().merge(Toml::file(path)).merge(
            Env::prefixed("SWARMBLOCK_")
                .split("__")
                .ignore(&["keystore_passphrase"]),
        );
        Self::from_figment(&figment)
    }

    /// Extracts and validates the configuration.
    pub fn from_figment(figment: &Figment) -> Result<Self, ConfigError> {
        let mut cfg: Self = figment
            .extract()
            .map_err(|e| ConfigError::Load(Box::new(e)))?;
        cfg.validate()?;
        if cfg.keystore.passphrase_env.is_none() && cfg.keystore.passphrase_file.is_none() {
            cfg.keystore.passphrase_env = Some(DEFAULT_PASSPHRASE_ENV.to_owned());
        }
        Ok(cfg)
    }

    /// Validates the configuration.
    pub fn validate(&self) -> Result<(), ConfigError> {
        let id_ok = (1..=MAX_ID_LEN).contains(&self.master_id.len())
            && self
                .master_id
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !id_ok {
            return invalid("master_id must match [a-z0-9-]{1,64}");
        }
        if self.data_dir.as_os_str().is_empty() {
            return invalid("data_dir must not be empty");
        }
        // Port 0 (the operating system picks a free port) never collides.
        let clash = |a: SocketAddr, b: SocketAddr| a == b && a.port() != 0;
        if clash(self.grpc_listen, self.enroll_listen) {
            return invalid("grpc_listen and enroll_listen must differ");
        }
        if clash(self.admin_listen, self.grpc_listen)
            || clash(self.admin_listen, self.enroll_listen)
        {
            return invalid("admin_listen must differ from grpc_listen and enroll_listen");
        }
        crate::api::check_bind_allowed(self.admin_listen, &self.admin_networks()?)
            .map_err(ConfigError::Invalid)?;
        if [self.grpc_listen, self.enroll_listen, self.admin_listen]
            .into_iter()
            .any(|l| clash(l, self.metrics_listen))
        {
            return invalid("metrics_listen must differ from the other listeners");
        }
        if let Some(peer) = self.peer_listen {
            if [
                self.grpc_listen,
                self.enroll_listen,
                self.admin_listen,
                self.metrics_listen,
            ]
            .into_iter()
            .any(|l| clash(l, peer))
            {
                return invalid("peer_listen must differ from the other listeners");
            }
        }
        if self.access.portal.enabled
            && [
                self.grpc_listen,
                self.enroll_listen,
                self.admin_listen,
                self.metrics_listen,
            ]
            .into_iter()
            .chain(self.peer_listen)
            .any(|l| clash(l, self.access.portal.listen))
        {
            return invalid("access.portal.listen must differ from the other listeners");
        }
        self.peer.validate()?;
        self.community.validate()?;
        self.access.validate()?;
        validate_known_services(&self.known_services)?;
        if self.access.enabled && self.peer_listen.is_none() {
            return invalid("access.enabled requires peer_listen (the upstream community peer)");
        }
        crate::metrics::check_bind_allowed(self.metrics_listen, &self.admin_networks()?)
            .map_err(ConfigError::Invalid)?;
        if !swarmblock_core::net::normalize_ip(self.metrics_listen.ip()).is_loopback()
            && self.metrics_token_file.is_none()
        {
            return invalid(
                "metrics_token_file is required when metrics_listen is not a loopback address",
            );
        }
        self.admin_trusted_proxy_nets()?;
        self.admin_source_nets()?;
        for o in &self.admin_allowed_origins {
            let ok = (o.starts_with("https://") || o.starts_with("http://"))
                && o.len() <= 255
                && !o.ends_with('/')
                && o.bytes().all(|b| b.is_ascii_graphic());
            if !ok {
                return invalid(format!(
                    "admin_allowed_origins: '{o}' must look like https://host[:port] (no path)"
                ));
            }
        }
        let ep = &self.enroll_public_endpoint;
        let ep_ok = !ep.is_empty()
            && ep.len() <= MAX_ENDPOINT_LEN
            && ep.bytes().all(|b| b.is_ascii_graphic())
            && ep
                .rsplit_once(':')
                .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0));
        if !ep_ok {
            return invalid("enroll_public_endpoint must be host:port (max 255 ASCII chars)");
        }
        if self.server_names.is_empty() {
            return invalid("server_names must not be empty");
        }
        for n in &self.server_names {
            if n.parse::<IpAddr>().is_err() && !valid_dns_name(n) {
                return invalid(format!("server_names: '{n}' is neither IP nor DNS name"));
            }
        }
        match (
            &self.keystore.passphrase_env,
            &self.keystore.passphrase_file,
        ) {
            (Some(_), Some(_)) => {
                return invalid("keystore: set only one of passphrase_env, passphrase_file");
            }
            (Some(e), None) if e.is_empty() => return invalid("keystore.passphrase_env is empty"),
            _ => {}
        }
        let day = Duration::from_secs(86_400);
        if self.cert_validity_client < Duration::from_secs(3_600)
            || self.cert_validity_client > 90 * day
        {
            return invalid("cert_validity_client must be between 1h and 90d");
        }
        if self.handshake_timeout.is_zero() || self.handshake_timeout > Duration::from_secs(120) {
            return invalid("handshake_timeout must be between 1s and 120s");
        }
        if !(1..=65_536).contains(&self.max_concurrent_handshakes) {
            return invalid("max_concurrent_handshakes must be between 1 and 65536");
        }
        let l = &self.limits;
        if l.enroll_per_minute == 0 || l.enroll_burst == 0 {
            return invalid("limits.enroll_per_minute and limits.enroll_burst must be > 0");
        }
        if l.api_auth_fail_per_minute == 0
            || l.api_auth_fail_burst == 0
            || l.api_auth_name_fail_per_minute == 0
            || l.api_auth_name_fail_burst == 0
            || l.api_write_per_minute == 0
            || l.api_write_burst == 0
        {
            return invalid("limits.api_* rates and bursts must be > 0");
        }
        self.service.validate()?;
        crate::allowlist::check_config_lists(&self.allowlist, &self.service.prefix_limits()?)
            .map_err(ConfigError::Invalid)?;
        crate::allowlist::Allowlists::from_config(&self.allowlist)
            .map_err(|e| ConfigError::Invalid(format!("allowlist: {e}")))?;
        Ok(())
    }

    /// Parsed `admin_allowed_networks`.
    pub fn admin_networks(&self) -> Result<Vec<ipnet::IpNet>, ConfigError> {
        self.admin_allowed_networks
            .iter()
            .map(|n| {
                n.parse::<ipnet::IpNet>().map_err(|_| {
                    ConfigError::Invalid(format!(
                        "admin_allowed_networks: '{n}' is not a CIDR network"
                    ))
                })
            })
            .collect()
    }

    /// Parsed `admin_trusted_proxies`.
    pub fn admin_trusted_proxy_nets(&self) -> Result<Vec<ipnet::IpNet>, ConfigError> {
        parse_nets("admin_trusted_proxies", &self.admin_trusted_proxies)
    }

    /// Effective source networks of the admin API: `admin_allowed_sources`, otherwise loopback
    /// plus `admin_allowed_networks`.
    pub fn admin_source_nets(&self) -> Result<Vec<ipnet::IpNet>, ConfigError> {
        if !self.admin_allowed_sources.is_empty() {
            return parse_nets("admin_allowed_sources", &self.admin_allowed_sources);
        }
        let mut nets = vec![
            ipnet::IpNet::from(
                ipnet::Ipv4Net::new(std::net::Ipv4Addr::LOCALHOST, 8)
                    .map_err(|_| ConfigError::Invalid("internal: loopback network".into()))?,
            ),
            ipnet::IpNet::from(
                ipnet::Ipv6Net::new(std::net::Ipv6Addr::LOCALHOST, 128)
                    .map_err(|_| ConfigError::Invalid("internal: loopback network".into()))?,
            ),
        ];
        nets.extend(self.admin_networks()?);
        Ok(nets)
    }

    /// Path of the SQLite database.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join(DB_FILE_NAME)
    }

    /// Directory of the keystore.
    #[must_use]
    pub fn keystore_dir(&self) -> PathBuf {
        self.keystore
            .dir
            .clone()
            .unwrap_or_else(|| self.data_dir.join("keys"))
    }

    /// Passphrase source of the keystore.
    #[must_use]
    pub fn passphrase_source(&self) -> PassphraseSource {
        match (
            &self.keystore.passphrase_file,
            &self.keystore.passphrase_env,
        ) {
            (Some(f), _) => PassphraseSource::File(f.clone()),
            (None, Some(e)) => PassphraseSource::Env(e.clone()),
            (None, None) => PassphraseSource::Env(DEFAULT_PASSPHRASE_ENV.to_owned()),
        }
    }

    /// TLS server name a peer expects for this master (`peer.tls_server_name`,
    /// otherwise the first entry of `server_names`).
    #[must_use]
    pub fn peer_tls_server_name(&self) -> String {
        self.peer
            .tls_server_name
            .clone()
            .or_else(|| self.server_names.first().cloned())
            .unwrap_or_default()
    }

    /// DNS names and IP addresses for the server certificate.
    #[must_use]
    pub fn server_sans(&self) -> (Vec<String>, Vec<IpAddr>) {
        let mut dns = Vec::new();
        let mut ips = Vec::new();
        for n in &self.server_names {
            match n.parse::<IpAddr>() {
                Ok(ip) => ips.push(ip),
                Err(_) => dns.push(n.clone()),
            }
        }
        (dns, ips)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BASE: &str = r#"
master_id = "m1"
data_dir = "/tmp/swb"
grpc_listen = "127.0.0.1:7443"
enroll_listen = "127.0.0.1:7444"
enroll_public_endpoint = "master.example.com:7444"
server_names = ["master.example.com", "127.0.0.1"]
[keystore]
passphrase_file = "/tmp/pass"
"#;

    fn load(toml: &str) -> Result<MasterConfig, ConfigError> {
        MasterConfig::from_figment(&Figment::new().merge(Toml::string(toml)))
    }

    #[test]
    fn access_ban_retention_is_optional_and_validated() {
        let access = "[access]\nenabled = true\ndata_endpoint = \"master.example.com:7443\"\n";
        // `peer_listen` is a top-level key (before the tables).
        let head = BASE.replace("[keystore]", "peer_listen = \"127.0.0.1:7445\"\n[keystore]");
        let c = load(&format!("{head}{access}")).unwrap();
        assert_eq!(c.access.ban_retention, None);
        let c = load(&format!("{head}{access}ban_retention = \"30d\"\n")).unwrap();
        assert_eq!(
            c.access.ban_retention,
            Some(Duration::from_secs(30 * 86_400))
        );
        for bad in [
            "ban_retention = \"0s\"",
            "ban_retention = \"soon\"",
            "ban_retention = 5",
        ] {
            assert!(load(&format!("{head}{access}{bad}\n")).is_err(), "{bad}");
        }
    }

    #[test]
    fn portal_link_address_limit_is_capped_by_open_links_per_address() {
        let head = BASE.replace("[keystore]", "peer_listen = \"127.0.0.1:7445\"\n[keystore]");
        let access = "[access]\nenabled = true\ndata_endpoint = \"master.example.com:7443\"\n";
        let portal = |per_hour: u32| {
            format!(
                "[access.portal]\nenabled = true\nlisten = \"0.0.0.0:9443\"\n\
                 public_url = \"https://portal.example.org\"\n\
                 cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"\n\
                 link_address_per_hour = {per_hour}\n\
                 [access.portal.smtp]\nhost = \"smtp.example.org\"\nport = 587\n\
                 tls = \"starttls\"\nfrom = \"noreply@example.org\"\n"
            )
        };
        let at_cap = load(&format!("{head}{access}{}", portal(MAX_LINKS_PER_ADDRESS)));
        assert!(at_cap.is_ok(), "3 must be accepted");
        let over_cap = load(&format!(
            "{head}{access}{}",
            portal(MAX_LINKS_PER_ADDRESS + 1)
        ));
        assert!(over_cap.is_err(), "4 must be rejected");
    }

    #[test]
    fn portal_config_is_validated_and_needs_the_access_role() {
        let head = BASE.replace("[keystore]", "peer_listen = \"127.0.0.1:7445\"\n[keystore]");
        let access = "[access]\nenabled = true\ndata_endpoint = \"master.example.com:7443\"\n";
        let ok = "[access.portal]\nenabled = true\nlisten = \"0.0.0.0:9443\"\n\
                  public_url = \"https://portal.example.org\"\n\
                  cert_file = \"/c.pem\"\nkey_file = \"/k.pem\"\n\
                  [access.portal.smtp]\nhost = \"smtp.example.org\"\nport = 587\n\
                  tls = \"starttls\"\nfrom = \"noreply@example.org\"\n";
        let c = load(&format!("{head}{access}{ok}")).unwrap();
        let p = &c.access.portal;
        assert!(p.enabled && p.smtp.is_some());
        assert_eq!(p.link_ttl, Duration::from_secs(900));
        assert_eq!(p.dot_insensitive_domains, ["gmail.com"]);
        assert!(p.plus_insensitive);
        assert_eq!(p.reregister_cooldown, Duration::from_secs(7 * 86_400));
        assert_eq!((p.mail_per_hour, p.link_net_per_hour), (500, 60));
        assert_eq!(p.link_domain_per_hour, 60, "alert threshold only");
        assert_eq!(p.smtp.as_ref().unwrap().timeout, Duration::from_secs(30));
        // Without the access role the portal is an error.
        assert!(load(&format!("{head}{ok}")).is_err());
        for (what, bad) in [
            (
                "url",
                ok.replace("https://portal.example.org", "http://portal.example.org"),
            ),
            (
                "path",
                ok.replace("portal.example.org\"", "portal.example.org/x\""),
            ),
            (
                "case",
                ok.replace("portal.example.org", "Portal.Example.org"),
            ),
            ("cert", ok.replace("cert_file = \"/c.pem\"\n", "")),
            (
                "smtp",
                ok.replace("[access.portal.smtp]", "[access.portal.unknown]"),
            ),
            ("tls", ok.replace("starttls", "plain")),
            ("user", ok.replace("tls = ", "username = \"u\"\ntls = ")),
            (
                "ttl",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\nlink_ttl = \"10s\"\nlisten",
                ),
            ),
            (
                "idle",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\nsession_idle = \"9d\"\nlisten",
                ),
            ),
            (
                "limit",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\nmail_queue = 0\nlisten",
                ),
            ),
            (
                "dots",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\ndot_insensitive_domains = [\"Gmail.com\"]\nlisten",
                ),
            ),
            (
                "proxy",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\ntrusted_proxies = [\"nope\"]\nlisten",
                ),
            ),
            ("clash", ok.replace("0.0.0.0:9443", "127.0.0.1:7444")),
            (
                "mail limit",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\nmail_per_hour = 0\nlisten",
                ),
            ),
            (
                "cooldown",
                ok.replace(
                    "enabled = true\nlisten",
                    "enabled = true\nreregister_cooldown = \"400d\"\nlisten",
                ),
            ),
        ] {
            assert!(load(&format!("{head}{access}{bad}")).is_err(), "{what}");
        }
        // The domain threshold may be off, and the waiting time too.
        let off = ok.replace(
            "enabled = true\nlisten",
            "enabled = true\nlink_domain_per_hour = 0\nreregister_cooldown = \"0s\"\nplus_insensitive = false\nlisten",
        );
        let c = load(&format!("{head}{access}{off}")).unwrap();
        assert_eq!(c.access.portal.link_domain_per_hour, 0);
        assert!(c.access.portal.reregister_cooldown.is_zero() && !c.access.portal.plus_insensitive);
        // Default: off; the table may be missing.
        assert!(
            !load(&format!("{head}{access}"))
                .unwrap()
                .access
                .portal
                .enabled
        );
    }

    #[test]
    fn community_quorum_settings_are_validated() {
        let c = load(&format!("{BASE}[community]\nk_c = 4\nt_c = 2.0\n")).unwrap();
        assert_eq!(c.community.k_c, 4);
        assert!(c.community.auto_dispute);
        // No single party may form a quorum alone.
        for bad in [
            "k_c = 1",
            "max_weight_per_vote = 1.0",
            "t_c = 0.5",
            "k_dispute = 0",
            "k_dispute = 1",
            "k_dispute = 4",
            "t_dispute = 0.6",
            "canary_period = \"0s\"",
            "canary_period = \"9m\"",
            "dispute_pause_max = \"1m\"",
            "dispute_min_trust = -0.1",
            "max_new_per_hour = 0",
            "max_covered_addresses = 0",
            "withdraw_cooldown = \"0s\"",
            "allowlist = [\"not-a-net\"]",
        ] {
            assert!(
                load(&format!("{BASE}[community]\n{bad}\n")).is_err(),
                "{bad}"
            );
        }
    }

    #[test]
    fn allowlist_config_is_capped_and_width_checked_at_load() {
        let entries: Vec<String> = (0..=crate::allowlist::MAX_ALLOWLIST_ENTRIES as u32)
            .map(|i| format!("\"{}\"", std::net::Ipv4Addr::from(0x2000_0000 + i)))
            .collect();
        let over = format!("{BASE}[allowlist]\nglobal = [{}]\n", entries.join(","));
        let err = load(&over).unwrap_err().to_string();
        assert!(err.contains("allowlist.global"), "{err}");
        assert!(err.contains("at most"), "{err}");
        let zero = format!("{BASE}[allowlist.zones]\nzone-a = [\"0.0.0.0/0\"]\n");
        let err = load(&zero).unwrap_err().to_string();
        assert!(err.contains("allowlist.zones.zone-a"), "{err}");
        // Below the admin floor (IPv4 /16): forbidden.
        let wide = format!("{BASE}[allowlist]\nglobal = [\"45.0.0.0/8\"]\n");
        assert!(load(&wide).is_err());
        // Default width and admin width down to the floor (IPv4 /16, IPv6 /32): allowed.
        let ok = format!(
            "{BASE}[allowlist]\nglobal = [\"45.33.32.0/24\", \"45.0.0.0/16\", \"2606:4700::/32\"]\n"
        );
        assert!(load(&ok).is_ok());
    }

    #[test]
    fn community_dispute_and_canary_defaults_are_conservative() {
        let c = load(&format!("{BASE}[community]\n")).unwrap().community;
        assert_eq!(c.k_dispute, c.k_c);
        assert!(c.t_dispute > c.max_weight_per_vote);
        assert!(c.canary_required);
        assert_eq!(c.canary_period_min, Duration::from_secs(600));
        assert_eq!(c.dispute_pause_max, Duration::from_secs(86_400));
        assert_eq!(c.withdraw_cooldown, Duration::from_secs(86_400));
        assert!(c.penalize_contributors_on_withdraw);
        assert!(c.allowlist_unconfigured());
        // Valid adjustments.
        let ok = load(&format!(
            "{BASE}[community]\nk_c = 4\nk_dispute = 2\nt_dispute = 0.7\ncanary_period = \"10m\"\n\
             allowlist = [\"1.1.1.1/32\"]\n"
        ))
        .unwrap()
        .community;
        assert!(!ok.allowlist_unconfigured());
        // `canary_period_min` cannot be set via the configuration file.
        assert!(load(&format!("{BASE}[community]\ncanary_period_min = \"1s\"\n")).is_err());
    }

    #[test]
    fn defaults_applied() {
        let c = load(BASE).unwrap();
        assert_eq!(c.cert_validity_client, Duration::from_secs(7 * 86_400));
        assert_eq!(c.handshake_timeout, Duration::from_secs(10));
        assert_eq!(c.max_concurrent_handshakes, 256);
        assert_eq!(c.limits.enroll_burst, 3);
        assert_eq!(c.keystore_dir(), PathBuf::from("/tmp/swb/keys"));
        let (dns, ips) = c.server_sans();
        assert_eq!(dns, vec!["master.example.com"]);
        assert_eq!(ips.len(), 1);
    }

    #[test]
    fn observability_defaults_and_validation() {
        let c = load(BASE).unwrap();
        assert_eq!(c.metrics_listen, "127.0.0.1:9464".parse().unwrap());
        assert!(c.metrics_token_file.is_none());
        assert!(c.admin_trusted_proxy_nets().unwrap().is_empty());
        assert_eq!(c.admin_source_nets().unwrap().len(), 2);
        let c = load(&format!(
            "admin_trusted_proxies = [\"10.0.0.1\", \"10.1.0.0/16\"]\nadmin_allowed_sources = [\"192.0.2.0/24\"]\n{BASE}"
        ))
        .unwrap();
        assert_eq!(c.admin_trusted_proxy_nets().unwrap().len(), 2);
        assert_eq!(c.admin_source_nets().unwrap().len(), 1);
        for bad in [
            format!("admin_trusted_proxies = [\"nope\"]\n{BASE}"),
            format!("admin_allowed_sources = [\"300.0.0.0/8\"]\n{BASE}"),
            format!("metrics_listen = \"0.0.0.0:9464\"\n{BASE}"),
            format!("metrics_listen = \"127.0.0.1:7443\"\n{BASE}"),
        ] {
            assert!(load(&bad).is_err(), "should fail: {bad}");
        }
        assert!(load(&format!(
            "metrics_listen = \"10.0.0.2:9464\"\nadmin_allowed_networks = [\"10.0.0.0/24\"]\nmetrics_token_file = \"/etc/swarmblock/metrics.token\"\n{BASE}"
        ))
        .is_ok());
        // Non-loopback without token is a startup error.
        assert!(load(&format!(
            "metrics_listen = \"10.0.0.2:9464\"\nadmin_allowed_networks = [\"10.0.0.0/24\"]\n{BASE}"
        ))
        .is_err());
    }

    #[test]
    fn peer_defaults_and_validation() {
        let c = load(BASE).unwrap();
        assert!(c.peer_listen.is_none());
        assert_eq!(c.peer.hop_limit, 3);
        assert_eq!(c.peer_tls_server_name(), "master.example.com");
        let c = load(&format!(
            "peer_listen = \"127.0.0.1:7445\"\n{BASE}\n[peer]\npublic_endpoint = \"master.example.com:7445\"\nhop_limit = 2\n"
        ))
        .unwrap();
        assert_eq!(c.peer.hop_limit, 2);
        for bad in [
            format!("peer_listen = \"127.0.0.1:7443\"\n{BASE}"),
            format!("{BASE}\n[peer]\nhop_limit = 0\n"),
            format!("{BASE}\n[peer]\npublic_endpoint = \"nohostport\"\n"),
            format!("{BASE}\n[peer]\ndial_backoff_min = \"2m\"\n"),
        ] {
            assert!(load(&bad).is_err(), "should fail: {bad}");
        }
    }

    #[test]
    fn default_passphrase_env_when_unset() {
        let t = BASE.replace("passphrase_file = \"/tmp/pass\"", "");
        let c = load(&t).unwrap();
        assert!(matches!(
            c.passphrase_source(),
            PassphraseSource::Env(e) if e == DEFAULT_PASSPHRASE_ENV
        ));
    }

    #[test]
    fn later_provider_overrides_file() {
        let figment = Figment::new().merge(Toml::string(BASE)).merge(
            figment::providers::Serialized::default("limits.enroll_burst", 9),
        );
        let c = MasterConfig::from_figment(&figment).unwrap();
        assert_eq!(c.limits.enroll_burst, 9);
        assert_eq!(c.limits.enroll_per_minute, 6);
    }

    #[test]
    fn example_file_is_valid() {
        let path = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples/master.toml");
        let c = MasterConfig::from_figment(&Figment::new().merge(Toml::file(path))).unwrap();
        assert_eq!(c.master_id, "master-1");
    }

    #[test]
    fn rejects_invalid() {
        let bad = [
            BASE.replace("m1", "M 1"),
            BASE.replace("127.0.0.1:7444", "127.0.0.1:7443"),
            BASE.replace("master.example.com:7444", "nohostport"),
            BASE.replace("[\"master.example.com\", \"127.0.0.1\"]", "[]"),
            BASE.replace("master.example.com\"", "bad_name\""),
            format!("cert_validity_client = \"5m\"\n{BASE}"),
            format!("max_concurrent_handshakes = 0\n{BASE}"),
            format!("handshake_timeout = \"0s\"\n{BASE}"),
            BASE.replace(
                "passphrase_file = \"/tmp/pass\"",
                "passphrase_file = \"/tmp/pass\"\npassphrase_env = \"X\"",
            ),
        ];
        for t in bad {
            assert!(load(&t).is_err(), "should fail: {t}");
        }
    }

    #[test]
    fn oidc_allowed_email_domains_are_required_and_validated() {
        let base = "name = \"google\"\nissuer_url = \"https://accounts.google.com\"\n\
                    client_id = \"id\"\nclient_secret_file = \"/s\"\n";
        let parse = |extra: &str| {
            Figment::new()
                .merge(Toml::string(&format!("{base}{extra}")))
                .extract::<OidcProviderConfig>()
                .ok()
        };
        assert!(parse("").is_none(), "the field is required");
        let check = |extra: &str| parse(extra).unwrap().validate();
        assert!(check("allowed_email_domains = []").is_err(), "empty list");
        assert!(
            check("allowed_email_domains = [\"*\", \"example.com\"]").is_err(),
            "* mixed with domains"
        );
        assert!(
            check("allowed_email_domains = [\"example.com\", \"EXAMPLE.com\"]").is_err(),
            "duplicate after normalization"
        );
        assert!(
            check("allowed_email_domains = [\"*.example.com\"]").is_err(),
            "wildcard subdomains are not a domain"
        );
        assert!(
            check("allowed_email_domains = [\"exa mple.com\"]").is_err(),
            "invalid domain"
        );
        assert!(
            check("allowed_email_domains = [\"example.com\", \"example.org\"]").is_ok(),
            "a list of domains"
        );
        assert!(
            check("allowed_email_domains = [\"*\"]").is_ok(),
            "all domains"
        );
        assert_eq!(
            normalize_email_domain("EXAMPLE.com."),
            Some("example.com".to_owned())
        );
        assert_eq!(normalize_email_domain("x@example.com"), None);
    }

    #[test]
    fn oidc_trust_unverified_email_needs_concrete_domains() {
        let base = "name = \"entra\"\nissuer_url = \"https://login.microsoftonline.com/t/v2.0\"\n\
                    client_id = \"id\"\nclient_secret_file = \"/s\"\n";
        let parse = |extra: &str| {
            Figment::new()
                .merge(Toml::string(&format!("{base}{extra}")))
                .extract::<OidcProviderConfig>()
                .unwrap()
        };
        assert!(
            !parse("allowed_email_domains = [\"example.com\"]").trust_unverified_email,
            "the default is false"
        );
        assert!(
            parse("trust_unverified_email = true\nallowed_email_domains = [\"*\"]")
                .validate()
                .is_err(),
            "trust with all domains"
        );
        assert!(
            parse("trust_unverified_email = true\nallowed_email_domains = [\"example.com\"]")
                .validate()
                .is_ok(),
            "trust with a concrete list"
        );
    }

    #[test]
    fn oidc_use_proxy_defaults_to_false() {
        let base = "name = \"google\"\nissuer_url = \"https://accounts.google.com\"\n\
                    client_id = \"id\"\nclient_secret_file = \"/s\"\n\
                    allowed_email_domains = [\"example.com\"]\n";
        let parse = |extra: &str| {
            Figment::new()
                .merge(Toml::string(&format!("{base}{extra}")))
                .extract::<OidcProviderConfig>()
                .unwrap()
        };
        assert!(!parse("").use_proxy, "the default is a direct connection");
        assert!(parse("use_proxy = true").use_proxy, "explicitly enabled");
        assert!(!parse("use_proxy = false").use_proxy, "explicitly disabled");
    }

    #[test]
    fn duration_parser() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7_200));
        assert_eq!(parse_duration("7d").unwrap(), Duration::from_secs(604_800));
        for bad in ["", "7", "d", "-1d", "1w", "1.5h", "99999999999999999999d"] {
            assert!(parse_duration(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn known_services_are_validated() {
        let ok = format!(
            "{BASE}[[known_services]]\nname = \"cloudflare\"\nurls = [\"https://www.cloudflare.com/ips-v4\"]\nscope = \"global\"\n"
        );
        let c = load(&ok).unwrap();
        assert_eq!(c.known_services.len(), 1);
        assert_eq!(c.known_services[0].scope, KnownServiceScope::Global);
        assert_eq!(KnownServiceScope::Community.as_str(), "community");
        let bad = [
            "name = \"Bad_Name\"\nurls = [\"https://a.example/x\"]\nscope = \"global\"",
            "name = \"ok\"\nurls = [\"http://a.example/x\"]\nscope = \"global\"",
            "name = \"ok\"\nurls = [\"https://user:secret@a.example/x\"]\nscope = \"global\"",
            "name = \"ok\"\nurls = []\nscope = \"global\"",
            "name = \"ok\"\nurls = [\"https://a.example/1\",\"https://a.example/2\",\"https://a.example/3\",\"https://a.example/4\",\"https://a.example/5\"]\nscope = \"global\"",
            "name = \"ok\"\nurls = [\"https://a.example/x\"]\nscope = \"zone\"",
            "name = \"ok\"\nurls = [\"https://a.example/x\"]",
            "name = \"ok\"\nurls = [\"https://a.example/x\"]\nscope = \"global\"\nextra = 1",
        ];
        for b in bad {
            let r = load(&format!("{BASE}[[known_services]]\n{b}\n"));
            assert!(r.is_err(), "{b}");
            if let Err(e) = r {
                assert!(
                    !e.to_string().contains("secret"),
                    "the URL must not be echoed"
                );
            }
        }
        let dup = format!(
            "{BASE}[[known_services]]\nname = \"a\"\nurls = [\"https://x.example/a\"]\nscope = \"global\"\n\
             [[known_services]]\nname = \"a\"\nurls = [\"https://x.example/b\"]\nscope = \"community\"\n"
        );
        assert!(load(&dup).is_err());
        let many: String = (0..=MAX_KNOWN_SERVICES)
            .map(|i| format!("[[known_services]]\nname = \"s{i}\"\nurls = [\"https://x.example/a\"]\nscope = \"global\"\n"))
            .collect();
        assert!(load(&format!("{BASE}{many}")).is_err());
    }
}
