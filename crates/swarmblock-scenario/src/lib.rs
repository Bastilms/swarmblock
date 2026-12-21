//! Scenario definitions (TOML), validation and signed scenario packages.
//!
//! # Format
//!
//! ```toml
//! version = 3            # monotonically increasing, rollback protection
//! issued_at = 1760000000 # Unix seconds
//!
//! [[scenario]]
//! name = "ssh-bruteforce"            # [a-z0-9-]{1,64}
//! description = "Failed SSH logins"
//! sources = ["journald:sshd"]        # journald:<unit> | file:<absolute-path> | syslog:<program> | docker:<name> | k8s:<name>
//! patterns = ['^Failed password for (?:invalid user )?(?P<user>.+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
//! ip_field_trust = "free_text"       # structured | free_text
//! transport = "tcp"                  # udp is rejected (5.1)
//! requires_tcp_handshake = true      # service only logs after a completed handshake
//! protocol = "ssh"
//! xff = false                        # true: group `xff` is evaluated (trusted proxies)
//! threshold = 5                      # events ...
//! window_secs = 600                  # ... within this window
//! distinct_users = 2                 # optional
//! distinct_paths = 10                # optional
//! severity = 5                       # 0..=10 (the master's scale)
//! unambiguous = false                # prerequisite for a local immediate block (5.5)
//! ipv6_scope = "slash64"             # slash64 (default) | single
//! ```
//!
//! Required are `name`, `description`, `sources`, `patterns`, `ip_field_trust`,
//! `requires_tcp_handshake`, `protocol`, `threshold`, `window_secs`, `severity`.
//! Unknown fields are rejected.
//!
//! # Regex
//!
//! Every pattern must begin with `^` and end with `$`; it is compiled as
//! `\A(?:...)\z` (no circumventing the anchoring via alternation).
//! Mandatory group `ip`; `user`, `path` and `xff` are additionally permitted.
//! Compiled with `size_limit`/`dfa_size_limit`.
//!
//! # Unsigned local scenarios
//!
//! Scenarios apply only if their package has been checked against the pinned hybrid
//! key ([`load_signed_scenarios`]). Local, unsigned files are loaded by
//! [`load_local_scenarios`] only if `allow_unsigned_local_scenarios = true`
//! is configured (default: off).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod error;
#[cfg(test)]
mod testutil;

pub use error::ScenarioError;

use std::path::{Component, Path, PathBuf};

use prost::Message;
use regex::{Regex, RegexBuilder};
use serde::Deserialize;
use swarmblock_core::crypto::{HybridPublicKey, HybridSignature, CTX_SCENARIO_SET};
use swarmblock_proto::v1::Signed;

/// Result alias.
pub type Result<T> = std::result::Result<T, ScenarioError>;

/// Maximum size of a scenario package (and of local scenario files).
pub const MAX_PACKAGE_BYTES: usize = 1 << 20;
const MAX_SCENARIOS: usize = 256;
const MAX_PATTERNS: usize = 32;
const MAX_SOURCES: usize = 16;
const MAX_PATTERN_LEN: usize = 2048;
const MAX_THRESHOLD: u32 = 10_000;
const MAX_WINDOW_SECS: u64 = 86_400;
/// Highest permitted severity (uniform scale 0..=10; the master rejects more).
const MAX_SEVERITY: u8 = 10;
const REGEX_SIZE_LIMIT: usize = 256 * 1024;
const REGEX_DFA_SIZE_LIMIT: usize = 1024 * 1024;
const ALLOWED_GROUPS: [&str; 4] = ["ip", "user", "path", "xff"];

/// Origin of the IP in the pattern.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IpFieldTrust {
    /// Anchored, structured field (journald field, access log column).
    Structured,
    /// Free-text line; the IP comes from the anchored group.
    FreeText,
}

/// IPv6 aggregation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Ipv6Scope {
    /// Counting per individual address.
    Single,
    /// Counting per /64.
    Slash64,
}

/// Transport of the service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Transport {
    /// TCP.
    Tcp,
    /// UDP (not signal-capable, rejected).
    Udp,
}

/// Source to which a scenario is applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SourceSpec {
    /// journald unit (without `.service`).
    Journald(String),
    /// Absolute file path.
    File(PathBuf),
    /// Syslog program name.
    Syslog(String),
    /// Docker source name (`sources.docker.source_name` of the client).
    Docker(String),
    /// Kubernetes source name (`sources.kubernetes.source_name` of the client).
    Kubernetes(String),
}

impl SourceSpec {
    /// Identifier as carried by `LogLine::source_id`.
    #[must_use]
    pub fn source_id(&self) -> String {
        match self {
            Self::Journald(u) => format!("journald:{u}"),
            Self::File(p) => format!("file:{}", p.display()),
            Self::Syslog(a) => format!("syslog:{a}"),
            Self::Docker(a) => format!("docker:{a}"),
            Self::Kubernetes(a) => format!("k8s:{a}"),
        }
    }

    fn parse(s: &str) -> Result<Self> {
        if let Some(unit) = s.strip_prefix("journald:") {
            validate_unit(unit)?;
            Ok(Self::Journald(normalize_unit(unit).to_owned()))
        } else if let Some(path) = s.strip_prefix("file:") {
            let p = Path::new(path);
            if !p.is_absolute()
                || path.len() > 4096
                || path.contains('\0')
                || p.components().any(|c| matches!(c, Component::ParentDir))
            {
                return Err(bad(format!("invalid file source {s:?}")));
            }
            Ok(Self::File(p.to_path_buf()))
        } else if let Some(app) = s.strip_prefix("syslog:") {
            if !valid_app_name(app) {
                return Err(bad(format!("invalid syslog source {s:?}")));
            }
            Ok(Self::Syslog(app.to_owned()))
        } else if let Some(name) = s.strip_prefix("docker:") {
            if !valid_app_name(name) {
                return Err(bad(format!("invalid docker source {s:?}")));
            }
            Ok(Self::Docker(name.to_owned()))
        } else if let Some(name) = s.strip_prefix("k8s:") {
            if !valid_app_name(name) {
                return Err(bad(format!("invalid k8s source {s:?}")));
            }
            Ok(Self::Kubernetes(name.to_owned()))
        } else {
            Err(bad(format!("unsupported source {s:?}")))
        }
    }
}

/// Removes the `.service` suffix of a unit name.
#[must_use]
pub fn normalize_unit(unit: &str) -> &str {
    unit.strip_suffix(".service").unwrap_or(unit)
}

/// Checks a journald unit name (`[A-Za-z0-9:_.@-]{1,256}`, not starting with `-`).
pub fn validate_unit(unit: &str) -> Result<()> {
    let ok = !unit.is_empty()
        && unit.len() <= 256
        && !unit.starts_with('-')
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b':' | b'_' | b'.' | b'@' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(bad(format!("invalid unit name {unit:?}")))
    }
}

/// Checks a syslog program name (`[A-Za-z0-9._-]{1,48}`).
#[must_use]
pub fn valid_app_name(app: &str) -> bool {
    !app.is_empty()
        && app.len() <= 48
        && app
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn bad(msg: impl Into<String>) -> ScenarioError {
    ScenarioError::Invalid(msg.into())
}

/// Raw definition (TOML); unknown fields are rejected.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct ScenarioDef {
    name: String,
    description: String,
    sources: Vec<String>,
    patterns: Vec<String>,
    ip_field_trust: IpFieldTrust,
    #[serde(default = "default_transport")]
    transport: Transport,
    requires_tcp_handshake: bool,
    protocol: String,
    #[serde(default)]
    xff: bool,
    threshold: u32,
    window_secs: u64,
    distinct_users: Option<u32>,
    distinct_paths: Option<u32>,
    severity: u8,
    #[serde(default)]
    unambiguous: bool,
    #[serde(default = "default_scope")]
    ipv6_scope: Ipv6Scope,
}

fn default_transport() -> Transport {
    Transport::Tcp
}

fn default_scope() -> Ipv6Scope {
    Ipv6Scope::Slash64
}

/// Validated, compiled scenario.
#[derive(Debug, Clone)]
pub struct Scenario {
    /// Name (`[a-z0-9-]{1,64}`).
    pub name: String,
    /// Description.
    pub description: String,
    /// Sources.
    pub sources: Vec<SourceSpec>,
    /// Compiled, anchored patterns.
    pub patterns: Vec<Regex>,
    /// Origin of the IP.
    pub ip_field_trust: IpFieldTrust,
    /// Service only logs after a completed TCP handshake.
    pub requires_tcp_handshake: bool,
    /// Protocol for the evidence (e.g. `ssh`).
    pub protocol: String,
    /// Evaluate the `xff` group.
    pub xff: bool,
    /// Threshold (events within the window).
    pub threshold: u32,
    /// Window in seconds.
    pub window_secs: u64,
    /// Minimum number of distinct accounts.
    pub distinct_users: Option<u32>,
    /// Minimum number of distinct paths.
    pub distinct_paths: Option<u32>,
    /// Base severity.
    pub severity: u8,
    /// Unambiguous in the sense of the local immediate block (5.5).
    pub unambiguous: bool,
    /// IPv6 aggregation.
    pub ipv6_scope: Ipv6Scope,
}

impl Scenario {
    /// Whether `source_id` corresponds to one of the sources of the scenario.
    #[must_use]
    pub fn matches_source(&self, source_id: &str) -> bool {
        self.sources.iter().any(|s| s.source_id() == source_id)
    }

    /// `tcp_established` of the evidence: derived from the scenario (UDP scenarios
    /// are rejected on load; UDP sources do not exist).
    #[must_use]
    pub fn tcp_established(&self) -> bool {
        self.requires_tcp_handshake
    }

    fn compile(def: ScenarioDef) -> Result<Self> {
        validate_name(&def.name)?;
        let ctx = |m: &str| bad(format!("{}: {m}", def.name));
        if def.description.len() > 256 || def.description.chars().any(char::is_control) {
            return Err(ctx("invalid description"));
        }
        if def.transport == Transport::Udp {
            return Err(ctx("UDP scenarios are not signal-capable"));
        }
        if def.protocol.is_empty()
            || def.protocol.len() > 32
            || !def
                .protocol
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        {
            return Err(ctx("invalid protocol"));
        }
        if def.sources.is_empty() || def.sources.len() > MAX_SOURCES {
            return Err(ctx("sources: 1..=16 entries required"));
        }
        let sources = def
            .sources
            .iter()
            .map(|s| SourceSpec::parse(s))
            .collect::<Result<Vec<_>>>()?;
        if def.patterns.is_empty() || def.patterns.len() > MAX_PATTERNS {
            return Err(ctx("patterns: 1..=32 entries required"));
        }
        if !(1..=MAX_THRESHOLD).contains(&def.threshold) {
            return Err(ctx("threshold out of range (1..=10000)"));
        }
        if !(1..=MAX_WINDOW_SECS).contains(&def.window_secs) {
            return Err(ctx("window_secs out of range (1..=86400)"));
        }
        if def.severity > MAX_SEVERITY {
            return Err(ctx(&format!(
                "severity {} out of range (0..={MAX_SEVERITY})",
                def.severity
            )));
        }
        for d in [def.distinct_users, def.distinct_paths]
            .into_iter()
            .flatten()
        {
            if d == 0 || d > def.threshold {
                return Err(ctx("distinct_* must be in 1..=threshold"));
            }
        }
        let patterns = def
            .patterns
            .iter()
            .map(|p| compile_pattern(p))
            .collect::<Result<Vec<_>>>()
            .map_err(|e| ctx(&e.to_string()))?;
        for re in &patterns {
            let has = |g: &str| re.capture_names().flatten().any(|n| n == g);
            if def.distinct_users.is_some() && !has("user") {
                return Err(ctx("distinct_users requires group `user` in every pattern"));
            }
            if def.distinct_paths.is_some() && !has("path") {
                return Err(ctx("distinct_paths requires group `path` in every pattern"));
            }
            if def.xff != has("xff") {
                return Err(ctx(
                    "group `xff` must be present in every pattern iff xff = true",
                ));
            }
        }
        Ok(Self {
            name: def.name,
            description: def.description,
            sources,
            patterns,
            ip_field_trust: def.ip_field_trust,
            requires_tcp_handshake: def.requires_tcp_handshake,
            protocol: def.protocol,
            xff: def.xff,
            threshold: def.threshold,
            window_secs: def.window_secs,
            distinct_users: def.distinct_users,
            distinct_paths: def.distinct_paths,
            severity: def.severity,
            unambiguous: def.unambiguous,
            ipv6_scope: def.ipv6_scope,
        })
    }
}

fn validate_name(name: &str) -> Result<()> {
    let ok = !name.is_empty()
        && name.len() <= 64
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(())
    } else {
        Err(bad(format!("invalid scenario name {name:?}")))
    }
}

fn ends_with_unescaped_dollar(p: &str) -> bool {
    let Some(rest) = p.strip_suffix('$') else {
        return false;
    };
    let backslashes = rest.bytes().rev().take_while(|b| *b == b'\\').count();
    backslashes % 2 == 0
}

fn compile_pattern(p: &str) -> Result<Regex> {
    if p.len() > MAX_PATTERN_LEN {
        return Err(bad("pattern too long"));
    }
    if !p.starts_with('^') || !ends_with_unescaped_dollar(p) {
        return Err(bad(format!("pattern must be anchored with ^ and $: {p:?}")));
    }
    let inner = &p[1..p.len() - 1];
    let build = |src: &str| {
        RegexBuilder::new(src)
            .size_limit(REGEX_SIZE_LIMIT)
            .dfa_size_limit(REGEX_DFA_SIZE_LIMIT)
            .build()
    };
    // The core must be valid on its own (prevents `^a)|(b$` tricks); afterwards
    // it is hard-anchored with \A..\z (no circumventing via alternation).
    build(inner).map_err(|e| bad(format!("regex rejected: {e}")))?;
    let re =
        build(&format!(r"\A(?:{inner})\z")).map_err(|e| bad(format!("regex rejected: {e}")))?;
    let mut has_ip = false;
    for name in re.capture_names().flatten() {
        if !ALLOWED_GROUPS.contains(&name) {
            return Err(bad(format!("unknown capture group `{name}`")));
        }
        has_ip |= name == "ip";
    }
    if !has_ip {
        return Err(bad("pattern lacks mandatory group `ip`"));
    }
    Ok(re)
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SetDef {
    version: u64,
    issued_at: i64,
    #[serde(default)]
    scenario: Vec<ScenarioDef>,
}

/// Set of scenarios with version and issue time.
#[derive(Debug, Clone)]
pub struct ScenarioSet {
    /// Monotonically increasing version.
    pub version: u64,
    /// Issue time (Unix seconds).
    pub issued_at: i64,
    /// Validated scenarios.
    pub scenarios: Vec<Scenario>,
}

impl ScenarioSet {
    /// Parses and validates TOML (size ≤ 1 MiB, unique names).
    pub fn parse_toml(text: &str) -> Result<Self> {
        if text.len() > MAX_PACKAGE_BYTES {
            return Err(ScenarioError::TooLarge {
                size: text.len(),
                max: MAX_PACKAGE_BYTES,
            });
        }
        let def: SetDef =
            toml::from_str(text).map_err(|e| ScenarioError::Malformed(e.to_string()))?;
        if def.scenario.len() > MAX_SCENARIOS {
            return Err(bad("too many scenarios"));
        }
        let scenarios = def
            .scenario
            .into_iter()
            .map(Scenario::compile)
            .collect::<Result<Vec<_>>>()?;
        let mut names: Vec<&str> = scenarios.iter().map(|s| s.name.as_str()).collect();
        names.sort_unstable();
        if names.windows(2).any(|w| w[0] == w[1]) {
            return Err(bad("duplicate scenario name"));
        }
        Ok(Self {
            version: def.version,
            issued_at: def.issued_at,
            scenarios,
        })
    }
}

/// Loads a signed scenario package (prost-encoded `Signed`, payload =
/// UTF-8 TOML). Checked are size, `key_id`, the hybrid signature
/// (`CTX_SCENARIO_SET`), and only then content and version monotonicity
/// (`version >= min_version`).
pub fn load_signed_scenarios(
    bytes: &[u8],
    pinned: &HybridPublicKey,
    min_version: u64,
) -> Result<ScenarioSet> {
    if bytes.len() > MAX_PACKAGE_BYTES {
        return Err(ScenarioError::TooLarge {
            size: bytes.len(),
            max: MAX_PACKAGE_BYTES,
        });
    }
    let signed = Signed::decode(bytes).map_err(|e| ScenarioError::Malformed(e.to_string()))?;
    if signed.key_id.as_slice() != pinned.key_id().as_bytes().as_slice() {
        return Err(ScenarioError::UnknownKey);
    }
    let sig =
        HybridSignature::from_bytes(&signed.signature).map_err(|_| ScenarioError::BadSignature)?;
    pinned
        .verify(CTX_SCENARIO_SET, &signed.payload, &sig)
        .map_err(|_| ScenarioError::BadSignature)?;
    let text = std::str::from_utf8(&signed.payload)
        .map_err(|_| ScenarioError::Malformed("payload is not UTF-8".into()))?;
    let set = ScenarioSet::parse_toml(text)?;
    if set.version < min_version {
        return Err(ScenarioError::Rollback {
            got: set.version,
            min: min_version,
        });
    }
    Ok(set)
}

/// Configuration for local (unsigned) scenarios.
#[derive(Debug, Clone, Copy, Default)]
pub struct ScenarioConfig {
    /// Permits unsigned local scenario files (default: `false`).
    pub allow_unsigned_local_scenarios: bool,
}

/// Loads an unsigned local scenario file; only with
/// `allow_unsigned_local_scenarios = true`.
pub fn load_local_scenarios(text: &str, config: &ScenarioConfig) -> Result<ScenarioSet> {
    if !config.allow_unsigned_local_scenarios {
        return Err(ScenarioError::UnsignedNotAllowed);
    }
    ScenarioSet::parse_toml(text)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{sign_package, SSHD_TOML};
    use swarmblock_core::crypto::HybridKeyPair;

    fn one(extra_pattern: &str) -> String {
        format!(
            "version = 1\nissued_at = 1\n[[scenario]]\nname = \"t\"\ndescription = \"d\"\n\
             sources = [\"journald:sshd\"]\npatterns = ['{extra_pattern}']\n\
             ip_field_trust = \"free_text\"\nrequires_tcp_handshake = true\nprotocol = \"ssh\"\n\
             threshold = 3\nwindow_secs = 60\nseverity = 10\n"
        )
    }

    #[test]
    fn valid_set_parses() {
        let set = ScenarioSet::parse_toml(SSHD_TOML).unwrap();
        assert_eq!(set.version, 1);
        assert_eq!(set.scenarios.len(), 2);
        let s = &set.scenarios[0];
        assert!(s.matches_source("journald:sshd"));
        assert!(!s.matches_source("journald:nginx"));
        assert!(s.tcp_established());
    }

    #[test]
    fn container_sources_parse_and_are_separate_namespaces() {
        let toml = SSHD_TOML.replacen(
            "journald:sshd",
            "docker:web\", \"k8s:api\", \"syslog:web",
            1,
        );
        let set = ScenarioSet::parse_toml(&toml).unwrap();
        let s = &set.scenarios[0];
        assert!(s.matches_source("docker:web"));
        assert!(s.matches_source("k8s:api"));
        assert!(s.matches_source("syslog:web"));
        assert!(!s.matches_source("docker:api"));
        assert!(!s.matches_source("k8s:web"));
        assert_eq!(SourceSpec::Docker("a".into()).source_id(), "docker:a");
        assert_eq!(SourceSpec::Kubernetes("a".into()).source_id(), "k8s:a");
        for bad in ["docker:", "docker:a b", "k8s:", "k8s:a/b", "docker:../x"] {
            assert!(SourceSpec::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn rejects_unanchored_pattern() {
        for p in [
            r"from (?P<ip>\S+)$",
            r"^from (?P<ip>\S+)",
            r"^from (?P<ip>\S+)\$",
        ] {
            assert!(ScenarioSet::parse_toml(&one(p)).is_err(), "{p}");
        }
        assert!(ScenarioSet::parse_toml(&one(r"^from (?P<ip>\S+)$")).is_ok());
    }

    #[test]
    fn rejects_alternation_that_defeats_anchors() {
        assert!(ScenarioSet::parse_toml(&one(r"^a(?P<ip>x)|b$")).is_ok());
        // Unbalanced brackets: the core alone is not compilable.
        assert!(ScenarioSet::parse_toml(&one(r"^a)|(b(?P<ip>x)$")).is_err());
    }

    #[test]
    fn alternation_is_still_fully_anchored() {
        let set = ScenarioSet::parse_toml(&one(r"^a(?P<ip>x)|b$")).unwrap();
        let re = &set.scenarios[0].patterns[0];
        assert!(!re.is_match("zzbzz"));
        assert!(!re.is_match("b zz"));
    }

    #[test]
    fn rejects_missing_ip_group_and_unknown_group() {
        assert!(ScenarioSet::parse_toml(&one(r"^from (?P<host>\S+)$")).is_err());
        assert!(ScenarioSet::parse_toml(&one(r"^from (\S+)$")).is_err());
        assert!(ScenarioSet::parse_toml(&one(r"^(?P<ip>\S+) (?P<evil>\S+)$")).is_err());
    }

    #[test]
    fn rejects_oversized_regex() {
        assert!(ScenarioSet::parse_toml(&one(r"^(?P<ip>(?:[a-z]{1000}){1000})$")).is_err());
    }

    #[test]
    fn rejects_unknown_fields() {
        let t = one(r"^(?P<ip>\S+)$").replace("severity = 10", "severity = 10\nbogus = 1");
        assert!(ScenarioSet::parse_toml(&t).is_err());
        let t = format!("{}extra = 1\n", one(r"^(?P<ip>\S+)$"))
            .replace("[[scenario]]", "unknown_top = 1\n[[scenario]]");
        assert!(ScenarioSet::parse_toml(&t).is_err());
    }

    #[test]
    fn rejects_bad_fields() {
        let base = one(r"^(?P<ip>\S+)$");
        for t in [
            base.replace("name = \"t\"", "name = \"Bad_Name\""),
            base.replace("threshold = 3", "threshold = 0"),
            base.replace("window_secs = 60", "window_secs = 0"),
            base.replace("journald:sshd", "journald:-x"),
            base.replace("journald:sshd", "file:relative/path"),
            base.replace("journald:sshd", "file:/var/../etc/shadow"),
            base.replace("journald:sshd", "udp:53"),
            base.replace("severity = 10", "severity = 11"),
            base.replace("severity = 10", "severity = 300"),
            base.replace("severity = 10", "severity = 10\ntransport = \"udp\""),
            base.replace("severity = 10", "severity = 10\ndistinct_users = 2"),
            base.replace("severity = 10", "severity = 10\nxff = true"),
        ] {
            assert!(ScenarioSet::parse_toml(&t).is_err(), "{t}");
        }
    }

    #[test]
    fn severity_bounds_are_0_to_10() {
        let base = one(r"^(?P<ip>\S+)$");
        for ok in ["0", "10"] {
            let t = base.replace("severity = 10", &format!("severity = {ok}"));
            assert!(ScenarioSet::parse_toml(&t).is_ok(), "{ok}");
        }
        let err = ScenarioSet::parse_toml(&base.replace("severity = 10", "severity = 11"))
            .unwrap_err()
            .to_string();
        assert!(err.contains("severity 11 out of range (0..=10)"), "{err}");
    }

    #[test]
    fn rejects_duplicate_names() {
        let one_sc = one(r"^(?P<ip>\S+)$");
        let second = one_sc.split_once("[[scenario]]").unwrap().1;
        let t = format!("{one_sc}[[scenario]]{second}");
        assert!(ScenarioSet::parse_toml(&t).is_err());
    }

    #[test]
    fn signed_package_ok() {
        let key = HybridKeyPair::generate().unwrap();
        let bytes = sign_package(&key, SSHD_TOML);
        let set = load_signed_scenarios(&bytes, key.public_key(), 1).unwrap();
        assert_eq!(set.scenarios.len(), 2);
    }

    #[test]
    fn signed_package_wrong_signature_or_key() {
        let key = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        // Foreign signer: key_id does not match.
        let bytes = sign_package(&other, SSHD_TOML);
        assert!(matches!(
            load_signed_scenarios(&bytes, key.public_key(), 0),
            Err(ScenarioError::UnknownKey)
        ));
        // Matching key_id, but payload changed after signing.
        let mut signed = Signed::decode(sign_package(&key, SSHD_TOML).as_slice()).unwrap();
        signed.payload.extend_from_slice(b"\n# x\n");
        let bytes = signed.encode_to_vec();
        assert!(matches!(
            load_signed_scenarios(&bytes, key.public_key(), 0),
            Err(ScenarioError::BadSignature)
        ));
        // Matching key_id, signature of another key.
        let mut signed = Signed::decode(sign_package(&other, SSHD_TOML).as_slice()).unwrap();
        signed.key_id = key.key_id().as_bytes().to_vec();
        assert!(matches!(
            load_signed_scenarios(&signed.encode_to_vec(), key.public_key(), 0),
            Err(ScenarioError::BadSignature)
        ));
    }

    #[test]
    fn signed_package_older_version_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let bytes = sign_package(&key, SSHD_TOML);
        assert!(matches!(
            load_signed_scenarios(&bytes, key.public_key(), 2),
            Err(ScenarioError::Rollback { got: 1, min: 2 })
        ));
        assert!(load_signed_scenarios(&bytes, key.public_key(), 1).is_ok());
    }

    #[test]
    fn signed_package_too_large_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let big = format!("{SSHD_TOML}\n# {}\n", "x".repeat(MAX_PACKAGE_BYTES));
        let bytes = sign_package(&key, &big);
        assert!(matches!(
            load_signed_scenarios(&bytes, key.public_key(), 0),
            Err(ScenarioError::TooLarge { .. })
        ));
    }

    #[test]
    fn invalid_signed_content_rejected_after_verification() {
        let key = HybridKeyPair::generate().unwrap();
        let bytes = sign_package(&key, "version = 1\nissued_at = 1\nnonsense = 1\n");
        assert!(load_signed_scenarios(&bytes, key.public_key(), 0).is_err());
    }

    #[test]
    fn unsigned_local_needs_switch() {
        assert!(matches!(
            load_local_scenarios(SSHD_TOML, &ScenarioConfig::default()),
            Err(ScenarioError::UnsignedNotAllowed)
        ));
        let cfg = ScenarioConfig {
            allow_unsigned_local_scenarios: true,
        };
        assert!(load_local_scenarios(SSHD_TOML, &cfg).is_ok());
    }
}
