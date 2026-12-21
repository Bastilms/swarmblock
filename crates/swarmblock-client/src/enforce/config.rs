//! Configuration of the enforcer process (TOML).
//!
//! The file may only be writable by root/the enforcer user: the
//! local dry-run switch and the allowlist are security-relevant.
//! `load` and `load_master_key` enforce this: symlinks (file or direct
//! parent directory), foreign owners (allowed: root and the UID of the
//! enforcer process), group-/world-writable permissions, and ownership of the
//! IPC peer UID (`ipc.peer_uid`) lead to rejection. The key file
//! `master.pub` must be owned by root (run `enroll` as root).

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ipnet::IpNet;
use serde::Deserialize;
use swarmblock_core::blocklist::DecisionLimits;
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::net::PrefixLimits;

use super::protect::parse_endpoints;
use super::{CoreConfig, ImmediateConfig};
use crate::enforcer::exec::BinPaths;
use crate::enforcer::ufw::MAX_ENTRIES as UFW_MAX_ENTRIES;
use crate::error::{ClientError, Result};
use crate::ipc::{PeerPolicy, ServerConfig, DEFAULT_MAX_FRAME_BYTES};

/// Chosen enforcement backend.
#[derive(Debug, Clone, Copy, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum BackendKind {
    /// nftables (Standard).
    #[default]
    Nftables,
    /// iptables + ipset.
    Iptables,
    /// ufw (experimentell).
    Ufw,
}

/// IPC-Einstellungen.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpcSection {
    /// Path of the socket.
    #[serde(default = "d_socket")]
    pub socket_path: PathBuf,
    /// UID of the unprivileged parser process.
    pub peer_uid: u32,
    /// Optional: GID of the parser process.
    #[serde(default)]
    pub peer_gid: Option<u32>,
    /// Rahmenlimit in Byte.
    #[serde(default = "d_frame")]
    pub max_frame_bytes: usize,
    /// Timeout per frame (seconds).
    #[serde(default = "d_io")]
    pub io_timeout_secs: u64,
    /// Idle timeout (seconds).
    #[serde(default = "d_idle")]
    pub idle_timeout_secs: u64,
    /// Maximum simultaneous connections.
    #[serde(default = "d_conns")]
    pub max_connections: usize,
}

fn d_socket() -> PathBuf {
    "/run/swarmblock/enforcer.sock".into()
}
fn d_frame() -> usize {
    DEFAULT_MAX_FRAME_BYTES
}
fn d_io() -> u64 {
    30
}
fn d_idle() -> u64 {
    60
}
fn d_conns() -> usize {
    8
}

/// Hard upper limits and prefix limits.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsSection {
    /// Maximum entries in the backend set.
    pub max_set_entries: usize,
    /// Maximum number of decisions held.
    pub max_decisions: usize,
    /// Total budget for sub-prefixes arising from cutting.
    pub max_parts: usize,
    /// Maximum number of broad admin blocks.
    pub max_wide_blocks: usize,
    /// Smallest prefix length IPv4 without admin exception (24..=32).
    pub max_width_v4: u8,
    /// Smallest prefix length IPv6 without admin exception (64..=128).
    pub max_width_v6: u8,
    /// Smallest prefix length IPv4 with `admin_wide` (16..=`max_width_v4`).
    pub admin_floor_v4: u8,
    /// Smallest prefix length IPv6 with `admin_wide` (32..=`max_width_v6`).
    pub admin_floor_v6: u8,
    /// TTL cap for `admin_wide` (seconds).
    pub admin_wide_max_ttl_secs: u64,
}

impl Default for LimitsSection {
    fn default() -> Self {
        Self {
            max_set_entries: 100_000,
            max_decisions: 100_000,
            max_parts: 4096,
            max_wide_blocks: 16,
            max_width_v4: PrefixLimits::DEFAULT_MAX_WIDTH_V4,
            max_width_v6: PrefixLimits::DEFAULT_MAX_WIDTH_V6,
            admin_floor_v4: PrefixLimits::ABS_FLOOR_V4,
            admin_floor_v6: PrefixLimits::ABS_FLOOR_V6,
            admin_wide_max_ttl_secs: 7 * 24 * 3600,
        }
    }
}

/// Lokale Sofortsperren.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct ImmediateSection {
    /// TTL cap (seconds).
    pub max_ttl_secs: u64,
    /// New immediate blocks per period.
    pub rate_limit: u32,
    /// Length of the period (seconds).
    pub rate_period_secs: u64,
    /// Maximum number of immediate blocks active at the same time.
    pub max_active: usize,
}

impl Default for ImmediateSection {
    fn default() -> Self {
        Self {
            max_ttl_secs: 3600,
            rate_limit: 20,
            rate_period_secs: 60,
            max_active: 1000,
        }
    }
}

/// Configuration of the enforcer process.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnforcerConfig {
    /// Zone of this client.
    pub zone_id: String,
    /// Own client ID (binding of the target dry run).
    pub client_id: String,
    /// File with the pinned hybrid master key (raw bytes,
    /// `HybridPublicKey::to_bytes`).
    pub master_public_key_file: PathBuf,
    /// Master endpoints as IP literals (optionally with port); at least one
    /// is required, so that the master is never blocked by accident.
    #[serde(default)]
    pub master_endpoints: Vec<String>,
    /// Local allowlist (CIDR).
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Backend.
    #[serde(default)]
    pub backend: BackendKind,
    /// Local dry-run switch.
    #[serde(default)]
    pub dry_run: bool,
    /// Maximum duration of the dry run without extension (seconds); default: off.
    #[serde(default)]
    pub dry_run_max_secs: Option<u64>,
    /// Interval of the periodic alarm log in dry run (seconds).
    #[serde(default = "d_alarm")]
    pub dry_run_alarm_interval_secs: u64,
    /// Time without a valid master message, after which the master counts as
    /// unreachable (seconds).
    #[serde(default = "d_silence")]
    pub master_silence_secs: u64,
    /// Cycle of the periodic reconciliation (seconds).
    #[serde(default = "d_tick")]
    pub tick_secs: u64,
    /// Interval of re-deriving the never-block set (seconds).
    #[serde(default = "d_refresh")]
    pub protect_refresh_secs: u64,
    /// State directory of the enforcer (last accepted list version,
    /// rollback protection across restarts).
    #[serde(default = "d_state_dir")]
    pub state_dir: PathBuf,
    /// IPC.
    pub ipc: IpcSection,
    /// Obergrenzen.
    #[serde(default)]
    pub limits: LimitsSection,
    /// Sofortsperren.
    #[serde(default)]
    pub immediate: ImmediateSection,
    /// Absolute paths of the invoked programs (no `PATH` lookup).
    #[serde(default)]
    pub binaries: BinPaths,
}

fn d_state_dir() -> PathBuf {
    "/var/lib/swarmblock-enforcer".into()
}
fn d_alarm() -> u64 {
    300
}
fn d_silence() -> u64 {
    300
}
fn d_tick() -> u64 {
    5
}
fn d_refresh() -> u64 {
    60
}

impl EnforcerConfig {
    /// Loads and checks the file.
    pub fn load(path: &Path) -> Result<Self> {
        let file = crate::fsutil::read_trusted(path)?;
        let text = String::from_utf8(file.data.clone())
            .map_err(|_| ClientError::Config(format!("{} is not valid UTF-8", path.display())))?;
        let cfg = Self::parse(&text)?;
        file.reject_owner(cfg.ipc.peer_uid, path)?;
        Ok(cfg)
    }

    /// Parses and validates TOML text.
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).map_err(|e| ClientError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        if self.zone_id.is_empty() || self.client_id.is_empty() {
            return Err(ClientError::Config(
                "zone_id and client_id are required".into(),
            ));
        }
        if self.tick_secs == 0 || self.protect_refresh_secs == 0 {
            return Err(ClientError::Config(
                "tick_secs/protect_refresh_secs must be > 0".into(),
            ));
        }
        if self.limits.max_set_entries == 0 || self.limits.max_decisions == 0 {
            return Err(ClientError::Config("limits must be > 0".into()));
        }
        if self.ipc.max_frame_bytes < 1024 {
            return Err(ClientError::Config("ipc.max_frame_bytes too small".into()));
        }
        self.binaries.validate()?;
        if self.backend == BackendKind::Ufw && self.limits.max_set_entries > UFW_MAX_ENTRIES {
            return Err(ClientError::Config(format!(
                "the ufw backend supports at most {UFW_MAX_ENTRIES} entries: set \
                 limits.max_set_entries <= {UFW_MAX_ENTRIES} or use the nftables/iptables backend"
            )));
        }
        self.prefix_limits()?;
        self.allowlist_nets()?;
        if self.master_ips()?.is_empty() {
            return Err(ClientError::Config(
                "master_endpoints must list at least one master address: they form the \
                 never-block set, and without it the enforcer could block the master and \
                 lock this host out of the swarm"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Prefix limits (only narrower values than the defaults are allowed).
    pub fn prefix_limits(&self) -> Result<PrefixLimits> {
        let l = &self.limits;
        PrefixLimits::new(
            l.max_width_v4,
            l.max_width_v6,
            l.admin_floor_v4,
            l.admin_floor_v6,
        )
        .map_err(|e| ClientError::Config(e.to_string()))
    }

    /// Allowlist as typed networks.
    pub fn allowlist_nets(&self) -> Result<Vec<IpNet>> {
        self.allowlist
            .iter()
            .map(|s| {
                s.parse::<IpNet>()
                    .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                    .map_err(|_| ClientError::Config(format!("invalid allowlist entry {s:?}")))
            })
            .collect()
    }

    /// Master endpoints as IPs.
    pub fn master_ips(&self) -> Result<Vec<IpAddr>> {
        parse_endpoints(&self.master_endpoints)
    }

    /// Pinned master key.
    pub fn load_master_key(&self) -> Result<HybridPublicKey> {
        let path = &self.master_public_key_file;
        let file = crate::fsutil::read_trusted(path)?;
        file.reject_owner(self.ipc.peer_uid, path)?;
        HybridPublicKey::from_bytes(&file.data)
            .map_err(|e| ClientError::Config(format!("invalid master key: {e}")))
    }

    /// Configuration of the core.
    pub fn core_config(&self) -> Result<CoreConfig> {
        let l = &self.limits;
        let ttl_ms =
            i64::try_from(l.admin_wide_max_ttl_secs.saturating_mul(1000)).unwrap_or(i64::MAX);
        Ok(CoreConfig {
            zone_id: self.zone_id.clone(),
            client_id: self.client_id.clone(),
            decision_limits: DecisionLimits {
                prefix: self.prefix_limits()?,
                admin_wide_max_ttl_ms: ttl_ms,
            },
            max_decisions: l.max_decisions,
            max_set_entries: l.max_set_entries,
            max_parts: l.max_parts,
            max_wide_blocks: l.max_wide_blocks,
            max_payload_bytes: self.ipc.max_frame_bytes,
            allowlist: self.allowlist_nets()?,
            local_dry_run: self.dry_run,
            dry_run_max: self.dry_run_max_secs.map(Duration::from_secs),
            dry_run_alarm_interval: Duration::from_secs(self.dry_run_alarm_interval_secs.max(1)),
            master_silence: Duration::from_secs(self.master_silence_secs),
            resync_interval: Duration::from_secs(30),
            immediate: ImmediateConfig {
                max_ttl: Duration::from_secs(self.immediate.max_ttl_secs.max(1)),
                rate_limit: self.immediate.rate_limit,
                rate_period: Duration::from_secs(self.immediate.rate_period_secs.max(1)),
                max_active: self.immediate.max_active,
            },
        })
    }

    /// Configuration of the IPC server.
    #[must_use]
    pub fn server_config(&self) -> ServerConfig {
        ServerConfig {
            socket_path: self.ipc.socket_path.clone(),
            peer: PeerPolicy {
                uid: self.ipc.peer_uid,
                gid: self.ipc.peer_gid,
            },
            max_frame_bytes: self.ipc.max_frame_bytes,
            io_timeout: Duration::from_secs(self.ipc.io_timeout_secs.max(1)),
            idle_timeout: Duration::from_secs(self.ipc.idle_timeout_secs.max(1)),
            max_connections: self.ipc.max_connections,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TOP: &str = "zone_id = \"zone-a\"\nclient_id = \"client-1\"\nmaster_public_key_file = \"/etc/swarmblock/master.pub\"\n";
    const EP: &str = "master_endpoints = [\"203.0.113.5:8443\"]\n";
    const IPC: &str = "[ipc]\npeer_uid = 998\n";

    /// Top-level additions before, tables after the IPC section.
    fn text(top: &str, tables: &str) -> String {
        let ep = if top.contains("master_endpoints") {
            ""
        } else {
            EP
        };
        format!("{TOP}{ep}{top}\n{IPC}{tables}\n")
    }

    #[test]
    fn minimal_config_has_safe_defaults() {
        let c = EnforcerConfig::parse(&text("", "")).unwrap();
        assert_eq!(c.backend, BackendKind::Nftables);
        assert!(!c.dry_run);
        assert_eq!(c.dry_run_max_secs, None);
        assert_eq!(
            c.ipc.socket_path,
            PathBuf::from("/run/swarmblock/enforcer.sock")
        );
        let core = c.core_config().unwrap();
        assert_eq!(core.immediate.max_ttl, Duration::from_secs(3600));
        assert!(core.dry_run_max.is_none());
    }

    #[test]
    fn rejects_unknown_fields_and_wider_limits() {
        assert!(EnforcerConfig::parse(&text("bogus = 1", "")).is_err());
        // wider than /24 cannot be configured
        assert!(EnforcerConfig::parse(&text("", "[limits]\nmax_width_v4 = 16")).is_err());
        // narrower is allowed
        assert!(EnforcerConfig::parse(&text(
            "",
            "[limits]\nmax_width_v4 = 28\nadmin_floor_v4 = 24"
        ))
        .is_ok());
        assert!(EnforcerConfig::parse(&text(
            "master_endpoints = [\"master.example.org:8443\"]",
            ""
        ))
        .is_err());
        assert!(EnforcerConfig::parse(&text("allowlist = [\"not-a-net\"]", "")).is_err());
    }

    #[test]
    fn parses_full_config() {
        let t = text(
            "backend = \"iptables\"\ndry_run = true\ndry_run_max_secs = 86400\nmaster_endpoints = [\"203.0.113.5:8443\"]\nallowlist = [\"198.51.100.0/24\", \"203.0.113.9\"]",
            "",
        );
        let c = EnforcerConfig::parse(&t).unwrap();
        assert_eq!(c.backend, BackendKind::Iptables);
        assert_eq!(c.allowlist_nets().unwrap().len(), 2);
        assert_eq!(
            c.master_ips().unwrap(),
            vec!["203.0.113.5".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            c.core_config().unwrap().dry_run_max,
            Some(Duration::from_secs(86400))
        );
    }

    #[test]
    fn ufw_requires_a_small_set_limit() {
        assert!(EnforcerConfig::parse(&text("backend = \"ufw\"", "")).is_err());
        assert!(EnforcerConfig::parse(&text(
            "backend = \"ufw\"",
            "[limits]\nmax_set_entries = 1000"
        ))
        .is_ok());
    }

    #[test]
    fn requires_at_least_one_master_endpoint() {
        let t = format!("{TOP}\n{IPC}");
        let e = EnforcerConfig::parse(&t).unwrap_err().to_string();
        assert!(e.contains("master_endpoints") && e.contains("lock"), "{e}");
        assert!(EnforcerConfig::parse(&text("master_endpoints = []", "")).is_err());
    }

    #[test]
    fn binaries_default_absolute_and_must_stay_absolute() {
        let c = EnforcerConfig::parse(&text("", "")).unwrap();
        assert_eq!(c.binaries.nft, "/usr/sbin/nft");
        assert_eq!(c.binaries.ufw, "/usr/sbin/ufw");
        assert!(
            EnforcerConfig::parse(&format!("{}[binaries]\nnft = \"nft\"\n", text("", ""))).is_err()
        );
        let ok =
            EnforcerConfig::parse(&format!("{}[binaries]\nnft = \"/opt/nft\"\n", text("", "")))
                .unwrap();
        assert_eq!(ok.binaries.nft, "/opt/nft");
    }

    fn write_cfg(dir: &Path, key_file: &Path, peer_uid: u32) -> PathBuf {
        let p = dir.join("enforcer.toml");
        std::fs::write(
            &p,
            format!(
                "zone_id = \"z\"\nclient_id = \"c\"\nmaster_public_key_file = \"{}\"\nmaster_endpoints = [\"203.0.113.5\"]\n[ipc]\npeer_uid = {peer_uid}\n",
                key_file.display()
            ),
        )
        .unwrap();
        p
    }

    #[test]
    fn load_checks_ownership_and_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TempDir::new();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let own = crate::fsutil::process_euid();
        let key = dir.path().join("master.pub");
        // valid, peer UID is another user
        let p = write_cfg(dir.path(), &key, own.wrapping_add(1));
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(EnforcerConfig::load(&p).is_ok());
        // g+w / o+w
        for mode in [0o664, 0o646] {
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(EnforcerConfig::load(&p).is_err());
        }
        // Peer UID owns the file
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        let p2 = write_cfg(dir.path(), &key, own);
        std::fs::set_permissions(&p2, std::fs::Permissions::from_mode(0o644)).unwrap();
        let e = EnforcerConfig::load(&p2).unwrap_err().to_string();
        assert!(e.contains("peer uid"), "{e}");
        // Symlink
        let link = dir.path().join("link.toml");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&p, &link).unwrap();
        assert!(EnforcerConfig::load(&link).is_err());
    }

    #[test]
    fn load_master_key_rejects_untrusted_files() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::testutil::TempDir::new();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        let own = crate::fsutil::process_euid();
        let key = dir.path().join("master.pub");
        let cfg_path = write_cfg(dir.path(), &key, own.wrapping_add(1));
        let cfg: EnforcerConfig =
            EnforcerConfig::parse(&std::fs::read_to_string(&cfg_path).unwrap()).unwrap();
        let pair = swarmblock_core::crypto::HybridKeyPair::generate().unwrap();
        std::fs::write(&key, pair.public_key().to_bytes()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(cfg.load_master_key().is_ok());
        for mode in [0o664, 0o646] {
            std::fs::set_permissions(&key, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(cfg.load_master_key().is_err());
        }
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Elternverzeichnis o+w
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o757)).unwrap();
        assert!(cfg.load_master_key().is_err());
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o755)).unwrap();
        // Symlink
        let real = dir.path().join("real.pub");
        std::fs::rename(&key, &real).unwrap();
        std::os::unix::fs::symlink(&real, &key).unwrap();
        assert!(cfg.load_master_key().is_err());
    }
}
