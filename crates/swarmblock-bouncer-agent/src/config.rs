//! Konfiguration des Bouncer-Agents (TOML, unbekannte Felder werden abgelehnt).
//!
//! Schlüsselmaterial steht nie in dieser Datei: die Identität des Agents
//! (hybrider Schlüssel, TLS-Schlüssel und -Zertifikat, gepinnte CA und
//! Endpunkt-Schlüssel) liegt nach `enroll` in `state_dir/identity.bin`.

use std::net::IpAddr;
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;

use crate::error::{AgentError, Result};
use crate::fsutil::{check_exec_path, read_trusted_file};

/// Pull-Endpunkt des Remote-Bouncers (mTLS plus hybride Kanalbindung; die
/// Pins stammen aus dem Enrollment).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullConfig {
    /// Basis-URL (`https://host:port`) des Agent-Listeners; der Host muss im
    /// Serverzertifikat stehen (`agent_pull.server_names` des Remote-Bouncers).
    pub url: String,
    /// Zeitlimit für den Verbindungsaufbau samt Kanalbindung (Sekunden).
    #[serde(default = "d_connect")]
    pub connect_timeout_secs: u64,
    /// Zeitlimit je Anfrage inklusive Antwort (Sekunden).
    #[serde(default = "d_request")]
    pub request_timeout_secs: u64,
    /// Größtes akzeptiertes Antwort-Volumen je Anfrage (Bytes).
    #[serde(default = "d_max_response")]
    pub max_response_bytes: usize,
    /// Der Snapshot wird spätestens nach dieser Zeit neu geholt (Sekunden);
    /// erneuert `valid_until`, auch wenn keine Deltas anfallen.
    #[serde(default = "d_refresh")]
    pub snapshot_refresh_secs: u64,
    /// Kleinste Wartezeit nach einem Fehler (Sekunden).
    #[serde(default = "d_backoff_min")]
    pub backoff_min_secs: u64,
    /// Größte Wartezeit nach Fehlern (Sekunden).
    #[serde(default = "d_backoff_max")]
    pub backoff_max_secs: u64,
    /// Das Zertifikat wird erneuert, sobald weniger als dieser Bruchteil seiner
    /// Gesamtlaufzeit übrig ist (mit Jitter, bis zu 20 % früher).
    #[serde(default = "d_renew_fraction")]
    pub renew_remaining_fraction: f64,
}

/// Lokale IPC zwischen unprivilegiertem Prozess (`run`) und privilegiertem
/// Prozess (`apply-daemon`).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct IpcConfig {
    /// Unix-Socket (Windows: Name der Named Pipe, `\\.\pipe\...`).
    pub socket_path: PathBuf,
    /// Nur für `apply-daemon`: UID des unprivilegierten Prozesses (Peer-Prüfung
    /// per `SO_PEERCRED`/`LOCAL_PEERCRED`); ohne Angabe startet der
    /// `apply-daemon` nicht.
    pub peer_uid: Option<u32>,
    /// Optional zusätzlich die GID des Peers.
    pub peer_gid: Option<u32>,
    /// Größter IPC-Rahmen (Bytes); muss die größte Listen-Nachricht
    /// (`pull.max_response_bytes`) aufnehmen.
    pub max_frame_bytes: usize,
    /// Zeitlimit für das Lesen/Schreiben eines Rahmens und für die Antwort
    /// (Sekunden).
    pub io_timeout_secs: u64,
}

impl Default for IpcConfig {
    fn default() -> Self {
        Self {
            socket_path: default_socket_path(),
            peer_uid: None,
            peer_gid: None,
            max_frame_bytes: d_max_response() + 1024 * 1024,
            io_timeout_secs: 120,
        }
    }
}

#[cfg(unix)]
fn default_socket_path() -> PathBuf {
    "/var/run/swarmblock-bouncer-agent/apply.sock".into()
}

#[cfg(not(unix))]
fn default_socket_path() -> PathBuf {
    r"\\.\pipe\swarmblock-bouncer-agent".into()
}

/// Metriken für „Bouncer nicht synchron“ (TECH_STACK 2.7, 2.10).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsConfig {
    /// Textdatei im Prometheus-Format (Textfile-Collector des
    /// node_exporter), wird bei jedem Durchlauf atomar neu geschrieben.
    pub textfile: PathBuf,
}

/// Grenzen.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct LimitsConfig {
    /// Höchstzahl Einträge im Ziel (Verdrängung nach niedrigstem Score).
    pub max_entries: usize,
    /// Budget für Teilpräfixe beim Ausschneiden von Lücken.
    pub max_parts: usize,
    /// Höchstzahl breiter Admin-Blocks.
    pub max_wide_blocks: usize,
}

impl Default for LimitsConfig {
    fn default() -> Self {
        Self {
            max_entries: 100_000,
            max_parts: 1000,
            max_wide_blocks: 16,
        }
    }
}

/// pf-Backend (FreeBSD/OpenBSD).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PfConfig {
    /// Eigene Tabelle (nur diese wird verändert).
    #[serde(default = "d_pf_table")]
    pub table: String,
    /// Absoluter Pfad von `pfctl`.
    #[serde(default = "d_pfctl")]
    pub pfctl: String,
}

/// Richtung der Windows-Firewall-Regeln.
#[derive(Debug, Clone, Copy, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Direction {
    /// Eingehend (Quelladresse gesperrt).
    Inbound,
    /// Ausgehend (Zieladresse gesperrt).
    Outbound,
}

/// Windows-Firewall-Backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WindowsFirewallConfig {
    /// Absoluter Pfad von `powershell.exe`.
    #[serde(default = "d_powershell")]
    pub powershell: String,
    /// Richtungen, in denen gesperrt wird.
    #[serde(default = "d_directions")]
    pub directions: Vec<Direction>,
}

/// Ziel-Backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum BackendConfig {
    /// BSD pf.
    Pf(PfConfig),
    /// Windows-Firewall.
    WindowsFirewall(WindowsFirewallConfig),
}

/// Gesamtkonfiguration.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentConfig {
    /// Zone, deren Blockliste gilt.
    pub zone_id: String,
    /// Zustandsverzeichnis des unprivilegierten Prozesses (Identität). Muss
    /// diesem Benutzer gehören.
    pub state_dir: PathBuf,
    /// Zustandsverzeichnis des privilegierten Prozesses (Rollback-Zähler,
    /// angewendete Einträge mit `expires_at`). Darf für den unprivilegierten
    /// Benutzer nicht schreibbar sein. Pflicht für `apply-daemon`.
    #[serde(default)]
    pub apply_state_dir: Option<PathBuf>,
    /// Gepinnter hybrider Master-Schlüssel (`HybridPublicKey::to_bytes`).
    pub master_public_key_file: PathBuf,
    /// Abgleichintervall (Sekunden).
    #[serde(default = "d_interval")]
    pub interval_secs: u64,
    /// Lokaler Dry-Run: keine neuen Einträge, Entfernungen laufen weiter.
    #[serde(default)]
    pub dry_run: bool,
    /// Lokale Allowlist (wird nie gesperrt).
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Zusätzliche Never-Block-Netze (Admin-Netze, Master, eigene Egress-IPs).
    #[serde(default)]
    pub never_block: Vec<String>,
    /// Pull-Endpunkt.
    pub pull: PullConfig,
    /// Lokale IPC.
    #[serde(default)]
    pub ipc: IpcConfig,
    /// Metriken (Textfile).
    #[serde(default)]
    pub metrics: Option<MetricsConfig>,
    /// Grenzen.
    #[serde(default)]
    pub limits: LimitsConfig,
    /// Ziel-Backend.
    pub backend: BackendConfig,
    /// Rollback-Schutz bewusst zurücksetzen (`--reset-rollback-state`).
    #[serde(skip)]
    pub reset_rollback_state: bool,
}

fn d_connect() -> u64 {
    10
}
fn d_request() -> u64 {
    60
}
fn d_max_response() -> usize {
    64 * 1024 * 1024
}
fn d_refresh() -> u64 {
    600
}
fn d_backoff_min() -> u64 {
    2
}
fn d_backoff_max() -> u64 {
    300
}
fn d_renew_fraction() -> f64 {
    swarmblock_core::renewal::DEFAULT_RENEW_FRACTION
}
fn d_interval() -> u64 {
    30
}
fn d_pf_table() -> String {
    "swarmblock".into()
}
fn d_pfctl() -> String {
    "/sbin/pfctl".into()
}
fn d_powershell() -> String {
    r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into()
}
fn d_directions() -> Vec<Direction> {
    vec![Direction::Inbound]
}

/// Parst Netze (`1.2.3.0/24` oder Einzeladresse), normalisiert.
pub fn parse_nets(what: &str, items: &[String]) -> Result<Vec<IpNet>> {
    items
        .iter()
        .map(|s| {
            s.trim()
                .parse::<IpNet>()
                .or_else(|_| s.trim().parse::<IpAddr>().map(IpNet::from))
                .map(swarmblock_core::net::normalize_net)
                .map_err(|_| AgentError::Config(format!("{what}: invalid network {s:?}")))
        })
        .collect()
}

/// Gültiger pf-Tabellenname (kein Leerzeichen/Sonderzeichen).
#[must_use]
pub fn valid_table_name(s: &str) -> bool {
    let mut c = s.chars();
    c.next().is_some_and(|f| f.is_ascii_alphabetic())
        && s.len() <= 31
        && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

impl AgentConfig {
    /// Lädt und validiert die Datei.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| AgentError::Config(format!("cannot read {}: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Lädt die Datei für den privilegierten Prozess (`apply-daemon`): wie
    /// [`read_trusted_file`] (kein Symlink, Eigentümer root bzw. eigener
    /// Benutzer, nicht für Gruppe/Andere schreibbar). Zusätzlich muss ein
    /// `pfctl`-Pfad die Programmprüfung bestehen (root-eigen, nicht
    /// gruppen-/weltschreibbar, Elternverzeichnisse nicht weltschreibbar), weil
    /// der Prozess ihn mit erhöhten Rechten startet.
    pub fn load_trusted(path: &Path) -> Result<Self> {
        let bytes = read_trusted_file(path)?;
        let text = String::from_utf8(bytes).map_err(|_| {
            AgentError::Config(format!("config {}: not valid UTF-8", path.display()))
        })?;
        let cfg = Self::parse(&text)?;
        if let BackendConfig::Pf(c) = &cfg.backend {
            check_exec_path(Path::new(&c.pfctl))?;
        }
        Ok(cfg)
    }

    /// Parst und validiert TOML-Text.
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).map_err(|e| AgentError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let bad = |m: &str| Err(AgentError::Config(m.to_owned()));
        if self.zone_id.is_empty() || self.zone_id.len() > 128 {
            return bad("zone_id must be 1 to 128 characters");
        }
        if self.interval_secs == 0 {
            return bad("interval_secs must be > 0");
        }
        parse_nets("allowlist", &self.allowlist)?;
        parse_nets("never_block", &self.never_block)?;
        if let Some(apply) = &self.apply_state_dir {
            let dotdot = |p: &Path| p.components().any(|c| c == std::path::Component::ParentDir);
            if dotdot(apply) || dotdot(&self.state_dir) {
                return bad("state_dir and apply_state_dir must not contain '..'");
            }
            if apply.starts_with(&self.state_dir) || self.state_dir.starts_with(apply) {
                return bad(
                    "apply_state_dir must not equal, contain or lie inside state_dir (the unprivileged process owns state_dir)",
                );
            }
        }
        let p = &self.pull;
        if p.connect_timeout_secs == 0 || p.request_timeout_secs == 0 {
            return bad("pull timeouts must be > 0");
        }
        if p.max_response_bytes == 0 {
            return bad("pull.max_response_bytes must be > 0");
        }
        if p.snapshot_refresh_secs == 0 {
            return bad("pull.snapshot_refresh_secs must be > 0");
        }
        if p.backoff_min_secs == 0 || p.backoff_max_secs < p.backoff_min_secs {
            return bad("pull.backoff_min_secs must be > 0 and <= backoff_max_secs");
        }
        if !(p.renew_remaining_fraction > 0.0 && p.renew_remaining_fraction <= 1.0) {
            return bad("pull.renew_remaining_fraction must be in (0, 1]");
        }
        if self.ipc.max_frame_bytes < p.max_response_bytes {
            return bad("ipc.max_frame_bytes must not be smaller than pull.max_response_bytes");
        }
        if self.ipc.io_timeout_secs == 0 {
            return bad("ipc.io_timeout_secs must be > 0");
        }
        self.pull_endpoint()?;
        let l = &self.limits;
        if l.max_entries == 0 {
            return bad("limits.max_entries must be > 0");
        }
        match &self.backend {
            BackendConfig::Pf(c) => {
                if !valid_table_name(&c.table) {
                    return bad(
                        "backend.table: 1 to 31 characters [A-Za-z0-9_], starting with a letter",
                    );
                }
                if !Path::new(&c.pfctl).is_absolute() {
                    return bad("backend.pfctl must be an absolute path (no PATH lookup)");
                }
            }
            BackendConfig::WindowsFirewall(c) => {
                if !is_windows_absolute(&c.powershell) {
                    return bad("backend.powershell must be an absolute path (no PATH lookup)");
                }
                if c.directions.is_empty() {
                    return bad("backend.directions must not be empty");
                }
                let mut d = c.directions.clone();
                d.sort();
                d.dedup();
                if d.len() != c.directions.len() {
                    return bad("backend.directions must not contain duplicates");
                }
            }
        }
        Ok(())
    }

    /// Host und Port des Pull-Endpunkts (nur HTTPS, ohne Zugangsdaten in der URL).
    pub fn pull_endpoint(&self) -> Result<(String, u16)> {
        let u = url::Url::parse(&self.pull.url)
            .map_err(|e| AgentError::Config(format!("pull.url: invalid URL: {e}")))?;
        if u.scheme() != "https" {
            return Err(AgentError::Config("pull.url must be https://".into()));
        }
        if !u.username().is_empty() || u.password().is_some() {
            return Err(AgentError::Config(
                "pull.url must not contain credentials".into(),
            ));
        }
        if u.query().is_some() || u.fragment().is_some() {
            return Err(AgentError::Config(
                "pull.url must not contain a query or fragment".into(),
            ));
        }
        let host = u
            .host_str()
            .ok_or_else(|| AgentError::Config("pull.url has no host".into()))?
            .trim_matches(|c| c == '[' || c == ']')
            .to_owned();
        Ok((host, u.port_or_known_default().unwrap_or(443)))
    }

    /// URL eines Pfades (`/v1/snapshot`) am Pull-Endpunkt.
    #[must_use]
    pub fn pull_url(&self, path: &str) -> String {
        format!("{}{path}", self.pull.url.trim_end_matches('/'))
    }

    /// Lokale Allowlist.
    pub fn allowlist_nets(&self) -> Result<Vec<IpNet>> {
        parse_nets("allowlist", &self.allowlist)
    }

    /// Konfigurierte Never-Block-Netze plus das IP-Literal des Pull-Endpunkts.
    pub fn never_block_nets(&self) -> Result<Vec<IpNet>> {
        let mut nets = parse_nets("never_block", &self.never_block)?;
        let (host, _) = self.pull_endpoint()?;
        if let Ok(ip) = host.parse::<IpAddr>() {
            nets.push(IpNet::from(swarmblock_core::net::normalize_ip(ip)));
        }
        Ok(nets)
    }
}

/// `C:\...` oder UNC-Pfad (auf allen Plattformen prüfbar).
#[must_use]
pub fn is_windows_absolute(p: &str) -> bool {
    let b = p.as_bytes();
    (b.len() > 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
        || p.starts_with(r"\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
zone_id = "z1"
state_dir = "/var/db/swarmblock-bouncer-agent"
apply_state_dir = "/var/db/swarmblock-bouncer-agent-apply"
master_public_key_file = "/usr/local/etc/swarmblock/master.pub"

[pull]
url = "https://bouncer.example.org:8444"

[backend]
type = "pf"
"#;

    fn with(extra: &str) -> String {
        format!("{extra}\n{MIN}")
    }

    #[test]
    fn minimal_config_has_defaults() {
        let c = AgentConfig::parse(MIN).unwrap();
        assert_eq!(c.interval_secs, 30);
        assert!(!c.dry_run);
        assert_eq!(c.limits.max_entries, 100_000);
        assert_eq!(c.pull.snapshot_refresh_secs, 600);
        assert!(c.ipc.peer_uid.is_none());
        assert!(c.metrics.is_none());
        assert!(c.ipc.max_frame_bytes > c.pull.max_response_bytes);
        match &c.backend {
            BackendConfig::Pf(p) => {
                assert_eq!(p.table, "swarmblock");
                assert_eq!(p.pfctl, "/sbin/pfctl");
            }
            BackendConfig::WindowsFirewall(_) => panic!("wrong backend"),
        }
        assert_eq!(
            c.pull_endpoint().unwrap(),
            ("bouncer.example.org".into(), 8444)
        );
        assert_eq!(
            c.pull_url("/v1/snapshot"),
            "https://bouncer.example.org:8444/v1/snapshot"
        );
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(AgentConfig::parse(&with("bogus = 1")).is_err());
        assert!(AgentConfig::parse(&MIN.replace("[pull]", "[pull]\nbogus = 1")).is_err());
        assert!(
            AgentConfig::parse(&MIN.replace("type = \"pf\"", "type = \"pf\"\nbogus = 1")).is_err()
        );
        assert!(AgentConfig::parse(&MIN.replace("\"pf\"", "\"nft\"")).is_err());
        // Die Bearer-Token-Authentifizierung gibt es für den Agent nicht mehr.
        assert!(AgentConfig::parse(&MIN.replace("[pull]", "[pull]\ntoken_file = \"/t\"")).is_err());
        assert!(AgentConfig::parse(&MIN.replace("[pull]", "[pull]\nca_file = \"/t\"")).is_err());
    }

    #[test]
    fn ipc_and_metrics_sections() {
        let t = format!(
            "{MIN}\n[ipc]\nsocket_path = \"/run/x/apply.sock\"\npeer_uid = 1001\n[metrics]\ntextfile = \"/var/tmp/a.prom\"\n"
        );
        let c = AgentConfig::parse(&t).unwrap();
        assert_eq!(c.ipc.peer_uid, Some(1001));
        assert_eq!(c.ipc.socket_path, PathBuf::from("/run/x/apply.sock"));
        assert!(c.metrics.is_some());
        let small = format!("{MIN}\n[ipc]\nmax_frame_bytes = 10\n");
        assert!(AgentConfig::parse(&small).is_err());
        assert!(AgentConfig::parse(&format!("{MIN}\n[ipc]\nbogus = 1\n")).is_err());
    }

    #[test]
    fn url_rules() {
        for u in [
            "http://bouncer.example.org",
            "https://user:pw@bouncer.example.org",
            "https://bouncer.example.org/?x=1",
            "not a url",
        ] {
            let t = MIN.replace("https://bouncer.example.org:8444", u);
            assert!(AgentConfig::parse(&t).is_err(), "{u}");
        }
    }

    #[test]
    fn backend_validation() {
        let t = MIN.replace("type = \"pf\"", "type = \"pf\"\ntable = \"bad name; rm\"");
        assert!(AgentConfig::parse(&t).is_err());
        let t = MIN.replace("type = \"pf\"", "type = \"pf\"\npfctl = \"pfctl\"");
        assert!(AgentConfig::parse(&t).is_err());
        let win = MIN.replace(
            "type = \"pf\"",
            "type = \"windows_firewall\"\ndirections = [\"inbound\", \"outbound\"]",
        );
        assert!(AgentConfig::parse(&win).is_ok());
        let win = MIN.replace(
            "type = \"pf\"",
            "type = \"windows_firewall\"\npowershell = \"powershell.exe\"",
        );
        assert!(AgentConfig::parse(&win).is_err());
        let win = MIN.replace(
            "type = \"pf\"",
            "type = \"windows_firewall\"\ndirections = []",
        );
        assert!(AgentConfig::parse(&win).is_err());
    }

    #[test]
    fn never_block_contains_endpoint_literal_and_config() {
        let t = with(
            "never_block = [\"198.51.100.7\", \"10.1.0.0/16\"]\nallowlist = [\"203.0.113.0/24\"]",
        )
        .replace("bouncer.example.org", "192.0.2.10");
        let c = AgentConfig::parse(&t).unwrap();
        let nb = c.never_block_nets().unwrap();
        assert!(nb.contains(&"198.51.100.7/32".parse().unwrap()));
        assert!(nb.contains(&"10.1.0.0/16".parse().unwrap()));
        assert!(nb.contains(&"192.0.2.10/32".parse().unwrap()));
        assert_eq!(c.allowlist_nets().unwrap().len(), 1);
        assert!(AgentConfig::parse(&with("allowlist = [\"nope\"]")).is_err());
    }

    #[test]
    fn apply_state_dir_must_be_separate_from_state_dir() {
        for apply in [
            "/var/db/swarmblock-bouncer-agent",
            "/var/db/swarmblock-bouncer-agent/apply",
            "/var/db",
            "/var/db/swarmblock-bouncer-agent/../swarmblock-bouncer-agent",
        ] {
            let t = MIN.replace("/var/db/swarmblock-bouncer-agent-apply", apply);
            assert!(AgentConfig::parse(&t).is_err(), "{apply}");
        }
        assert!(AgentConfig::parse(MIN).is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn load_trusted_checks_the_file_and_pfctl() {
        use std::os::unix::fs::PermissionsExt;
        let dir = crate::fsutil::TempDir::new();
        let pfctl = dir.path().join("pfctl");
        std::fs::write(&pfctl, b"#!/bin/sh\n").unwrap();
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o755)).unwrap();
        let text = MIN.replace(
            "type = \"pf\"",
            &format!("type = \"pf\"\npfctl = \"{}\"", pfctl.display()),
        );
        let cfg = dir.path().join("agent.toml");
        std::fs::write(&cfg, &text).unwrap();
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        AgentConfig::load_trusted(&cfg).unwrap();
        // gruppenschreibbare Konfiguration
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o664)).unwrap();
        assert!(AgentConfig::load_trusted(&cfg).is_err());
        std::fs::set_permissions(&cfg, std::fs::Permissions::from_mode(0o644)).unwrap();
        // Symlink
        let link = dir.path().join("link.toml");
        std::os::unix::fs::symlink(&cfg, &link).unwrap();
        assert!(AgentConfig::load_trusted(&link).is_err());
        // schreibbares pfctl
        std::fs::set_permissions(&pfctl, std::fs::Permissions::from_mode(0o775)).unwrap();
        assert!(AgentConfig::load_trusted(&cfg).is_err());
    }

    #[test]
    fn zero_values_are_rejected() {
        assert!(AgentConfig::parse(&with("interval_secs = 0")).is_err());
        assert!(AgentConfig::parse(&format!("{MIN}\n[limits]\nmax_entries = 0")).is_err());
        assert!(
            AgentConfig::parse(&MIN.replace("[pull]", "[pull]\nrenew_remaining_fraction = 0"))
                .is_err()
        );
    }
}
