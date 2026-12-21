//! Konfiguration des Client-Daemons und des Enrollments (TOML).
//!
//! Der lokale Dry-Run-Schalter gehört nicht hierher, sondern in die
//! Konfiguration des Enforcers.

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;

use crate::error::{ClientError, Result};

/// Master-Verbindung.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterSection {
    /// URI des Client-Listeners, z. B. `http://master.example.org:7443`.
    /// Das Schema ist immer `http://` (TLS macht der eigene Connector); der
    /// Host ist der TLS-Servername.
    pub url: String,
    /// TCP-Adresse als `host:port` (Hostname oder IP-Literal).
    pub addr: String,
    /// Kleinste Wartezeit vor einem Verbindungsversuch (Sekunden).
    #[serde(default = "d_reconnect_min")]
    pub reconnect_min_secs: u64,
    /// Größte Wartezeit (Sekunden).
    #[serde(default = "d_reconnect_max")]
    pub reconnect_max_secs: u64,
    /// Intervall des Heartbeats (Sekunden).
    #[serde(default = "d_heartbeat")]
    pub heartbeat_interval_secs: u64,
    /// Das Client-Zertifikat wird erneuert, sobald weniger als dieser Bruchteil
    /// seiner Gesamtlaufzeit übrig ist (mit Jitter, bis zu 20 % früher).
    #[serde(default = "d_renew_fraction")]
    pub renew_remaining_fraction: f64,
}

/// Syslog-Empfänger (TCP, Klartext oder TLS).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyslogSection {
    /// Lauschadresse.
    pub listen: SocketAddr,
    /// Erlaubte Absender-IPs (nicht leer).
    pub allowed_senders: Vec<IpAddr>,
    /// Serverzertifikat (PEM, ggf. mit Kette); aktiviert TLS. Nur zusammen mit
    /// `tls_key_file`.
    #[serde(default)]
    pub tls_cert_file: Option<PathBuf>,
    /// Privater Schlüssel (PEM). Rechteprüfung: kein Symlink, Eigentümer root
    /// oder der Dienstbenutzer, nicht group-/world-lesbar.
    #[serde(default)]
    pub tls_key_file: Option<PathBuf>,
    /// CA (PEM) für Client-Zertifikate der Absender (mTLS). Gesetzt: Absender
    /// müssen ein Zertifikat vorzeigen und erhalten Vertrauensstufe
    /// `SyslogTls` (Sofortsperre erlaubt). Nicht gesetzt: TLS ohne
    /// Client-Authentisierung, keine Sofortsperre.
    #[serde(default)]
    pub tls_client_ca_file: Option<PathBuf>,
    /// Erzwingt als Schlüsselaustausch nur X25519MLKEM768 (5.11). Standard
    /// (`false`): TLS 1.3 mit X25519MLKEM768 und X25519.
    #[serde(default)]
    pub tls_pq_only: bool,
}

/// Eine zu lesende Docker-Container-Quelle: genau eines von `name` und `label`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerContainer {
    /// Exakter Containername (ohne führenden `/`).
    #[serde(default)]
    pub name: Option<String>,
    /// Label-Selektor `schlüssel=wert` (exakte Übereinstimmung, kein Muster).
    #[serde(default)]
    pub label: Option<String>,
    /// Logischer Quellname (`docker:<source_name>` in Szenarien). Standard bei
    /// `name`: der Containername; bei `label` Pflicht.
    #[serde(default)]
    pub source_name: Option<String>,
}

impl DockerContainer {
    /// Der wirksame logische Quellname.
    #[must_use]
    pub fn effective_source_name(&self) -> Option<&str> {
        self.source_name.as_deref().or(self.name.as_deref())
    }
}

/// Docker-Quelle: der Daemon liest über den Unix-Socket des
/// `docker-reader`-Prozesses (nie selbst vom Docker-Socket).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DockerSection {
    /// Socket des Docker-Daemons (nur vom Reader-Prozess verwendet).
    #[serde(default = "d_docker_socket")]
    pub docker_socket: PathBuf,
    /// Socket des Reader-Prozesses (Reader lauscht, Daemon verbindet sich).
    #[serde(default = "d_reader_socket")]
    pub reader_socket: PathBuf,
    /// Benutzer des Reader-Prozesses: der Daemon akzeptiert nur diesen Peer.
    #[serde(default = "d_reader_user")]
    pub reader_user: String,
    /// Zu lesende Container (nicht leer; kein „alle“).
    #[serde(default)]
    pub containers: Vec<DockerContainer>,
    /// Höchstalter einer Logzeile nach ihrem Docker-Zeitstempel in Sekunden;
    /// ältere Zeilen (z. B. nach einem Stau) werden verworfen und gezählt.
    #[serde(default = "d_max_line_age_secs")]
    pub max_line_age_secs: u64,
    /// Höchstzahl Zeilen pro Sekunde und Container (Token-Bucket im Reader);
    /// der Überschuss wird verworfen und gezählt.
    #[serde(default = "d_max_lines_per_sec")]
    pub max_lines_per_sec_per_container: u32,
}

/// Auswahl von Pod-Logs unter `base_path`.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PodSelector {
    /// Exakter Namespace.
    pub namespace: String,
    /// Podname: exakt oder mit abschließendem `*` als Präfix (`web-*`).
    pub pod: String,
    /// Exakter Containername.
    pub container: String,
    /// Logischer Quellname (`k8s:<source_name>` in Szenarien); Standard: `container`.
    #[serde(default)]
    pub source_name: Option<String>,
}

impl PodSelector {
    /// Der wirksame logische Quellname.
    #[must_use]
    pub fn effective_source_name(&self) -> &str {
        self.source_name.as_deref().unwrap_or(&self.container)
    }
}

/// Kubernetes-Quelle: Pod-Logs vom Node-Dateisystem (CRI-Format).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KubernetesSection {
    /// Basisverzeichnis der Pod-Logs.
    #[serde(default = "d_pods_dir")]
    pub base_path: PathBuf,
    /// Auswahl (nicht leer).
    #[serde(default)]
    pub pods: Vec<PodSelector>,
    /// Höchstzahl gleichzeitig gelesener Logdateien je Selektor (zusätzlich
    /// zur globalen Obergrenze); es zählen die zuletzt geänderten Dateien.
    #[serde(default = "d_max_files_per_selector")]
    pub max_files_per_selector: usize,
    /// Höchstalter einer Logzeile nach ihrem CRI-Zeitstempel in Sekunden;
    /// ältere Zeilen werden verworfen und gezählt.
    #[serde(default = "d_max_line_age_secs")]
    pub max_line_age_secs: u64,
}

/// Log-Quellen.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesSection {
    /// Zu lesende Logdateien (absolute Pfade).
    #[serde(default)]
    pub files: Vec<PathBuf>,
    /// journald-Units.
    #[serde(default)]
    pub journald_units: Vec<String>,
    /// Optionaler Syslog-Empfänger.
    #[serde(default)]
    pub syslog: Option<SyslogSection>,
    /// Absoluter Pfad zu `journalctl` (kein `PATH`-Lookup).
    #[serde(default = "d_journalctl")]
    pub journalctl_path: PathBuf,
    /// Docker-Container (über den `docker-reader`-Prozess).
    #[serde(default)]
    pub docker: Option<DockerSection>,
    /// Kubernetes-Pod-Logs vom Node-Dateisystem.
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
    /// Dauer einer Sofortsperre (Sekunden); der Enforcer deckelt sie.
    pub ttl_secs: u32,
    /// Höchstzahl Sofortsperren je IP/Aggregat und Zeitraum.
    pub limit: u32,
    /// Länge des Zeitraums (Sekunden).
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

/// Konfiguration des Client-Daemons.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    /// Zustandsverzeichnis (SQLite-Datenbank, Schlüssel unter `keys/`).
    pub state_dir: PathBuf,
    /// Dienstbenutzer des Daemons; `enroll` (als root) übergibt `state_dir`
    /// an diesen Benutzer.
    #[serde(default = "d_service_user")]
    pub service_user: String,
    /// Master.
    pub master: MasterSection,
    /// Ablageort des gepinnten Master-Schlüssels für den Enforcer (Rohbytes,
    /// `master_public_key_file` der Enforcer-Konfiguration); wird vom
    /// Enrollment geschrieben (Modus 0644, der Schlüssel ist öffentlich).
    #[serde(default = "d_master_key_file")]
    pub master_key_file: PathBuf,
    /// Signiertes Szenario-Paket.
    pub scenario_package: PathBuf,
    /// Socket des Enforcers.
    #[serde(default = "d_socket")]
    pub enforcer_socket: PathBuf,
    /// Lokale Allowlist (CIDR).
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Vertraute Reverse-Proxys (CIDR) für `X-Forwarded-For`.
    #[serde(default)]
    pub trusted_proxies: Vec<String>,
    /// Sendeintervall der Signal-Batches (Sekunden, 1 bis 5).
    #[serde(default = "d_interval")]
    pub batch_interval_secs: u64,
    /// Höchstzahl Signale je Batch; ein volles Batch wird sofort gesendet.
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

/// Obergrenze für `batch_max` (Standardlimit des Masters: 500 je Batch).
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
    /// Lädt und validiert die Datei.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| ClientError::Config(format!("cannot read {}: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Parst und validiert TOML-Text.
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

    /// Lokale Allowlist als Netze.
    pub fn allowlist_nets(&self) -> Result<Vec<IpNet>> {
        parse_nets("allowlist", &self.allowlist)
    }

    /// Vertraute Proxys als Netze.
    pub fn trusted_proxy_nets(&self) -> Result<Vec<IpNet>> {
        parse_nets("trusted_proxies", &self.trusted_proxies)
    }

    /// Pfad der SQLite-Datenbank.
    #[must_use]
    pub fn db_path(&self) -> PathBuf {
        self.state_dir.join(DB_FILE)
    }

    /// Verzeichnis der Schlüsseldateien.
    #[must_use]
    pub fn keys_dir(&self) -> PathBuf {
        self.state_dir.join("keys")
    }
}

/// Logischer Quellname: Syslog-Programmname, beginnt mit Buchstabe/Ziffer.
fn valid_source_name(s: &str) -> bool {
    swarmblock_scenario::valid_app_name(s) && s.starts_with(|c: char| c.is_ascii_alphanumeric())
}

/// Docker-Containername (`[a-zA-Z0-9][a-zA-Z0-9_.-]*`, hier bis 48 Zeichen).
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

/// Prüft einen Benutzernamen (`[a-z_][a-z0-9_-]{0,31}`).
#[must_use]
pub fn valid_user_name(s: &str) -> bool {
    let mut it = s.bytes();
    s.len() <= 32
        && it
            .next()
            .is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && it.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// Name der Datenbankdatei im Zustandsverzeichnis.
pub const DB_FILE: &str = "state.db";

/// Löst `host:port` zu Socket-Adressen auf.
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
        // Einzeln, ohne Zertifikat, relative Pfade.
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
            // keine Container
            "",
            // weder Name noch Label / beides
            "[[sources.docker.containers]]\nsource_name = \"x\"\n",
            "[[sources.docker.containers]]\nname = \"a\"\nlabel = \"k=v\"\n",
            // Wildcards und Sonderzeichen
            "[[sources.docker.containers]]\nname = \"*\"\n",
            "[[sources.docker.containers]]\nname = \"web*\"\n",
            "[[sources.docker.containers]]\nname = \"/web\"\n",
            "[[sources.docker.containers]]\nname = \"\"\n",
            // Label ohne Wert / ohne Quellnamen
            "[[sources.docker.containers]]\nlabel = \"app\"\nsource_name = \"a\"\n",
            "[[sources.docker.containers]]\nlabel = \"app=\"\nsource_name = \"a\"\n",
            "[[sources.docker.containers]]\nlabel = \"app=api\"\n",
            // ungültiger Quellname
            "[[sources.docker.containers]]\nname = \"web\"\nsource_name = \"a b\"\n",
            // Pfade / Benutzer
            "reader_socket = \"r.sock\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            "docker_socket = \"d.sock\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            "reader_user = \"Root\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            // unbekanntes Feld
            "tcp = \"1.2.3.4:2375\"\n[[sources.docker.containers]]\nname = \"w\"\n",
            // Alter und Ratenlimit außerhalb des Bereichs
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
