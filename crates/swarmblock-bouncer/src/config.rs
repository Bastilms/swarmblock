//! Konfiguration des Bouncers (TOML, unbekannte Felder werden abgelehnt).
//!
//! Zugangsdaten zu den Zielen stehen nie in dieser Datei, nur Pfade zu
//! Secret-Dateien (Modus 0600).

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};

use ipnet::IpNet;
use serde::Deserialize;

use crate::error::{BouncerError, Result};

/// Master-Verbindung.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MasterSection {
    /// URI des Client-Listeners (`http://host:port`; TLS macht der Connector).
    pub url: String,
    /// TCP-Adresse als `host:port`.
    pub addr: String,
    /// Kleinste Wartezeit vor einem Verbindungsversuch (Sekunden).
    #[serde(default = "d_reconnect_min")]
    pub reconnect_min_secs: u64,
    /// Größte Wartezeit (Sekunden).
    #[serde(default = "d_reconnect_max")]
    pub reconnect_max_secs: u64,
    /// Heartbeat-Intervall (Sekunden).
    #[serde(default = "d_heartbeat")]
    pub heartbeat_interval_secs: u64,
    /// Das Zertifikat wird erneuert, sobald weniger als dieser Bruchteil seiner
    /// Gesamtlaufzeit übrig ist (mit Jitter, bis zu 20 % früher).
    #[serde(default = "d_renew_fraction")]
    pub renew_remaining_fraction: f64,
}

/// Cloudflare-Account-Liste (IP-Liste).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CloudflareConfig {
    /// Name des Ziels (Label in Logs/Metriken).
    pub name: String,
    /// Account-ID.
    pub account_id: String,
    /// ID der IP-Liste, die ausschließlich dieser Bouncer verwaltet.
    pub list_id: String,
    /// Datei mit dem API-Token (Modus 0600).
    pub api_token_file: PathBuf,
    /// Höchstzahl Einträge in der Liste.
    #[serde(default = "d_cf_max")]
    pub max_entries: usize,
    /// API-Basis (Standard: `https://api.cloudflare.com/client/v4`).
    #[serde(default = "d_cf_base")]
    pub api_base: String,
}

/// Verweis auf ein AWS-WAF-IPSet.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct IpSetRef {
    /// Name des IPSets.
    pub name: String,
    /// ID des IPSets.
    pub id: String,
}

/// AWS-WAF-v2-IPSets (getrennt für IPv4 und IPv6).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AwsWafConfig {
    /// Name des Ziels.
    pub name: String,
    /// Region (bei `CLOUDFRONT` zwingend `us-east-1`).
    pub region: String,
    /// `REGIONAL` oder `CLOUDFRONT`.
    #[serde(default = "d_scope")]
    pub scope: String,
    /// IPSet für IPv4.
    pub ipset_v4: IpSetRef,
    /// IPSet für IPv6 (ohne: IPv6-Einträge werden nicht geschrieben).
    #[serde(default)]
    pub ipset_v6: Option<IpSetRef>,
    /// Datei mit `aws_access_key_id=`, `aws_secret_access_key=` und optional
    /// `aws_session_token=` (Modus 0600). Ohne Angabe: Umgebungsvariablen
    /// `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`.
    #[serde(default)]
    pub credentials_file: Option<PathBuf>,
    /// Höchstzahl Einträge je IPSet (AWS-Limit: 10000).
    #[serde(default = "d_aws_max")]
    pub max_entries: usize,
    /// Endpunkt statt `https://wafv2.<region>.amazonaws.com`.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Bestätigt, dass Einträge, die nicht zuletzt von diesem Bouncer in die
    /// IPSets geschrieben wurden, überschrieben werden dürfen (`UpdateIPSet`
    /// ersetzt das ganze Set). Ohne Bestätigung bricht das Ziel bei fremden
    /// Einträgen ab.
    #[serde(default)]
    pub take_ownership: bool,
}

/// OPNsense-Alias.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpnsenseConfig {
    /// Name des Ziels.
    pub name: String,
    /// Basis-URL, z. B. `https://fw.example.org`.
    pub base_url: String,
    /// Name des (vorher angelegten) Aliases, den dieser Bouncer verwaltet.
    pub alias: String,
    /// Datei mit `key=` und `secret=` (Modus 0600).
    pub api_credentials_file: PathBuf,
    /// CA (PEM), der das Serverzertifikat vertraut wird (Pinning); ohne
    /// Angabe gelten die eingebauten Mozilla-Wurzeln.
    #[serde(default)]
    pub ca_file: Option<PathBuf>,
    /// Höchstzahl Einträge im Alias.
    #[serde(default = "d_opn_max")]
    pub max_entries: usize,
}

/// Ziel-Backend.
#[derive(Debug, Clone, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum TargetConfig {
    /// Cloudflare.
    Cloudflare(CloudflareConfig),
    /// AWS WAF v2.
    AwsWaf(AwsWafConfig),
    /// OPNsense.
    Opnsense(OpnsenseConfig),
}

impl TargetConfig {
    /// Name des Ziels.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::Cloudflare(c) => &c.name,
            Self::AwsWaf(c) => &c.name,
            Self::Opnsense(c) => &c.name,
        }
    }
}

/// Pull-Endpunkt (HTTPS, nur lesend).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PullSection {
    /// Lauschadresse.
    pub listen: SocketAddr,
    /// Serverzertifikat (PEM, Kette).
    pub cert_file: PathBuf,
    /// Privater Schlüssel (PEM).
    pub key_file: PathBuf,
    /// Abgelöst: statische Token-Datei. Pull-Tokens werden mit
    /// `swarmblock-bouncer pull-token create|list|revoke` verwaltet; ist dieses
    /// Feld gesetzt, verweigert die Konfiguration den Start mit einem Hinweis.
    #[serde(default)]
    pub token_file: Option<PathBuf>,
    /// Erlaubte Abnehmer-Netze (leer = alle).
    #[serde(default)]
    pub allowed_networks: Vec<String>,
    /// Anfragen je Minute und Token bzw. Quell-IP (IPv6 je /64).
    #[serde(default = "d_rate")]
    pub rate_limit_per_min: u32,
    /// Gleichzeitige Verbindungen je Quell-IP (IPv6 je /64).
    #[serde(default = "d_conns_per_ip")]
    pub max_connections_per_ip: usize,
}

/// Pull-Listener für Bouncer-Agents: mTLS mit Zertifikaten der eigenen CA des
/// Remote-Bouncers plus hybride Kanalbindung (TECH_STACK 2.10, 5.11). Läuft
/// getrennt vom Token-Endpunkt `[pull]`, damit die Kanalbindung vor dem
/// HTTP-Start stattfinden kann.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AgentPullSection {
    /// Lauschadresse.
    pub listen: SocketAddr,
    /// DNS-Namen und IP-Adressen, unter denen Agents den Listener erreichen
    /// (Subject Alternative Names des Serverzertifikats).
    pub server_names: Vec<String>,
    /// `host:port`, den das Enrollment-Token den Agents als Endpunkt nennt.
    pub endpoint: String,
    /// Gültigkeit der Agent-Zertifikate (Sekunden); die Agents erneuern sie
    /// rechtzeitig selbst.
    #[serde(default = "d_agent_cert_secs")]
    pub cert_validity_secs: u64,
    /// Erlaubte Netze der Agents (leer = alle).
    #[serde(default)]
    pub allowed_networks: Vec<String>,
    /// Anfragen je Minute und Agent bzw. Quell-IP (IPv6 je /64).
    #[serde(default = "d_rate")]
    pub rate_limit_per_min: u32,
    /// Gleichzeitige Verbindungen je Quell-IP (IPv6 je /64).
    #[serde(default = "d_conns_per_ip")]
    pub max_connections_per_ip: usize,
}

/// Prometheus-Endpunkt (nur Loopback).
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MetricsSection {
    /// Lauschadresse (Loopback).
    pub listen: SocketAddr,
}

/// Konfiguration des Bouncers.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BouncerConfig {
    /// Zustandsverzeichnis (Schlüssel, gepinnte Werte, Rollback-Zähler).
    pub state_dir: PathBuf,
    /// Master.
    pub master: MasterSection,
    /// Lokaler Dry-Run-Schalter (Oder-Verknüpfung mit den Master-Schaltern).
    #[serde(default)]
    pub dry_run: bool,
    /// Lokale Allowlist (CIDR); wird nie gesperrt.
    #[serde(default)]
    pub allowlist: Vec<String>,
    /// Never-Block-Menge (CIDR): Admin-Netze, Master-Endpunkte, eigene
    /// Egress-Adressen, Adressen der Ziel-APIs.
    #[serde(default)]
    pub never_block: Vec<String>,
    /// Abgleichintervall (Sekunden); entfernt auch abgelaufene Einträge.
    #[serde(default = "d_sync")]
    pub sync_interval_secs: u64,
    /// Budget für Teilpräfixe beim Ausschneiden geschützter Adressen.
    #[serde(default = "d_parts")]
    pub max_parts: usize,
    /// Höchstzahl gleichzeitig durchgesetzter breiter Admin-Blocks.
    #[serde(default = "d_wide")]
    pub max_wide_blocks: usize,
    /// Ziel-Backends.
    #[serde(default)]
    pub targets: Vec<TargetConfig>,
    /// Pull-Endpunkt (Reverse-Proxys/Provider, Bearer-Token).
    #[serde(default)]
    pub pull: Option<PullSection>,
    /// Pull-Listener für Bouncer-Agents (mTLS plus Kanalbindung).
    #[serde(default)]
    pub agent_pull: Option<AgentPullSection>,
    /// Metriken.
    #[serde(default)]
    pub metrics: Option<MetricsSection>,
    /// Kommandozeilen-Schalter `--reset-rollback-state` (nicht in der Datei).
    #[serde(skip)]
    pub reset_rollback_state: bool,
}

fn d_reconnect_min() -> u64 {
    1
}
fn d_reconnect_max() -> u64 {
    60
}
fn d_heartbeat() -> u64 {
    15
}
fn d_renew_fraction() -> f64 {
    swarmblock_core::renewal::DEFAULT_RENEW_FRACTION
}
fn d_cf_max() -> usize {
    10_000
}
fn d_cf_base() -> String {
    "https://api.cloudflare.com/client/v4".into()
}
fn d_scope() -> String {
    "REGIONAL".into()
}
fn d_aws_max() -> usize {
    10_000
}
fn d_opn_max() -> usize {
    50_000
}
fn d_agent_cert_secs() -> u64 {
    7 * 86_400
}
fn d_rate() -> u32 {
    60
}
fn d_conns_per_ip() -> usize {
    16
}
fn d_sync() -> u64 {
    30
}
fn d_parts() -> usize {
    1000
}
fn d_wide() -> usize {
    4
}

/// Parst CIDR- oder Einzeladressen-Einträge.
pub fn parse_nets(what: &str, items: &[String]) -> Result<Vec<IpNet>> {
    items
        .iter()
        .map(|s| {
            s.parse::<IpNet>()
                .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                .map_err(|_| BouncerError::Config(format!("invalid {what} entry: {s}")))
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
        Err(BouncerError::Config(format!(
            "{what} must be host:port, got {s:?}"
        )))
    }
}

fn valid_label(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
}

/// Erlaubt `https://`; `http://` nur für Loopback (lokale Gateways, Tests).
fn check_api_url(what: &str, url: &str) -> Result<()> {
    let parsed = reqwest::Url::parse(url)
        .map_err(|e| BouncerError::Config(format!("{what}: invalid URL: {e}")))?;
    let host = parsed.host_str().unwrap_or_default();
    let loopback = host == "localhost"
        || host
            .trim_matches(|c| c == '[' || c == ']')
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    match parsed.scheme() {
        "https" => Ok(()),
        "http" if loopback => Ok(()),
        _ => Err(BouncerError::Config(format!(
            "{what}: must be https:// (http:// is only allowed for loopback hosts)"
        ))),
    }
}

impl BouncerConfig {
    /// Lädt und validiert die Datei.
    pub fn load(path: &Path) -> Result<Self> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| BouncerError::Config(format!("cannot read {}: {e}", path.display())))?;
        Self::parse(&text)
    }

    /// Parst und validiert TOML-Text.
    pub fn parse(text: &str) -> Result<Self> {
        let cfg: Self = toml::from_str(text).map_err(|e| BouncerError::Config(e.to_string()))?;
        cfg.validate()?;
        Ok(cfg)
    }

    fn validate(&self) -> Result<()> {
        let bad = |m: String| Err(BouncerError::Config(m));
        if !self.master.url.starts_with("http://") {
            return bad(
                "master.url must start with http:// (TLS is handled by the connector)".into(),
            );
        }
        check_host_port("master.addr", &self.master.addr)?;
        if self.master.reconnect_min_secs == 0
            || self.master.reconnect_max_secs < self.master.reconnect_min_secs
        {
            return bad("master.reconnect_min_secs must be > 0 and <= reconnect_max_secs".into());
        }
        if self.master.heartbeat_interval_secs == 0 {
            return bad("master.heartbeat_interval_secs must be > 0".into());
        }
        if !(self.master.renew_remaining_fraction > 0.0
            && self.master.renew_remaining_fraction <= 1.0)
        {
            return bad("master.renew_remaining_fraction must be in (0, 1]".into());
        }
        if self.sync_interval_secs == 0 {
            return bad("sync_interval_secs must be > 0".into());
        }
        if self.max_parts == 0 {
            return bad("max_parts must be > 0".into());
        }
        parse_nets("allowlist", &self.allowlist)?;
        parse_nets("never_block", &self.never_block)?;
        let mut names = std::collections::BTreeSet::new();
        for t in &self.targets {
            if !valid_label(t.name()) {
                return bad(format!(
                    "target name {:?} must be 1-64 characters of [A-Za-z0-9_-]",
                    t.name()
                ));
            }
            if !names.insert(t.name().to_owned()) {
                return bad(format!("duplicate target name {:?}", t.name()));
            }
            match t {
                TargetConfig::Cloudflare(c) => {
                    if c.max_entries == 0 {
                        return bad("cloudflare max_entries must be > 0".into());
                    }
                    for (what, v) in [("account_id", &c.account_id), ("list_id", &c.list_id)] {
                        if !valid_label(v) {
                            return bad(format!("cloudflare {what} has invalid characters"));
                        }
                    }
                    check_api_url("cloudflare api_base", &c.api_base)?;
                }
                TargetConfig::AwsWaf(c) => {
                    if c.max_entries == 0 {
                        return bad("aws_waf max_entries must be > 0".into());
                    }
                    if c.scope != "REGIONAL" && c.scope != "CLOUDFRONT" {
                        return bad("aws_waf scope must be REGIONAL or CLOUDFRONT".into());
                    }
                    if c.scope == "CLOUDFRONT" && c.region != "us-east-1" {
                        return bad("aws_waf scope CLOUDFRONT requires region us-east-1".into());
                    }
                    if !valid_label(&c.region) {
                        return bad("aws_waf region has invalid characters".into());
                    }
                    if let Some(e) = &c.endpoint {
                        check_api_url("aws_waf endpoint", e)?;
                    }
                }
                TargetConfig::Opnsense(c) => {
                    if c.max_entries == 0 {
                        return bad("opnsense max_entries must be > 0".into());
                    }
                    if !valid_label(&c.alias) {
                        return bad("opnsense alias has invalid characters".into());
                    }
                    check_api_url("opnsense base_url", &c.base_url)?;
                }
            }
        }
        if let Some(a) = &self.agent_pull {
            parse_nets("agent_pull.allowed_networks", &a.allowed_networks)?;
            if a.server_names.is_empty() || a.server_names.iter().any(|n| n.trim().is_empty()) {
                return bad("agent_pull.server_names must list at least one DNS name or IP".into());
            }
            check_host_port("agent_pull.endpoint", &a.endpoint)?;
            if a.cert_validity_secs == 0 {
                return bad("agent_pull.cert_validity_secs must be > 0".into());
            }
            if a.rate_limit_per_min == 0 {
                return bad("agent_pull.rate_limit_per_min must be > 0".into());
            }
            if a.max_connections_per_ip == 0 {
                return bad("agent_pull.max_connections_per_ip must be > 0".into());
            }
        }
        if let Some(p) = &self.pull {
            if p.token_file.is_some() {
                return bad(
                    "pull.token_file is no longer supported: manage pull tokens with \
                     `swarmblock-bouncer pull-token create|list|revoke` and remove the \
                     setting (tokens from the old file are not imported; create new ones)"
                        .into(),
                );
            }
            parse_nets("pull.allowed_networks", &p.allowed_networks)?;
            if p.rate_limit_per_min == 0 {
                return bad("pull.rate_limit_per_min must be > 0".into());
            }
            if p.max_connections_per_ip == 0 {
                return bad("pull.max_connections_per_ip must be > 0".into());
            }
        }
        if let Some(m) = &self.metrics {
            if !m.listen.ip().is_loopback() {
                return bad("metrics.listen must be a loopback address".into());
            }
        }
        Ok(())
    }

    /// Zusätzliche Prüfung für `run`: mindestens ein Ziel oder der Pull-Endpunkt.
    pub fn validate_for_run(&self) -> Result<()> {
        if self.targets.is_empty() && self.pull.is_none() && self.agent_pull.is_none() {
            return Err(BouncerError::Config(
                "nothing to serve: configure at least one [[targets]] entry, [pull] or [agent_pull]"
                    .into(),
            ));
        }
        Ok(())
    }

    /// Lokale Allowlist.
    pub fn allowlist_nets(&self) -> Result<Vec<IpNet>> {
        parse_nets("allowlist", &self.allowlist)
    }

    /// Never-Block-Menge: konfigurierte Netze plus die IP-Literale der
    /// Ziel-API-Endpunkte.
    pub fn never_block_nets(&self) -> Result<Vec<IpNet>> {
        let mut nets = parse_nets("never_block", &self.never_block)?;
        let mut add_host = |url: &str| {
            if let Some(ip) = reqwest::Url::parse(url)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
                .and_then(|h| {
                    h.trim_matches(|c| c == '[' || c == ']')
                        .parse::<IpAddr>()
                        .ok()
                })
            {
                nets.push(IpNet::from(ip));
            }
        };
        for t in &self.targets {
            match t {
                TargetConfig::Cloudflare(c) => add_host(&c.api_base),
                TargetConfig::AwsWaf(c) => {
                    if let Some(e) = &c.endpoint {
                        add_host(e);
                    }
                }
                TargetConfig::Opnsense(c) => add_host(&c.base_url),
            }
        }
        if let Some((host, _)) = self.master.addr.rsplit_once(':') {
            if let Ok(ip) = host
                .trim_matches(|c| c == '[' || c == ']')
                .parse::<IpAddr>()
            {
                nets.push(IpNet::from(ip));
            }
        }
        Ok(nets)
    }

    /// Hostnamen (keine IP-Literale) der Ziel-API-Endpunkte und des Masters.
    /// Ihre aufgelösten Adressen werden als Never-Block aufgenommen.
    #[must_use]
    pub fn never_block_hosts(&self) -> Vec<String> {
        let mut hosts = Vec::new();
        let mut add = |h: Option<String>| {
            if let Some(h) = h {
                let h = h.trim_matches(|c| c == '[' || c == ']').to_owned();
                if !h.is_empty() && h.parse::<IpAddr>().is_err() && !hosts.contains(&h) {
                    hosts.push(h);
                }
            }
        };
        let url_host = |u: &str| {
            reqwest::Url::parse(u)
                .ok()
                .and_then(|u| u.host_str().map(str::to_owned))
        };
        for t in &self.targets {
            match t {
                TargetConfig::Cloudflare(c) => add(url_host(&c.api_base)),
                TargetConfig::AwsWaf(c) => add(c.endpoint.as_deref().map_or_else(
                    || Some(format!("wafv2.{}.amazonaws.com", c.region)),
                    url_host,
                )),
                TargetConfig::Opnsense(c) => add(url_host(&c.base_url)),
            }
        }
        add(self.master.addr.rsplit_once(':').map(|(h, _)| h.to_owned()));
        hosts
    }

    /// Verzeichnis der Schlüsseldateien.
    #[must_use]
    pub fn keys_dir(&self) -> PathBuf {
        self.state_dir.join("keys")
    }

    /// Verzeichnis der gepinnten Werte.
    #[must_use]
    pub fn pinned_dir(&self) -> PathBuf {
        self.state_dir.join("pinned")
    }
}

/// Löst Hostnamen auf (für Never-Block). Nicht auflösbare Namen werden
/// übersprungen; die Adressen dürfen nur schützen.
pub async fn resolve_hosts(hosts: &[String]) -> Vec<IpNet> {
    let mut out = Vec::new();
    for h in hosts {
        let r = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::net::lookup_host((h.as_str(), 443)),
        )
        .await;
        match r {
            Ok(Ok(addrs)) => {
                out.extend(addrs.map(|a| IpNet::from(swarmblock_core::net::normalize_ip(a.ip()))))
            }
            Ok(Err(e)) => tracing::warn!("cannot resolve {h} for the never-block set: {e}"),
            Err(_) => tracing::warn!("resolving {h} for the never-block set timed out"),
        }
    }
    out
}

/// Löst `host:port` auf.
pub async fn resolve_addrs(host_port: &str) -> Result<Vec<SocketAddr>> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(host_port)
        .await
        .map_err(|e| BouncerError::Network(format!("cannot resolve {host_port}: {e}")))?
        .collect();
    if addrs.is_empty() {
        return Err(BouncerError::Network(format!(
            "{host_port} resolves to no address"
        )));
    }
    Ok(addrs)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIN: &str = r#"
state_dir = "/var/lib/swarmblock-bouncer"
[master]
url = "http://master.example.org:7443"
addr = "master.example.org:7443"
"#;

    #[test]
    fn minimal_config_has_defaults() {
        let c = BouncerConfig::parse(MIN).unwrap();
        assert!(!c.dry_run);
        assert_eq!(c.sync_interval_secs, 30);
        assert!(c.targets.is_empty() && c.pull.is_none());
        assert!(c.validate_for_run().is_err());
    }

    #[test]
    fn unknown_fields_are_rejected() {
        assert!(BouncerConfig::parse(&format!("bogus = 1\n{MIN}")).is_err());
        let t = format!(
            "{MIN}\n[[targets]]\ntype = \"cloudflare\"\nname = \"cf\"\naccount_id = \"a\"\nlist_id = \"l\"\napi_token_file = \"/t\"\nextra = 1\n"
        );
        assert!(BouncerConfig::parse(&t).is_err());
    }

    #[test]
    fn full_config_parses() {
        let t = format!(
            r#"dry_run = true
allowlist = ["203.0.113.0/24", "2001:db8::1"]
never_block = ["198.51.100.7"]
{MIN}
[[targets]]
type = "cloudflare"
name = "cf"
account_id = "acc1"
list_id = "list1"
api_token_file = "/etc/swarmblock/cf.token"
[[targets]]
type = "aws_waf"
name = "waf"
region = "eu-central-1"
ipset_v4 = {{ name = "sb4", id = "11111111-1111-1111-1111-111111111111" }}
ipset_v6 = {{ name = "sb6", id = "22222222-2222-2222-2222-222222222222" }}
credentials_file = "/etc/swarmblock/aws.cred"
[[targets]]
type = "opnsense"
name = "fw"
base_url = "https://192.0.2.1"
alias = "swarmblock"
api_credentials_file = "/etc/swarmblock/opn.cred"
[pull]
listen = "0.0.0.0:8443"
cert_file = "/c.pem"
key_file = "/k.pem"
allowed_networks = ["10.0.0.0/8"]
[agent_pull]
listen = "0.0.0.0:8444"
server_names = ["bouncer.example.org"]
endpoint = "bouncer.example.org:8444"
[metrics]
listen = "127.0.0.1:9199"
"#
        );
        let c = BouncerConfig::parse(&t).unwrap();
        assert_eq!(c.targets.len(), 3);
        assert!(c.validate_for_run().is_ok());
        assert_eq!(
            c.never_block_hosts(),
            vec![
                "api.cloudflare.com".to_owned(),
                "wafv2.eu-central-1.amazonaws.com".to_owned(),
                "master.example.org".to_owned()
            ]
        );
        let nb = c.never_block_nets().unwrap();
        // konfiguriert + OPNsense-IP-Literal
        assert!(nb.contains(&"198.51.100.7/32".parse().unwrap()));
        assert!(nb.contains(&"192.0.2.1/32".parse().unwrap()));
    }

    #[test]
    fn validation_errors() {
        let dup = format!(
            "{MIN}\n[[targets]]\ntype = \"cloudflare\"\nname = \"x\"\naccount_id = \"a\"\nlist_id = \"l\"\napi_token_file = \"/t\"\n[[targets]]\ntype = \"cloudflare\"\nname = \"x\"\naccount_id = \"a\"\nlist_id = \"l\"\napi_token_file = \"/t\"\n"
        );
        assert!(BouncerConfig::parse(&dup)
            .unwrap_err()
            .to_string()
            .contains("duplicate"));
        assert!(BouncerConfig::parse(&format!("allowlist = [\"nope\"]\n{MIN}")).is_err());
        assert!(BouncerConfig::parse(&MIN.replace("http://", "https://")).is_err());
        let m = format!("{MIN}\n[metrics]\nlisten = \"0.0.0.0:9\"\n");
        assert!(BouncerConfig::parse(&m).is_err());
        let cf = format!("{MIN}\n[[targets]]\ntype = \"cloudflare\"\nname = \"x\"\naccount_id = \"a\"\nlist_id = \"l\"\napi_token_file = \"/t\"\napi_base = \"http://api.example.org\"\n");
        assert!(BouncerConfig::parse(&cf).is_err());
        let aws = format!("{MIN}\n[[targets]]\ntype = \"aws_waf\"\nname = \"w\"\nregion = \"eu-west-1\"\nscope = \"CLOUDFRONT\"\nipset_v4 = {{ name = \"a\", id = \"b\" }}\n");
        assert!(BouncerConfig::parse(&aws).is_err());
    }

    #[tokio::test]
    async fn hosts_are_resolved_and_failures_are_skipped() {
        let nets = resolve_hosts(&["localhost".to_owned(), "nonexistent.invalid".to_owned()]).await;
        assert!(nets
            .iter()
            .any(|n| n.addr().is_loopback() && n.prefix_len() == n.max_prefix_len()));
    }

    #[test]
    fn literal_hosts_and_aws_endpoint_override() {
        let t = format!(
            "{MIN}\n[[targets]]\ntype = \"aws_waf\"\nname = \"w\"\nregion = \"eu-west-1\"\nendpoint = \"http://127.0.0.1:9\"\nipset_v4 = {{ name = \"a\", id = \"b\" }}\n[[targets]]\ntype = \"opnsense\"\nname = \"o\"\nbase_url = \"https://192.0.2.1\"\nalias = \"a\"\napi_credentials_file = \"/x\"\n"
        );
        let c = BouncerConfig::parse(&t).unwrap();
        // IP-Literale werden nicht aufgelöst; nur der Master-Hostname bleibt.
        assert_eq!(c.never_block_hosts(), vec!["master.example.org".to_owned()]);
    }
}
