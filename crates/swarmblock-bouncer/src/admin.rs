//! Verwaltung per CLI: Enrollment-Tokens und Widerruf der Bouncer-Agents
//! (`swarmblock-bouncer agent …`) sowie Pull-Tokens für Reverse-Proxys
//! (`swarmblock-bouncer pull-token …`). Die Funktionen liefern den Ausgabetext;
//! der Daemon sieht Änderungen sofort (siehe `agents` und `pull_tokens`).

use std::fmt::Write;
use std::time::Duration;

use swarmblock_core::crypto::KeyId;
use swarmblock_core::enroll_token::{EnrollmentToken, TOKEN_VERSION};
use zeroize::{Zeroize, Zeroizing};

use crate::agents::{now_ms, AgentPki, Registry};
use crate::config::BouncerConfig;
use crate::enroll::read_zone;
use crate::error::{BouncerError, Result};
use crate::pull_tokens::TokenStore;

/// Standard-Gültigkeit eines Enrollment-Tokens.
pub const DEFAULT_ENROLL_TTL: Duration = Duration::from_secs(3600);
/// Standard-Gültigkeit eines Pull-Tokens.
pub const DEFAULT_PULL_TTL: Duration = Duration::from_secs(90 * 86_400);
/// Längste Gültigkeit eines Enrollment-Tokens.
pub const MAX_ENROLL_TTL: Duration = Duration::from_secs(7 * 86_400);
/// Längste Gültigkeit eines Pull-Tokens.
pub const MAX_PULL_TTL: Duration = Duration::from_secs(366 * 86_400);

/// Parst eine Dauer: Zahl mit Einheit `s`, `m`, `h`, `d` (ohne Einheit:
/// Sekunden).
pub fn parse_ttl(text: &str) -> Result<Duration> {
    let t = text.trim();
    let bad = || BouncerError::Config(format!("invalid duration {text:?} (use e.g. 30m, 12h, 7d)"));
    let (num, unit) = match t.chars().last() {
        Some(c) if c.is_ascii_digit() => (t, 1u64),
        Some('s') => (&t[..t.len() - 1], 1),
        Some('m') => (&t[..t.len() - 1], 60),
        Some('h') => (&t[..t.len() - 1], 3600),
        Some('d') => (&t[..t.len() - 1], 86_400),
        _ => return Err(bad()),
    };
    let n: u64 = num.parse().map_err(|_| bad())?;
    let secs = n.checked_mul(unit).ok_or_else(bad)?;
    if secs == 0 {
        return Err(bad());
    }
    Ok(Duration::from_secs(secs))
}

fn check_max(what: &str, ttl: Duration, max: Duration) -> Result<()> {
    if ttl > max {
        return Err(BouncerError::Config(format!(
            "{what} ttl must not exceed {} days",
            max.as_secs() / 86_400
        )));
    }
    Ok(())
}

/// `agent token create`: legt ein Einmal-Token an und liefert den Text des
/// Enrollment-Tokens (Zone, CA-Fingerprint und hybride Key-ID des
/// Pull-Endpunkts, Endpunkt). Legt die PKI des Agent-Listeners bei Bedarf an.
pub fn agent_token_create(cfg: &BouncerConfig, name: &str, ttl: Duration) -> Result<String> {
    check_max("enrollment token", ttl, MAX_ENROLL_TTL)?;
    let a = cfg.agent_pull.as_ref().ok_or_else(|| {
        BouncerError::Config("configure [agent_pull] before creating agent tokens".into())
    })?;
    let zone = read_zone(cfg)?;
    let pki = AgentPki::load_or_create(&cfg.state_dir, &a.server_names)?;
    let registry = Registry::open(&cfg.state_dir)?;
    let mut secret = registry.create_enroll_token(name, &zone, ttl, now_ms())?;
    let token = EnrollmentToken {
        version: TOKEN_VERSION,
        secret: Zeroizing::new(secret),
        zone_id: zone,
        master_ca_fingerprint: pki.ca_fingerprint(),
        master_key_id: KeyId::from_bytes(*pki.key_id().as_bytes()),
        endpoint: a.endpoint.clone(),
    };
    secret.zeroize();
    token
        .encode()
        .map_err(|e| BouncerError::Config(format!("cannot encode the enrollment token: {e}")))
}

fn ts(ms: i64) -> String {
    format!("{}", ms / 1000)
}

/// `agent list`.
pub fn agent_list(cfg: &BouncerConfig) -> Result<String> {
    let reg = Registry::open(&cfg.state_dir)?;
    let (agents, tokens) = reg.list()?;
    let now = now_ms();
    let mut out = String::new();
    let _ = writeln!(out, "agents (unix seconds):");
    if agents.is_empty() {
        let _ = writeln!(out, "  (none)");
    }
    for a in &agents {
        let state = match a.revoked_ms {
            Some(r) => format!("revoked at {}", ts(r)),
            None if a.cert_not_after_ms <= now => "certificate expired".to_owned(),
            None => "active".to_owned(),
        };
        let _ = writeln!(
            out,
            "  {}  name={}  zone={}  key={}  enrolled={}  cert-expires={}  {}",
            a.id,
            a.name,
            a.zone_id,
            &a.key_id[..16.min(a.key_id.len())],
            ts(a.enrolled_ms),
            ts(a.cert_not_after_ms),
            state
        );
    }
    let _ = writeln!(out, "pending enrollment tokens:");
    let mut any = false;
    for t in tokens
        .iter()
        .filter(|t| t.used_ms.is_none() && t.expires_ms > now)
    {
        any = true;
        let _ = writeln!(
            out,
            "  {}  name={}  expires={}",
            t.id,
            t.name,
            ts(t.expires_ms)
        );
    }
    if !any {
        let _ = writeln!(out, "  (none)");
    }
    Ok(out)
}

/// `agent revoke <id|name>`.
pub fn agent_revoke(cfg: &BouncerConfig, id_or_name: &str) -> Result<String> {
    let reg = Registry::open(&cfg.state_dir)?;
    let revoked = reg.revoke(id_or_name, now_ms())?;
    let list = revoked
        .iter()
        .map(|a| format!("{} ({})", a.id, a.name))
        .collect::<Vec<_>>()
        .join(", ");
    Ok(format!(
        "{} agent(s) revoked: {list}; their certificates and keys are refused immediately",
        revoked.len()
    ))
}

/// `pull-token create`: liefert `(token, Beschreibung)`.
pub fn pull_token_create(
    cfg: &BouncerConfig,
    name: &str,
    networks: &[String],
    ttl: Duration,
    zone: Option<&str>,
) -> Result<(String, String)> {
    check_max("pull token", ttl, MAX_PULL_TTL)?;
    let zone = match zone {
        Some(z) => z.to_owned(),
        None => read_zone(cfg)?,
    };
    let store = TokenStore::open(&cfg.state_dir);
    let (token, rec) = store.create(name, &zone, networks, ttl, now_ms())?;
    let info = format!(
        "pull token {} ({}) for zone {}, networks {}, expires {} (unix seconds)",
        rec.id,
        rec.name,
        rec.zone_id,
        rec.networks.join(","),
        ts(rec.expires_ms)
    );
    Ok((token, info))
}

/// `pull-token list`.
pub fn pull_token_list(cfg: &BouncerConfig) -> Result<String> {
    let store = TokenStore::open(&cfg.state_dir);
    let now = now_ms();
    let mut out = String::new();
    let all = store.list()?;
    if all.is_empty() {
        let _ = writeln!(out, "(no pull tokens)");
    }
    for t in &all {
        let state = match t.revoked_ms {
            Some(r) => format!("revoked at {}", ts(r)),
            None if t.expires_ms <= now => "expired".to_owned(),
            None => "active".to_owned(),
        };
        let _ = writeln!(
            out,
            "{}  name={}  zone={}  networks={}  created={}  expires={}  {}",
            t.id,
            t.name,
            t.zone_id,
            t.networks.join(","),
            ts(t.created_ms),
            ts(t.expires_ms),
            state
        );
    }
    Ok(out)
}

/// `pull-token revoke <id|name>`.
pub fn pull_token_revoke(cfg: &BouncerConfig, id_or_name: &str) -> Result<String> {
    let store = TokenStore::open(&cfg.state_dir);
    let t = store.revoke(id_or_name, now_ms())?;
    Ok(format!("pull token {} ({}) revoked", t.id, t.name))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ttl_parsing() {
        assert_eq!(parse_ttl("90").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_ttl("30s").unwrap(), Duration::from_secs(30));
        assert_eq!(parse_ttl("15m").unwrap(), Duration::from_secs(900));
        assert_eq!(parse_ttl("2h").unwrap(), Duration::from_secs(7200));
        assert_eq!(parse_ttl("7d").unwrap(), Duration::from_secs(7 * 86_400));
        for bad in ["", "d", "0", "0h", "-1h", "1w", "1.5h", "abc"] {
            assert!(parse_ttl(bad).is_err(), "{bad}");
        }
        assert!(check_max("x", Duration::from_secs(8 * 86_400), MAX_ENROLL_TTL).is_err());
    }
}
