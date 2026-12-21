//! Peering (Master <-> Master, TECH_STACK 1.3, 3, 5.2, 5.7, 6.4), Meilenstein 7a:
//! Peer-Verwaltung und gesicherter Kanal. Die fachliche Bewertung fremder
//! Decisions (Hop-/Origin-Pruefung, Quorum, Policy) folgt in 7b; eingehende
//! Nachrichten werden hier nur geprueft (Kanal, Replay, Signatur) und in
//! `peer_inbox` abgelegt.
//!
//! # Ablauf
//!
//! * **Pinning ohne gemeinsame CA:** Jeder Peer ist ueber ein *Peer-Angebot*
//!   ([`PeerOffer`]: Master-ID, Endpoint, CA-Zertifikat, hybrider Public Key,
//!   Fingerprints) importiert. Es ist oeffentlich, nicht geheim; die Echtheit
//!   stellt der Out-of-band-Abgleich der angezeigten Fingerprints sicher.
//! * **Listener** (`peer_listen`): TLS 1.3 nur `X25519MLKEM768`, Client-Zertifikat
//!   Pflicht. Der Verifier akzeptiert nur Zertifikate mit Identitaet
//!   `Master{master_id}`, die von der fuer genau diese `master_id` gepinnten CA
//!   ausgestellt sind (aktuelle Peer-Tabelle, nur `enabled`). Der
//!   [`PeerStoreResolver`] liefert den gepinnten hybriden Schluessel fuer die
//!   Kanalbindung (`BindingMode::Strict`). Rolle und Modi eines Peers stammen
//!   ausschliesslich aus der Tabelle.
//! * **Wer baut auf?** Die Seite mit der lexikografisch **kleineren** `master_id`
//!   baut die Verbindung auf (Dialer mit Backoff und Jitter); die Seite mit der
//!   groesseren ID akzeptiert nur (der Resolver lehnt Verbindungen von Peers mit
//!   groesserer ID ab). So entsteht je Peer-Paar genau ein Stream.
//! * **Huellen:** Jedes Stream-Element ist ein `Signed` ueber ein `PeerEnvelope`
//!   (Kontext `CTX_PEER_ENVELOPE`) mit persistierter, monotoner Sequenznummer je
//!   Peer und Gueltigkeitsfenster; Pruefreihenfolge siehe [`receive`].

mod abuse;
pub(crate) mod aggregate;
mod community;
mod consensus;
mod dialer;
mod directory;
mod federation;
mod forward;
mod hub;
mod manage;
mod offer;
mod policy;
mod quorum;
mod receive;
mod registry;
mod resolver;
mod revocation;
mod send;
mod service;
mod session;

use serde::{Deserialize, Serialize};

use crate::config::PeerConfig;

pub use crate::access::client::spawn_access_dialer;
pub use community::CommunityDirectory;
pub use consensus::{CandidateInfo, CommunityDecisionInfo, CommunityStatus};
pub use dialer::{backoff_delay, spawn_dialers};
pub use directory::{CompositeDirectory, DirectoryEntry, KeyDirectory, PeerTableDirectory};
pub use federation::FederationInbox;
pub use hub::{CommunityPin, CommunityPins, PeerHub, PeerSession, PeerStats};
pub use manage::{apply_without_operator, ImportParams, PeerUpdate};
pub use offer::{export_peer_offer, PeerOffer, OFFER_VERSION};
pub use policy::{AcceptPolicy, ForwardPolicy};
pub use receive::{InboundMessage, PeerBody, PeerInbox, StoreInbox};
pub use registry::PeerRegistry;
pub use resolver::PeerStoreResolver;
pub use send::SendError;
pub use service::{serve_peer, PeerServiceImpl};
pub(crate) use session::run_session;

/// Zusaetzlich zur Payload erlaubter Overhead eines `Signed` (Key-ID, Signatur, Framing).
pub const SIGNED_OVERHEAD: usize = 8 * 1024;

/// Je Peer ueberschreibbare Rate-Limits (`rate_limits_json`); fehlende Werte
/// stammen aus der `[peer]`-Konfiguration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitOverrides {
    /// Nachrichten pro Minute (Dauerrate).
    pub messages_per_minute: Option<u32>,
    /// Burst der Nachrichten.
    pub message_burst: Option<u32>,
    /// Signaturpruefungen pro Minute (Pruefkosten-Budget).
    pub verify_per_minute: Option<u32>,
    /// Burst des Pruefkosten-Budgets.
    pub verify_burst: Option<u32>,
    /// Hoechste Payload-Groesse in Bytes.
    pub max_message_bytes: Option<usize>,
    /// Quellen-Limit (5.7): neu uebernommene Decisions pro Stunde.
    pub max_new_decisions_per_hour: Option<u32>,
    /// Quellen-Limit (5.7): abgedeckte Adress-Einheiten aktiver Decisions.
    pub max_covered_addresses: Option<u64>,
}

/// Wirksame Limits eines Peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// Nachrichten pro Minute.
    pub messages_per_minute: u32,
    /// Nachrichten-Burst.
    pub message_burst: u32,
    /// Pruefungen pro Minute.
    pub verify_per_minute: u32,
    /// Pruefungs-Burst.
    pub verify_burst: u32,
    /// Hoechste Payload-Groesse.
    pub max_message_bytes: usize,
    /// Neu uebernommene Decisions pro Stunde.
    pub max_new_decisions_per_hour: u32,
    /// Abgedeckte Adress-Einheiten aktiver Decisions.
    pub max_covered_addresses: u64,
}

impl RateLimitOverrides {
    /// Parst `rate_limits_json` streng (unbekannte Felder und Nullwerte sind Fehler).
    pub fn parse(json: &str) -> Result<Self, String> {
        let value: serde_json::Value =
            serde_json::from_str(json).map_err(|e| format!("invalid rate_limits: {e}"))?;
        if !value.is_object() {
            return Err("rate_limits must be a JSON object".into());
        }
        let v: Self =
            serde_json::from_value(value).map_err(|e| format!("invalid rate_limits: {e}"))?;
        for (name, value) in [
            ("messages_per_minute", v.messages_per_minute),
            ("message_burst", v.message_burst),
            ("verify_per_minute", v.verify_per_minute),
            ("verify_burst", v.verify_burst),
        ] {
            if value == Some(0) {
                return Err(format!("rate_limits.{name} must be > 0"));
            }
        }
        if v.max_message_bytes == Some(0) {
            return Err("rate_limits.max_message_bytes must be > 0".into());
        }
        if v.max_new_decisions_per_hour == Some(0) {
            return Err("rate_limits.max_new_decisions_per_hour must be > 0".into());
        }
        if v.max_covered_addresses == Some(0) {
            return Err("rate_limits.max_covered_addresses must be > 0".into());
        }
        Ok(v)
    }

    /// Wirksame Werte; `max_message_bytes` ist durch die Konfiguration gedeckelt.
    #[must_use]
    pub fn effective(&self, cfg: &PeerConfig) -> EffectiveLimits {
        EffectiveLimits {
            messages_per_minute: self.messages_per_minute.unwrap_or(cfg.messages_per_minute),
            message_burst: self.message_burst.unwrap_or(cfg.message_burst),
            verify_per_minute: self.verify_per_minute.unwrap_or(cfg.verify_per_minute),
            verify_burst: self.verify_burst.unwrap_or(cfg.verify_burst),
            max_message_bytes: self
                .max_message_bytes
                .unwrap_or(cfg.max_message_bytes)
                .min(cfg.max_message_bytes),
            max_new_decisions_per_hour: self
                .max_new_decisions_per_hour
                .unwrap_or(cfg.source_max_new_per_hour),
            max_covered_addresses: self.max_covered_addresses.unwrap_or(cfg.source_max_covered),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limits_parse_and_defaults() {
        let cfg = PeerConfig::default();
        let e = RateLimitOverrides::parse("{}").unwrap().effective(&cfg);
        assert_eq!(e.messages_per_minute, cfg.messages_per_minute);
        assert_eq!(e.max_message_bytes, cfg.max_message_bytes);
        let e = RateLimitOverrides::parse(
            r#"{"messages_per_minute": 5, "max_message_bytes": 99999999999}"#,
        )
        .unwrap()
        .effective(&cfg);
        assert_eq!(e.messages_per_minute, 5);
        assert_eq!(e.max_message_bytes, cfg.max_message_bytes);
        assert!(RateLimitOverrides::parse(r#"{"messages_per_minute": 0}"#).is_err());
        assert!(RateLimitOverrides::parse(r#"{"bogus": 1}"#).is_err());
        assert!(RateLimitOverrides::parse("[]").is_err());
    }
}
