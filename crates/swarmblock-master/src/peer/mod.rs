//! Peering (master <-> master, TECH_STACK 1.3, 3, 5.2, 5.7, 6.4), milestone 7a:
//! peer management and secured channel. The functional evaluation of foreign
//! decisions (hop/origin check, quorum, policy) follows in 7b; incoming
//! messages are only checked here (channel, replay, signature) and stored in
//! `peer_inbox`.
//!
//! # Flow
//!
//! * **Pinning without a shared CA:** every peer is imported via a *peer offer*
//!   ([`PeerOffer`]: master ID, endpoint, CA certificate, hybrid public key,
//!   fingerprints). It is public, not secret; its authenticity is ensured by the
//!   out-of-band comparison of the displayed fingerprints.
//! * **Listener** (`peer_listen`): TLS 1.3 only `X25519MLKEM768`, client certificate
//!   mandatory. The verifier accepts only certificates with identity
//!   `Master{master_id}` that are issued by the CA pinned for exactly this `master_id`
//!   (current peer table, only `enabled`). The
//!   [`PeerStoreResolver`] supplies the pinned hybrid key for the channel binding
//!   (`BindingMode::Strict`). Role and modes of a peer come exclusively from the
//!   table.
//! * **Who connects?** The side with the lexicographically **smaller** `master_id`
//!   sets up the connection (dialer with backoff and jitter); the side with the
//!   larger ID only accepts (the resolver rejects connections from peers with a
//!   larger ID). This way exactly one stream arises per peer pair.
//! * **Envelopes:** every stream element is a `Signed` over a `PeerEnvelope`
//!   (context `CTX_PEER_ENVELOPE`) with a persisted, monotonic sequence number per
//!   peer and validity window; for the check order see [`receive`].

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

/// Additionally to the payload, permitted overhead of a `Signed` (key ID, signature, framing).
pub const SIGNED_OVERHEAD: usize = 8 * 1024;

/// Per-peer overridable rate limits (`rate_limits_json`); missing values
/// come from the `[peer]` configuration.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct RateLimitOverrides {
    /// Messages per minute (sustained rate).
    pub messages_per_minute: Option<u32>,
    /// Burst of messages.
    pub message_burst: Option<u32>,
    /// Signature checks per minute (check cost budget).
    pub verify_per_minute: Option<u32>,
    /// Burst of the check cost budget.
    pub verify_burst: Option<u32>,
    /// Largest payload size in bytes.
    pub max_message_bytes: Option<usize>,
    /// Source limit (5.7): newly adopted decisions per hour.
    pub max_new_decisions_per_hour: Option<u32>,
    /// Source limit (5.7): covered address units of active decisions.
    pub max_covered_addresses: Option<u64>,
}

/// Effective limits of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EffectiveLimits {
    /// Messages per minute.
    pub messages_per_minute: u32,
    /// Message burst.
    pub message_burst: u32,
    /// Checks per minute.
    pub verify_per_minute: u32,
    /// Check burst.
    pub verify_burst: u32,
    /// Largest payload size.
    pub max_message_bytes: usize,
    /// Newly adopted decisions per hour.
    pub max_new_decisions_per_hour: u32,
    /// Covered address units of active decisions.
    pub max_covered_addresses: u64,
}

impl RateLimitOverrides {
    /// Parses `rate_limits_json` strictly (unknown fields and zero values are errors).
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

    /// Effective values; `max_message_bytes` is capped by the configuration.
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
