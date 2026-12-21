//! Peer management: import of a peer offer, change, (de)activation and
//! removal. Every change reloads the state image and actively ends affected
//! sessions. Audit is written by the calling layers (REST API).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use swarmblock_core::channel_binding::cert_fingerprint;
use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::pki::validate_ca_certificate;

use super::offer::PeerOffer;
use super::RateLimitOverrides;
use crate::admin::AdminError;
use crate::config::valid_dns_name;
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::{PeerRecord, PeerRole, ReceiveMode, RevocationKind, StoreError, TrustLevel};
use crate::util::hex;

/// Settings when importing a peer offer. Default values are restrictive:
/// role `peer`, `untrusted`, nothing sent, nothing received.
#[derive(Debug, Clone)]
pub struct ImportParams {
    /// Role.
    pub role: PeerRole,
    /// Trust level.
    pub trust_level: TrustLevel,
    /// Trust value.
    pub trust_score: f64,
    /// Send to the peer.
    pub send_enabled: bool,
    /// Receive mode.
    pub receive_mode: ReceiveMode,
    /// Operator ID. It determines independence in the quorum (5.7): peers with the
    /// same `operator_id` count as one vote. Without `operator_id` every
    /// peer counts as its own vote; `receive_mode = apply` may therefore only be given
    /// to peers without `operator_id` that were manually checked as trustworthy (the
    /// API warns and writes an audit hint, see [`apply_without_operator`]).
    pub operator_id: Option<String>,
    /// Voluntary canary subset (only `downstream_submaster`, 5.8).
    pub canary: bool,
    /// Acceptance policy (JSON object).
    pub accept_policy_json: String,
    /// Forwarding policy (JSON object).
    pub forward_policy_json: String,
    /// Rate limits (JSON object, see [`RateLimitOverrides`]).
    pub rate_limits_json: String,
    /// Enabled.
    pub enabled: bool,
}

impl Default for ImportParams {
    fn default() -> Self {
        Self {
            role: PeerRole::Peer,
            trust_level: TrustLevel::Untrusted,
            trust_score: 0.0,
            send_enabled: false,
            receive_mode: ReceiveMode::Off,
            operator_id: None,
            canary: false,
            accept_policy_json: "{}".into(),
            forward_policy_json: "{}".into(),
            rate_limits_json: "{}".into(),
            enabled: true,
        }
    }
}

/// Change of a peer (only set fields). Pins (CA, key) cannot be
/// changed: remove the peer for that and import a new offer.
#[derive(Debug, Clone, Default)]
pub struct PeerUpdate {
    /// New endpoint `host:port`.
    pub endpoint: Option<String>,
    /// New TLS server name.
    pub tls_server_name: Option<String>,
    /// Operator ID (`Some(None)` deletes it).
    pub operator_id: Option<Option<String>>,
    /// Canary subset.
    pub canary: Option<bool>,
    /// Role.
    pub role: Option<PeerRole>,
    /// Trust level.
    pub trust_level: Option<TrustLevel>,
    /// Trust value.
    pub trust_score: Option<f64>,
    /// Send.
    pub send_enabled: Option<bool>,
    /// Receive mode.
    pub receive_mode: Option<ReceiveMode>,
    /// Acceptance policy.
    pub accept_policy_json: Option<String>,
    /// Forwarding policy.
    pub forward_policy_json: Option<String>,
    /// Rate limits.
    pub rate_limits_json: Option<String>,
    /// Enabled.
    pub enabled: Option<bool>,
}

/// Warning if a peer adopts decisions (`apply`) but has no `operator_id`:
/// then it counts in the quorum as its own, independent vote (5.7).
#[must_use]
pub fn apply_without_operator(p: &PeerRecord) -> Option<&'static str> {
    (p.receive_mode == ReceiveMode::Apply && p.operator_id.is_none()).then_some(
        "receive_mode=apply without operator_id: this peer counts as its own independent \
         quorum vote; only manually verified, trustworthy peers may be configured this way",
    )
}

fn invalid(msg: impl Into<String>) -> AdminError {
    AdminError::Invalid(msg.into())
}

/// Parses 64 hex characters into 32 bytes.
fn parse_hex32(text: &str) -> Option<[u8; 32]> {
    if text.len() != 64 || !text.is_ascii() {
        return None;
    }
    let mut out = [0u8; 32];
    for (i, byte) in out.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&text[2 * i..2 * i + 2], 16).ok()?;
    }
    Some(out)
}

fn check_endpoint(endpoint: &str) -> Result<(), AdminError> {
    let ok = endpoint.len() <= 255
        && endpoint.bytes().all(|b| b.is_ascii_graphic())
        && endpoint
            .rsplit_once(':')
            .is_some_and(|(h, p)| !h.is_empty() && p.parse::<u16>().is_ok_and(|p| p != 0));
    if ok {
        Ok(())
    } else {
        Err(invalid("endpoint must be host:port"))
    }
}

fn check_server_name(name: &str) -> Result<(), AdminError> {
    if name.parse::<std::net::IpAddr>().is_ok() || valid_dns_name(name) {
        Ok(())
    } else {
        Err(invalid("tls_server_name is neither IP nor DNS name"))
    }
}

fn check_json_object(name: &str, json: &str) -> Result<(), AdminError> {
    if json.len() > 16 * 1024 {
        return Err(invalid(format!("{name} is too large")));
    }
    match serde_json::from_str::<serde_json::Value>(json) {
        Ok(v) if v.is_object() => Ok(()),
        _ => Err(invalid(format!("{name} must be a JSON object"))),
    }
}

fn check_policies(
    accept: &str,
    forward: &str,
    rate_limits: &str,
    cfg: &crate::config::PeerConfig,
) -> Result<(), AdminError> {
    check_json_object("accept_policy", accept)?;
    check_json_object("forward_policy", forward)?;
    check_json_object("rate_limits", rate_limits)?;
    super::AcceptPolicy::parse(accept).map_err(invalid)?;
    super::ForwardPolicy::parse(forward).map_err(invalid)?;
    let limits = RateLimitOverrides::parse(rate_limits).map_err(invalid)?;
    if limits
        .max_message_bytes
        .is_some_and(|m| m > cfg.max_message_bytes)
    {
        return Err(invalid(
            "rate_limits.max_message_bytes exceeds peer.max_message_bytes",
        ));
    }
    Ok(())
}

fn check_trust(score: f64) -> Result<(), AdminError> {
    if score.is_finite() {
        Ok(())
    } else {
        Err(invalid("trust_score must be finite"))
    }
}

fn check_operator(op: Option<&String>) -> Result<(), AdminError> {
    if let Some(o) = op {
        if o.is_empty() || o.len() > 128 || o.chars().any(char::is_control) {
            return Err(invalid("operator_id is invalid"));
        }
    }
    Ok(())
}

impl<S: MasterStore> MasterState<S> {
    /// Loads the peer table from the database into the state image.
    pub async fn reload_peers(&self) -> Result<(), MasterError> {
        let peers = self.store.list_peers().await?;
        let pins = self
            .store
            .list_access_links()
            .await?
            .into_iter()
            .filter_map(|l| {
                let key = HybridPublicKey::from_bytes(&l.community_public_key).ok()?;
                Some((
                    l.peer_id,
                    super::hub::CommunityPin {
                        master_id: l.community_master_id,
                        key,
                    },
                ))
            })
            .collect();
        self.peers.pins.replace(pins);
        self.peers.registry.replace_all(peers);
        self.reload_key_directories().await
    }

    /// Imports a peer offer (base64 JSON or JSON). Checks the format, the fingerprints
    /// named in the offer against the actual data, CA and
    /// key; refuses the own master, peers already present and
    /// revoked keys. The out-of-band comparison of the fingerprints remains the
    /// task of the administrator.
    pub async fn import_peer(
        &self,
        offer_text: &str,
        params: ImportParams,
    ) -> Result<PeerRecord, AdminError> {
        let offer = PeerOffer::decode(offer_text).map_err(|e| invalid(e.to_string()))?;
        crate::store::validate_id(&offer.master_id)
            .map_err(|_| invalid("offer master_id must match [a-z0-9-]{1,64}"))?;
        if offer.master_id == self.master_id {
            return Err(invalid("the offer is this master's own"));
        }
        check_endpoint(&offer.endpoint)?;
        check_server_name(&offer.tls_server_name)?;
        let ca_der = STANDARD
            .decode(&offer.ca_cert_der_b64)
            .map_err(|_| invalid("offer ca certificate is not valid base64"))?;
        validate_ca_certificate(&ca_der).map_err(|_| invalid("offer ca certificate is invalid"))?;
        let key_bytes = STANDARD
            .decode(&offer.public_key_b64)
            .map_err(|_| invalid("offer public key is not valid base64"))?;
        let key = HybridPublicKey::from_bytes(&key_bytes)
            .map_err(|_| invalid("offer public key is invalid"))?;
        let key_id = *key.key_id().as_bytes();
        if key_id == *self.identity.signing_key.key_id().as_bytes() {
            return Err(invalid("the offered key is this master's own signing key"));
        }
        if ca_der.as_slice() == self.identity.ca.cert_der() {
            return Err(invalid("the offered ca certificate is this master's own"));
        }
        if !offer.key_id.eq_ignore_ascii_case(&hex(&key_id))
            || !offer
                .ca_fingerprint
                .eq_ignore_ascii_case(&hex(&cert_fingerprint(&ca_der)))
        {
            return Err(invalid("offer fingerprints do not match the offered data"));
        }
        let cert_fp = offer
            .cert_fingerprint
            .as_deref()
            .map(|h| parse_hex32(h).ok_or_else(|| invalid("offer cert_fingerprint is invalid")))
            .transpose()?;
        if matches!(params.role, PeerRole::Access | PeerRole::SmallSetup) {
            return Err(invalid(
                "the roles access and small_setup are created by joining an access master",
            ));
        }
        check_policies(
            &params.accept_policy_json,
            &params.forward_policy_json,
            &params.rate_limits_json,
            &self.peers.cfg,
        )?;
        check_trust(params.trust_score)?;
        check_operator(params.operator_id.as_ref())?;
        if params.canary && params.role != PeerRole::DownstreamSubmaster {
            return Err(invalid(
                "canary is only valid for role downstream_submaster",
            ));
        }
        if self
            .store
            .is_revoked(RevocationKind::KeyId, &key_id)
            .await?
        {
            return Err(AdminError::InvalidState(
                "the offered key is on the revocation list",
            ));
        }
        let record = PeerRecord {
            peer_id: offer.master_id,
            endpoint: offer.endpoint,
            tls_server_name: offer.tls_server_name,
            ca_cert_der: ca_der,
            cert_fingerprint: cert_fp,
            public_key: key_bytes,
            key_id,
            operator_id: params.operator_id,
            canary: params.canary,
            role: params.role,
            trust_level: params.trust_level,
            trust_score: params.trust_score,
            send_enabled: params.send_enabled,
            receive_mode: params.receive_mode,
            accept_policy_json: params.accept_policy_json,
            forward_policy_json: params.forward_policy_json,
            rate_limits_json: params.rate_limits_json,
            enabled: params.enabled,
            created_at: self.now(),
            account_id: None,
        };
        match self.store.add_peer(&record).await {
            Ok(()) => {}
            Err(StoreError::AlreadyExists) => {
                return Err(AdminError::InvalidState(
                    "a peer with this id or key already exists",
                ))
            }
            Err(e) => return Err(e.into()),
        }
        self.reload_peers().await?;
        self.on_peer_change(&record.peer_id, &record.endpoint).await;
        Ok(record)
    }

    /// Changes the changeable fields of a peer. Affected sessions are
    /// ended (the dialer reconnects with the new settings).
    pub async fn update_peer(
        &self,
        peer_id: &str,
        upd: PeerUpdate,
    ) -> Result<PeerRecord, AdminError> {
        let mut p = self
            .store
            .get_peer(peer_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        let before = p.clone();
        if let Some(v) = upd.endpoint {
            check_endpoint(&v)?;
            p.endpoint = v;
        }
        if let Some(v) = upd.tls_server_name {
            check_server_name(&v)?;
            p.tls_server_name = v;
        }
        if let Some(v) = upd.operator_id {
            check_operator(v.as_ref())?;
            p.operator_id = v;
        }
        if let Some(v) = upd.canary {
            p.canary = v;
        }
        if let Some(v) = upd.role {
            p.role = v;
        }
        if let Some(v) = upd.trust_level {
            p.trust_level = v;
        }
        if let Some(v) = upd.trust_score {
            check_trust(v)?;
            p.trust_score = v;
        }
        if let Some(v) = upd.send_enabled {
            p.send_enabled = v;
        }
        if let Some(v) = upd.receive_mode {
            p.receive_mode = v;
        }
        if let Some(v) = upd.accept_policy_json {
            p.accept_policy_json = v;
        }
        if let Some(v) = upd.forward_policy_json {
            p.forward_policy_json = v;
        }
        if let Some(v) = upd.rate_limits_json {
            p.rate_limits_json = v;
        }
        if let Some(v) = upd.enabled {
            p.enabled = v;
        }
        if p.canary && p.role != PeerRole::DownstreamSubmaster {
            return Err(invalid(
                "canary is only valid for role downstream_submaster",
            ));
        }
        if p.role != before.role
            && (matches!(p.role, PeerRole::Access | PeerRole::SmallSetup)
                || matches!(before.role, PeerRole::Access | PeerRole::SmallSetup))
        {
            return Err(invalid("the role access/small_setup cannot be changed"));
        }
        check_policies(
            &p.accept_policy_json,
            &p.forward_policy_json,
            &p.rate_limits_json,
            &self.peers.cfg,
        )?;
        self.store.update_peer(&p).await?;
        // First reload the image (set flag): running evaluations check it again
        // under `decide_lock`. Only then withdraw under the lock.
        self.reload_peers().await?;
        if p.endpoint != before.endpoint {
            self.on_peer_change(&p.peer_id, &p.endpoint).await;
        }
        if (before.enabled && !p.enabled)
            || (before.receive_mode == ReceiveMode::Apply && p.receive_mode != ReceiveMode::Apply)
        {
            // Emergency stop or change away from `apply`: withdraw everything adopted.
            // On an error it is reported; disabled peers with still active
            // decisions are withdrawn again by the next prune/forward job.
            if !p.enabled {
                self.peers.terminate(peer_id);
            }
            self.withdraw_peer_decisions(peer_id, "system").await?;
        }
        // End sessions if the peer was disabled or connection- or limit-relevant
        // settings changed.
        if !p.enabled
            || p.endpoint != before.endpoint
            || p.tls_server_name != before.tls_server_name
            || p.rate_limits_json != before.rate_limits_json
        {
            self.peers.terminate(peer_id);
        }
        Ok(p)
    }

    /// Removes a peer: record gone, key onto the revocation list, sessions ended.
    /// A new import of the same key is refused afterwards; the peer must
    /// rotate its key.
    pub async fn remove_peer(&self, peer_id: &str) -> Result<PeerRecord, AdminError> {
        self.remove_peer_with(peer_id, false).await
    }

    /// As [`Self::remove_peer`]. With `keep_key` the key is not blocked (for
    /// provisional disconnects): a new import of the same peer is possible afterwards.
    pub async fn remove_peer_with(
        &self,
        peer_id: &str,
        keep_key: bool,
    ) -> Result<PeerRecord, AdminError> {
        let p = self
            .store
            .get_peer(peer_id)
            .await?
            .ok_or(AdminError::NotFound)?;
        // First disable (flag), then withdraw under `decide_lock`, so that a
        // running evaluation writes nothing after the withdrawal.
        if p.enabled {
            let mut off = p.clone();
            off.enabled = false;
            self.store.update_peer(&off).await?;
            self.reload_peers().await?;
            self.peers.terminate(peer_id);
        }
        self.withdraw_peer_decisions(peer_id, "system").await?;
        if !keep_key {
            self.store
                .revoke(RevocationKind::KeyId, &p.key_id, "peer removed", self.now())
                .await?;
        }
        self.store.remove_peer(peer_id).await?;
        if p.role == PeerRole::Access {
            self.store.remove_access_link(peer_id).await?;
        }
        self.reload_peers().await?;
        self.peers.terminate(peer_id);
        Ok(p)
    }

    /// Withdraws decisions of disabled peers that still have active entries
    /// (repetition after a failed emergency stop). Returns the number of
    /// withdrawn decisions.
    pub async fn withdraw_disabled_peers(&self) -> Result<usize, MasterError> {
        let now = self.now();
        let mut total = 0;
        for p in self.peers.registry.all() {
            if p.enabled {
                continue;
            }
            if self
                .store
                .has_active_peer_decisions_involving(&p.peer_id, now)
                .await?
            {
                total += self.withdraw_peer_decisions(&p.peer_id, "system").await?;
            }
        }
        Ok(total)
    }
}
