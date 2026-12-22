//! Withdrawal of decisions at peers (TECH_STACK 5.6 "Revocation").
//!
//! # Message
//!
//! `DecisionRevocation` (decision_id, version, origin_master_id, time, reason),
//! **signed by the origin master** (`CTX_DECISION_REVOCATION`, its own context;
//! `CTX_REVOCATION` remains reserved for the revocation of certificates/keys) and
//! transported as `PeerEnvelope.revocation`. Only the origin may revoke:
//! forwarders do not append hops, but pass the `Signed` on unchanged;
//! the receiver resolves the key via the key directory and
//! requires `origin_master_id == resolved identity`.
//!
//! # Outbound
//!
//! If an own shareable local or manual block decision is removed early (admin removal,
//! allow override, allowlist adjustment), the revocation is signed and persisted in
//! `peer_revocations`
//! (until the original expiry of the decision) - **before** the removal
//! (fail-closed: if that fails, the decision remains and the admin receives
//! an error, audit `peer.revocation_failed`). The reconciliation sends it to all
//! connected, send-authorized peers whose `forward_policy` would have admitted the decision
//! (score/scenarios), and repeats it per new session
//! (idempotent). Whether a peer actually received the decision is not
//! persisted; receivers ignore unknown revocations.
//!
//! # Forwarding
//!
//! If an adopted (enforced) foreign decision was revoked, the
//! revocation is passed on unchanged to peers that have `only_local = false` and
//! do not belong to the chain of the decision (sender, involved parties, hops, origin).
//!
//! # Inbound
//!
//! Check signature and identity, then withdraw all active peer decisions of the same
//! origin with the same `decision_id` **and** `version` (delta remove to the
//! clients, remove the contribution from the quorum; reason `revoked` prevents
//! re-adoption). Unknown decisions are counted; the verified
//! revocation is nevertheless kept as a tombstone `(origin, decision_id, version)` until
//! `peer.revocation_tombstone_ttl` (default 48 h, at most 10,000 per sender): if the
//! decision arrives later, it is rejected with `revoked`.

use std::collections::BTreeSet;

use prost::Message;
use swarmblock_core::provenance::{sign_revocation, verify_revocation, ProvenanceError};
use swarmblock_proto::v1::{
    Action, Decision, DecisionBody, DecisionRevocation, DecisionSource, HopStatement,
    OverrideClass, Signed,
};

use super::directory::KeyDirectory;
use super::forward::wire_body;
use super::receive::PeerBody;
use super::{ForwardPolicy, SendError};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::{
    NewPeerRevocation, NewRevocationTombstone, PeerDecisionRecord, PeerRevocationRecord,
    ReceiveMode,
};
use crate::util::hex;

/// Maximum number of tombstones per direct sender (oldest are displaced).
const MAX_TOMBSTONES_PER_SOURCE: u64 = 10_000;

fn revoke_key(id: i64) -> String {
    format!("r:{id}")
}

impl<S: MasterStore> MasterState<S> {
    /// An own decision is removed early (call **before** the removal):
    /// if it was shareable (and thus had been sent to peers), the revocation is signed
    /// and persisted. Returns `true` if a new revocation was created.
    ///
    /// Fail-closed: if signature or persistence fails, `peer.revocation_failed`
    /// is audited (and logged as an error) and the error is reported; the caller then
    /// aborts the removal, instead of leaving an unrevoked decision at the peers.
    /// Persistence uses the same database as the removal -
    /// an error here would also have occurred there. If the subsequent
    /// removal fails, the revocation (already audited by the admin) remains: the
    /// intent of the withdrawal stands, the admin repeats the action.
    ///
    /// Own local and manual blocks (`shareable`, not `admin_wide`) are withdrawn in the
    /// same form in which they were sent (`forward::wire_body`);
    /// all other decisions are a no-op. The caller passes the locally stored decision.
    pub(crate) async fn revoke_own_decision(
        &self,
        body: &DecisionBody,
        reason: &str,
    ) -> Result<bool, MasterError> {
        let own = body.source == i32::from(DecisionSource::Local)
            || body.source == i32::from(DecisionSource::Manual);
        if !own
            || body.action != i32::from(Action::Block)
            || body.override_class != i32::from(OverrideClass::None)
            || !body.shareable
            || body.target.is_none()
        {
            return Ok(false);
        }
        let wire = wire_body(body, &self.master_id);
        match self.store_own_revocation(&wire, reason).await {
            Ok(created) => Ok(created),
            Err(e) => {
                tracing::error!(error = %e, "ALARM: creating peer revocation failed");
                self.audit(
                    "system",
                    "peer.revocation_failed",
                    Some(hex(&body.decision_id)),
                    serde_json::json!({ "zone": body.zone_id, "error": e.to_string() }),
                )
                .await;
                Err(e)
            }
        }
    }

    pub(super) async fn store_own_revocation(
        &self,
        body: &DecisionBody,
        reason: &str,
    ) -> Result<bool, MasterError> {
        let now = self.now();
        let mut reason = reason.to_owned();
        reason.truncate(swarmblock_core::provenance::MAX_REVOCATION_REASON_CHARS);
        let rev = DecisionRevocation {
            origin_decision_id: body.decision_id.clone(),
            // Origin bodies sent to peers carry `version = 0`.
            version: 0,
            origin_master_id: self.master_id.clone(),
            revoked_at_ms: now,
            reason,
        };
        let signed = sign_revocation(&self.identity.signing_key, &rev)
            .map_err(|e| MasterError::Invalid(format!("signing revocation failed: {e}")))?;
        let row = NewPeerRevocation {
            origin_master_id: self.master_id.clone(),
            remote_decision_id: body.decision_id.clone(),
            version: 0,
            received_from: None,
            revoked_at: now,
            expires_at: body.expires_at_ms,
            signed: signed.encode_to_vec(),
            body: body.encode_to_vec(),
            exclude: Vec::new(),
        };
        let created = self.store.add_peer_revocation(&row).await?;
        if created {
            self.audit(
                "system",
                "peer.revocation_created",
                Some(hex(&body.decision_id)),
                serde_json::json!({ "zone": body.zone_id }),
            )
            .await;
        }
        Ok(created)
    }

    /// Is there a revocation tombstone for `(origin, decision_id, version)`?
    pub(super) async fn is_revoked_tombstone(
        &self,
        origin: &str,
        body: &DecisionBody,
        now: crate::store::Millis,
    ) -> Result<bool, &'static str> {
        self.store
            .has_revocation_tombstone(origin, &body.decision_id, body.version, now)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "revocation tombstone lookup failed");
                "internal"
            })
    }

    /// Evaluates an incoming revocation (result label: `revoked`, `unknown`
    /// or rejection reason).
    pub async fn handle_peer_revocation(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> &'static str {
        let label = match self.evaluate_peer_revocation(dir, peer_id, signed).await {
            Ok(l) | Err(l) => l,
        };
        self.peers.count_decision(peer_id, label);
        label
    }

    async fn evaluate_peer_revocation(
        &self,
        dir: &dyn KeyDirectory,
        peer_id: &str,
        signed: Signed,
    ) -> Result<&'static str, &'static str> {
        let internal = |e: &dyn std::fmt::Display| {
            tracing::error!(error = %e, "peer revocation processing failed");
            "internal"
        };
        let sender = self
            .peers
            .registry
            .get(peer_id)
            .filter(|p| p.enabled)
            .ok_or("peer_removed")?;
        if sender.receive_mode == ReceiveMode::Off {
            return Err("receive_mode_none");
        }
        // Cheap before the signature check: structure and loop protection.
        let claimed =
            DecisionRevocation::decode(signed.payload.as_slice()).map_err(|_| "bad_revocation")?;
        if claimed.origin_master_id == self.master_id {
            return Err("loop");
        }
        let rev = verify_revocation(&signed, |kid| {
            dir.resolve(kid).map(|e| (e.public_key, e.master_id))
        })
        .map_err(|e| match e {
            ProvenanceError::UnknownKey(_) => "unknown_origin",
            _ => "bad_revocation",
        });
        let rev = match rev {
            Ok(r) => r,
            Err(label) => {
                if label == "bad_revocation" {
                    self.peers
                        .alarm(
                            self.store.as_ref(),
                            peer_id,
                            "revocation_invalid",
                            serde_json::json!({ "claimed_origin": claimed.origin_master_id }),
                        )
                        .await;
                }
                return Err(label);
            }
        };
        // From the access master only revocations of the pinned community master.
        if self
            .access_peer_origin(&sender)?
            .is_some_and(|o| rev.origin_master_id != o)
        {
            return Err("not_community_origin");
        }
        let now = self.now();
        let tolerance =
            i64::try_from(self.peers.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
        // Time tolerance: not counted as invalid (as `not_yet_valid` of the envelope).
        if rev.revoked_at_ms > now.saturating_add(tolerance) {
            return Err("not_yet_valid");
        }
        // Tombstone (only from a verified revocation): if the decision arrives only later -
        // also via another path - it is rejected.
        let ttl =
            i64::try_from(self.peers.cfg.revocation_tombstone_ttl.as_millis()).unwrap_or(i64::MAX);
        self.store
            .add_revocation_tombstone(
                &NewRevocationTombstone {
                    origin_master_id: rev.origin_master_id.clone(),
                    remote_decision_id: rev.origin_decision_id.clone(),
                    version: rev.version,
                    source_peer_id: peer_id.to_owned(),
                    revoked_at: rev.revoked_at_ms,
                    expires_at: now.saturating_add(ttl),
                },
                MAX_TOMBSTONES_PER_SOURCE,
            )
            .await
            .map_err(|e| internal(&e))?;
        // The lock serves as a barrier against a running adoption of the same
        // decision (it checks the tombstone under the lock); the search is indexed
        // and the lock is therefore held only briefly.
        let _guard = self.decide_lock.lock().await;
        let rows: Vec<PeerDecisionRecord> = self
            .store
            .active_peer_decisions_by_remote(&rev.origin_master_id, &rev.origin_decision_id, now)
            .await
            .map_err(|e| internal(&e))?;
        let quorum_removed = self.peers.quorum().remove_decision(
            &rev.origin_master_id,
            &rev.origin_decision_id,
            rev.version,
        ) + self.peers.community_quorum().remove_decision(
            &rev.origin_master_id,
            &rev.origin_decision_id,
            rev.version,
        );
        let mut revoked = 0usize;
        let mut exclude: BTreeSet<String> = BTreeSet::new();
        let mut forward_body: Option<Vec<u8>> = None;
        let mut expires = 0;
        let mut enforced = false;
        // Withdrawn only after the forward entry is stored (below): a failed write then leaves
        // everything active, so the sender's resend still finds the rows and forwards the revocation.
        let mut withdraw: Vec<&PeerDecisionRecord> = Vec::new();
        for r in &rows {
            let body = DecisionBody::decode(r.body.as_slice()).ok();
            if !matches!(&body, Some(b) if b.version == rev.version) {
                continue;
            }
            withdraw.push(r);
            revoked += 1;
            if r.enforced {
                enforced = true;
                exclude.extend(r.contributors.iter().cloned());
                exclude.insert(r.peer_id.clone());
                exclude.insert(r.origin_master_id.clone());
                if let Ok(dec) = Decision::decode(r.foreign_decision.as_slice()) {
                    for h in &dec.provenance {
                        if let Some(st) = h
                            .signature
                            .as_ref()
                            .and_then(|s| HopStatement::decode(s.payload.as_slice()).ok())
                        {
                            exclude.insert(st.master_id);
                        }
                    }
                    if let Some(ob) = dec
                        .origin
                        .as_ref()
                        .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok())
                    {
                        expires = expires.max(ob.expires_at_ms);
                    }
                }
                expires = expires.max(r.expires_at);
                forward_body.get_or_insert_with(|| r.body.clone());
            }
        }
        if revoked == 0 && quorum_removed == 0 {
            return Ok("unknown");
        }
        if enforced {
            // Mark for forwarding (unchanged origin signature).
            let row = NewPeerRevocation {
                origin_master_id: rev.origin_master_id.clone(),
                remote_decision_id: rev.origin_decision_id.clone(),
                version: rev.version,
                received_from: Some(peer_id.to_owned()),
                revoked_at: rev.revoked_at_ms,
                expires_at: expires,
                signed: signed.encode_to_vec(),
                body: forward_body.unwrap_or_default(),
                exclude: exclude.into_iter().collect(),
            };
            if self
                .store
                .add_peer_revocation(&row)
                .await
                .map_err(|e| internal(&e))?
            {
                self.peers.request_forward();
            }
        }
        for r in withdraw {
            // Local decision first: if its removal fails, the peer row stays active and the
            // sender's resend finds it again. `remove_decision` returns None when it is gone.
            if let Some(id) = &r.local_decision_id {
                if let Some(version) = self
                    .store
                    .remove_decision(&r.zone_id, id, now)
                    .await
                    .map_err(|e| internal(&e))?
                {
                    self.publish_remove(&r.zone_id, id.clone(), version).await;
                }
            }
            self.store
                .mark_peer_decision_removed(r.id, now, "revoked")
                .await
                .map_err(|e| internal(&e))?;
        }
        if revoked > 0 {
            self.audit(
                "system",
                "peer.decision_revoked",
                Some(hex(&rev.origin_decision_id)),
                serde_json::json!({
                    "origin": rev.origin_master_id,
                    "via": peer_id,
                    "removed": revoked,
                    "reason": rev.reason,
                }),
            )
            .await;
        }
        Ok("revoked")
    }

    /// Sends queued revocations to the connected, send-authorized peers.
    /// Returns the number of messages sent.
    pub(super) async fn forward_revocations(
        &self,
        peers: &[std::sync::Arc<crate::store::PeerRecord>],
        now: crate::store::Millis,
    ) -> Result<(usize, Vec<String>), MasterError> {
        let rows = self.store.active_peer_revocations(now).await?;
        let keys: Vec<String> = rows.iter().map(|r| revoke_key(r.id)).collect();
        let mut sent = 0;
        for peer in peers {
            let Ok(policy) = ForwardPolicy::parse(&peer.forward_policy_json) else {
                continue;
            };
            for r in &rows {
                if !self.revocation_goes_to(r, peer, &policy) {
                    continue;
                }
                let key = revoke_key(r.id);
                if !self.peers.mark_sent(&peer.peer_id, key.clone()) {
                    continue;
                }
                let signed = match Signed::decode(r.signed.as_slice()) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                match self
                    .peers
                    .send(
                        self.store.as_ref(),
                        &peer.peer_id,
                        PeerBody::Revocation(signed),
                    )
                    .await
                {
                    Ok(_) => sent += 1,
                    Err(e) => {
                        if !matches!(e, SendError::TooLarge) {
                            self.peers.unmark_sent(&peer.peer_id, &key);
                        }
                        tracing::warn!(peer = %peer.peer_id, error = %e, "sending revocation failed");
                    }
                }
            }
        }
        Ok((sent, keys))
    }

    fn revocation_goes_to(
        &self,
        r: &PeerRevocationRecord,
        peer: &crate::store::PeerRecord,
        policy: &ForwardPolicy,
    ) -> bool {
        if peer.peer_id == r.origin_master_id
            || r.received_from.as_deref() == Some(peer.peer_id.as_str())
            || r.exclude.iter().any(|e| e == &peer.peer_id)
        {
            return false;
        }
        let own = r.received_from.is_none();
        if !own && policy.only_local {
            return false;
        }
        match DecisionBody::decode(r.body.as_slice()) {
            Ok(b) if !r.body.is_empty() => policy.permits(b.score, &b.scenarios),
            _ => own,
        }
    }
}
