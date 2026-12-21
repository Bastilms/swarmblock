//! Receiving peer messages (TECH_STACK 5.2 "Check order", expensive checks
//! last). For each incoming `Signed`:
//!
//! 1. **(a) Status:** peer unknown/disabled -> discard. `receive_mode = none`
//!    -> discard immediately, count (metric, throttled audit), no further check.
//! 2. **(b) Limits:** message rate limit, size limit, `Signed.key_id` ==
//!    pinned peer key, structure (`PeerEnvelope` decodable, body present)
//!    and hop limit.
//! 3. **(c) Replay, read-only:** sequence > last seen, `valid_until` > now,
//!    `valid_from` <= now + tolerance. The replay state is not changed here.
//! 4. **Check cost budget:** signature checks limited per peer; booked are the
//!    envelope signature and, for decisions, the chain signatures (origin + each hop).
//!    Revocation, dispute and key directory each cost one further check (the
//!    inner signature); an `AggregateBatch` is limited to
//!    `peer.aggregate_max_batch` entries before the signature check.
//! 5. **(d) Signature:** hybrid signature (`CTX_PEER_ENVELOPE`) over the payload against
//!    the pinned key (Ed25519 first, then ML-DSA-65). Only afterwards is the
//!    sequence number persisted atomically (compare-and-set).
//! 6. **(e) Delivery** to the [`PeerInbox`].
//!
//! Decision on decoding: the sequence/window are in the signed payload. The payload is
//! therefore decoded before the signature check only *structurally* (size limited
//! beforehand, prost recursion limit); its values serve exclusively the cheap
//! pre-checks and take effect only after a valid signature (persisting the sequence,
//! delivery). A message that fails the signature never changes the replay state.

use std::num::NonZeroU32;
use std::sync::Arc;

use async_trait::async_trait;
use governor::clock::DefaultClock;
use governor::state::{InMemoryState, NotKeyed};
use governor::{Quota, RateLimiter};
use prost::Message;
use swarmblock_core::crypto::{HybridPublicKey, HybridSignature, CTX_PEER_ENVELOPE};
use swarmblock_proto::v1::{peer_envelope, AggregateBatch, Decision, PeerEnvelope, Signed};

use super::hub::PeerHub;
use super::EffectiveLimits;
use crate::error::MasterError;
use crate::store::{
    AuditLog, InboxKind, Millis, NewInboxEntry, PeerRecord, PeerRole, PeerStore, ReceiveMode,
};

type DirectLimiter = RateLimiter<NotKeyed, InMemoryState, DefaultClock>;

/// Content of a peer message.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerBody {
    /// Decision with origin chain.
    Decision(Decision),
    /// Aggregated signals.
    Aggregates(AggregateBatch),
    /// Origin-signed revocation of a decision (`DecisionRevocation`).
    Revocation(Signed),
    /// Key directory signed by the community master (`KeyDirectory`).
    KeyDirectory(Signed),
    /// Origin-signed dispute of a sub-master against a community decision.
    Dispute(Signed),
}

impl PeerBody {
    pub(super) fn into_envelope_body(self) -> peer_envelope::Body {
        match self {
            Self::Decision(d) => peer_envelope::Body::Decision(d),
            Self::Aggregates(a) => peer_envelope::Body::Aggregates(a),
            Self::Revocation(r) => peer_envelope::Body::Revocation(r),
            Self::KeyDirectory(k) => peer_envelope::Body::KeyDirectory(k),
            Self::Dispute(d) => peer_envelope::Body::Dispute(d),
        }
    }
}

/// A message received after check (channel, replay, signature).
#[derive(Debug, Clone)]
pub struct InboundMessage {
    /// Sender per the peer table.
    pub peer_id: String,
    /// Role of the sender per the peer table.
    pub role: PeerRole,
    /// Receive mode of the sender at the time of receipt.
    pub receive_mode: ReceiveMode,
    /// Sequence number of the envelope.
    pub sequence: u64,
    /// Time of receipt.
    pub received_at: Millis,
    /// Content. The origin/hop check is still outstanding (7b).
    pub body: PeerBody,
}

/// Takes over received messages that have been checked (in 7a only stored in `peer_inbox`;
/// the functional evaluation follows in 7b).
#[async_trait]
pub trait PeerInbox: Send + Sync {
    /// Accepts the message.
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError>;
}

/// Standard inbox: stores the message as metadata (sender, kind, hops, size,
/// BLAKE3 hash) in `peer_inbox`; the full payload only on explicit request
/// ([`StoreInbox::store`]). At most `max_rows` rows are kept per peer;
/// the oldest are displaced.
pub struct StoreInbox<S> {
    store: Arc<S>,
    max_rows: u64,
}

impl<S> StoreInbox<S> {
    /// New inbox on the store with the standard row limit per peer.
    #[must_use]
    pub fn new(store: Arc<S>) -> Self {
        Self {
            store,
            max_rows: crate::config::PeerConfig::default()
                .inbox_max_rows_per_peer
                .try_into()
                .unwrap_or(u64::MAX),
        }
    }

    /// Sets the row limit per peer.
    #[must_use]
    pub fn with_max_rows(mut self, max_rows: usize) -> Self {
        self.max_rows = u64::try_from(max_rows).unwrap_or(u64::MAX).max(1);
        self
    }
}

impl<S: PeerStore + 'static> StoreInbox<S> {
    /// Stores the message; `keep_payload` also stores the full payload.
    pub async fn store(&self, msg: InboundMessage, keep_payload: bool) -> Result<(), MasterError> {
        // Revocations and directories are not kept in the incoming queue
        // (counters and audit of the functional evaluation suffice).
        let (kind, origin_claimed, hops, payload) = match &msg.body {
            PeerBody::Revocation(_) | PeerBody::KeyDirectory(_) | PeerBody::Dispute(_) => {
                return Ok(())
            }
            PeerBody::Decision(d) => {
                // Unchecked claim; the check (verify_chain) is done in 7b.
                let claimed = d
                    .origin
                    .as_ref()
                    .and_then(|o| {
                        swarmblock_proto::v1::DecisionBody::decode(o.payload.as_slice()).ok()
                    })
                    .map(|b| b.origin_master_id)
                    .unwrap_or_default();
                (
                    InboxKind::Decision,
                    claimed,
                    u32::try_from(d.provenance.len()).unwrap_or(u32::MAX),
                    d.encode_to_vec(),
                )
            }
            PeerBody::Aggregates(a) => (
                InboxKind::Aggregates,
                a.origin_master_id.clone(),
                0,
                a.encode_to_vec(),
            ),
        };
        let mut origin_claimed = origin_claimed;
        origin_claimed.truncate(64);
        let peer_id = msg.peer_id;
        self.store
            .add_peer_inbox(&NewInboxEntry {
                peer_id: peer_id.clone(),
                received_at: msg.received_at,
                sequence: msg.sequence,
                kind,
                origin_claimed,
                hops,
                receive_mode: msg.receive_mode,
                payload_size: u64::try_from(payload.len()).unwrap_or(u64::MAX),
                payload_hash: *blake3::hash(&payload).as_bytes(),
                payload: keep_payload.then_some(payload),
            })
            .await?;
        self.store.trim_peer_inbox(&peer_id, self.max_rows).await?;
        Ok(())
    }
}

#[async_trait]
impl<S: PeerStore + 'static> PeerInbox for StoreInbox<S> {
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError> {
        self.store(msg, false).await
    }
}

/// State of a running receive session.
pub struct ReceiveState {
    peer_id: String,
    pinned: HybridPublicKey,
    last_seq: u64,
    limits: EffectiveLimits,
    msg_limiter: DirectLimiter,
    verify_limiter: DirectLimiter,
}

fn limiter(per_minute: u32, burst: u32) -> Result<DirectLimiter, MasterError> {
    let rate = NonZeroU32::new(per_minute)
        .ok_or_else(|| MasterError::Invalid("peer rate limit is 0".into()))?;
    let burst = NonZeroU32::new(burst)
        .ok_or_else(|| MasterError::Invalid("peer burst limit is 0".into()))?;
    Ok(RateLimiter::direct(
        Quota::per_minute(rate).allow_burst(burst),
    ))
}

impl ReceiveState {
    /// State for a new session: pinned key, last seen
    /// sequence (from the database) and limits of the peer.
    pub async fn new<S: PeerStore + ?Sized>(
        hub: &PeerHub,
        store: &S,
        peer: &PeerRecord,
    ) -> Result<Self, MasterError> {
        let limits = super::RateLimitOverrides::parse(&peer.rate_limits_json)
            .map_err(MasterError::Invalid)?
            .effective(&hub.cfg);
        let seq = store.get_peer_seq(&peer.peer_id).await?;
        Ok(Self {
            peer_id: peer.peer_id.clone(),
            pinned: HybridPublicKey::from_bytes(&peer.public_key)?,
            last_seq: seq.in_seq,
            msg_limiter: limiter(limits.messages_per_minute, limits.message_burst)?,
            verify_limiter: limiter(limits.verify_per_minute, limits.verify_burst)?,
            limits,
        })
    }
}

/// Result of processing a message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Checked and delivered.
    Accepted,
    /// Discarded (reason as in the metrics).
    Dropped(&'static str),
}

/// Processes an incoming message in the order of 5.2.
pub async fn handle_message<S: PeerStore + AuditLog>(
    hub: &PeerHub,
    store: &S,
    inbox: &dyn PeerInbox,
    st: &mut ReceiveState,
    signed: Signed,
) -> Outcome {
    match check_and_store(hub, store, inbox, st, signed).await {
        Ok(()) => {
            hub.count_received(&st.peer_id);
            Outcome::Accepted
        }
        Err(reason) => {
            if super::abuse::is_invalid_reason(reason) {
                hub.count_invalid(&st.peer_id);
            }
            hub.dropped(store, &st.peer_id, reason).await;
            Outcome::Dropped(reason)
        }
    }
}

async fn check_and_store<S: PeerStore>(
    hub: &PeerHub,
    store: &S,
    inbox: &dyn PeerInbox,
    st: &mut ReceiveState,
    signed: Signed,
) -> Result<(), &'static str> {
    // (a) Status and receive mode.
    let peer = hub.registry.get(&st.peer_id).ok_or("peer_removed")?;
    if !peer.enabled {
        return Err("peer_disabled");
    }
    if peer.receive_mode == ReceiveMode::Off {
        return Err("receive_mode_none");
    }
    // (b) Rate limit, size, key, structure, hop limit.
    if st.msg_limiter.check().is_err() {
        return Err("rate_limited");
    }
    if signed.payload.len() > st.limits.max_message_bytes {
        return Err("too_large");
    }
    if signed.key_id.as_slice() != st.pinned.key_id().as_bytes().as_slice() {
        return Err("key_mismatch");
    }
    let env = PeerEnvelope::decode(signed.payload.as_slice()).map_err(|_| "malformed")?;
    let body = env.body.clone().ok_or("malformed")?;
    // Cost of the signature checks: envelope (1) and for decisions origin (1) plus
    // one chain signature per hop; for revocation/directory the inner signature.
    let mut verify_cost: u32 = 1;
    match &body {
        peer_envelope::Body::Decision(d) => {
            if d.provenance.len() > hub.cfg.hop_limit {
                return Err("hop_limit");
            }
            verify_cost = verify_cost
                .saturating_add(1)
                .saturating_add(u32::try_from(d.provenance.len()).unwrap_or(u32::MAX));
        }
        peer_envelope::Body::Aggregates(a) => {
            if a.aggregates.len() > hub.cfg.aggregate_max_batch {
                return Err("too_many_entries");
            }
        }
        peer_envelope::Body::Revocation(_)
        | peer_envelope::Body::KeyDirectory(_)
        | peer_envelope::Body::Dispute(_) => {
            verify_cost = verify_cost.saturating_add(1);
        }
    }
    // (c) Replay, read-only.
    let now = hub.now();
    let tolerance = i64::try_from(hub.cfg.clock_skew_tolerance.as_millis()).unwrap_or(i64::MAX);
    if env.sequence <= st.last_seq {
        hub.count_sequence_error(&st.peer_id);
        return Err("replay");
    }
    if env.valid_until_ms <= now {
        hub.count_sequence_error(&st.peer_id);
        return Err("expired");
    }
    if env.valid_from_ms > now.saturating_add(tolerance) || env.valid_until_ms <= env.valid_from_ms
    {
        hub.count_sequence_error(&st.peer_id);
        return Err("not_yet_valid");
    }
    // Check cost budget (envelope and chain signatures), then (d) signature.
    let cost = NonZeroU32::new(verify_cost).unwrap_or(NonZeroU32::MIN);
    if !matches!(st.verify_limiter.check_n(cost), Ok(Ok(()))) {
        return Err("verify_budget");
    }
    let sig = HybridSignature::from_bytes(&signed.signature).map_err(|_| "bad_signature")?;
    st.pinned
        .verify(CTX_PEER_ENVELOPE, &signed.payload, &sig)
        .map_err(|_| "bad_signature")?;
    // Only after a valid signature: persist the sequence atomically.
    match store.advance_in_seq(&st.peer_id, env.sequence).await {
        Ok(true) => st.last_seq = env.sequence,
        Ok(false) => {
            hub.count_sequence_error(&st.peer_id);
            return Err("replay");
        }
        Err(e) => {
            tracing::error!(error = %e, "cannot persist peer sequence");
            return Err("internal");
        }
    }
    // (e) Delivery.
    let body = match body {
        peer_envelope::Body::Decision(d) => PeerBody::Decision(d),
        peer_envelope::Body::Aggregates(a) => PeerBody::Aggregates(a),
        peer_envelope::Body::Revocation(r) => PeerBody::Revocation(r),
        peer_envelope::Body::KeyDirectory(k) => PeerBody::KeyDirectory(k),
        peer_envelope::Body::Dispute(d) => PeerBody::Dispute(d),
    };
    inbox
        .deliver(InboundMessage {
            peer_id: st.peer_id.clone(),
            role: peer.role,
            receive_mode: peer.receive_mode,
            sequence: env.sequence,
            received_at: now,
            body,
        })
        .await
        .map_err(|e| {
            tracing::error!(error = %e, "peer inbox failed");
            "inbox_error"
        })
}
