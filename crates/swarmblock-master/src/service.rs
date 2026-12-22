//! `ClientService` on the strict listener (TECH_STACK 1.3, 5.2, 5.5).
//!
//! Identity (zone, client/bouncer ID) comes exclusively from
//! [`PeerInfo`]; request fields never determine it. Externally there are only
//! generic errors; details are in the log.

use std::collections::HashMap;
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};

use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{
    net_to_ip_prefix, sign_control, sign_delta, sign_snapshot, BlocklistError,
    MAX_SIGNED_ALLOWLIST_ENTRIES,
};
use swarmblock_core::crypto::{
    HybridKeyPair, HybridPublicKey, HybridSignature, CTX_RENEW, CTX_SIGNAL_BATCH,
    HYBRID_SIGNATURE_LEN,
};
use swarmblock_core::pki::{cert_serial, cert_validity, validate_csr, Identity};
use swarmblock_core::renewal::renew_proof_message;
use swarmblock_core::scoring::PenaltyReason;
use swarmblock_core::transport::PeerInfo;
use swarmblock_proto::v1::client_service_server::ClientService;
use swarmblock_proto::v1::{
    delta_op, sync_message, BlocklistDelta, BlocklistSnapshot, DeltaOp, HeartbeatRequest,
    HeartbeatResponse, IpPrefix, PushAck, Remove, RenewRequest, RenewResponse, SignalBatch, Signed,
    SubscribeRequest, SyncMessage,
};
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Response, Status};

use crate::allowlist::Allowlists;
use crate::bus::{BusError, DeltaEvent, DeltaStream};
use crate::resolver::prev_serial_in_grace;
use crate::sessions::{SessionGuard, TooManyStreams};
use crate::signals::ClientCtx;
use crate::state::{MasterState, MasterStore};
use crate::store::{
    CertRenewal, Change, ChangesResult, ClientKind, ClientRecord, ClientStatus, RevocationKind,
};
use crate::util::hex;

/// Time limit for delivering a message to a slow client.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Buffer per stream.
const STREAM_BUFFER: usize = 16;

/// At most every this many milliseconds a heartbeat writes `last_seen` to the DB.
const TOUCH_INTERVAL_MS: i64 = 30_000;
/// From this number of remembered heartbeat times on, expired ones are removed.
const TOUCH_CLEANUP_THRESHOLD: usize = 10_000;
/// `Renew` attempts per minute and client (protection against expensive proof checks; the
/// minimum interval between successful renewals is `cert_renew_min_interval`).
const RENEW_ATTEMPTS_PER_MINUTE: u32 = 6;
/// Burst of `Renew` attempts per client.
const RENEW_ATTEMPTS_BURST: u32 = 3;
/// Maximum age of a reused, signed snapshot.
const SNAPSHOT_REUSE_MS: i64 = 30_000;

type Keyed = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

fn keyed(per_minute: u32, burst: u32) -> Keyed {
    let rate = NonZeroU32::new(per_minute).unwrap_or(NonZeroU32::MIN);
    let burst = NonZeroU32::new(burst).unwrap_or(NonZeroU32::MIN);
    RateLimiter::keyed(Quota::per_minute(rate).allow_burst(burst))
}

/// Last built and signed snapshot of a zone.
struct CachedSnapshot {
    snapshot: BlocklistSnapshot,
    omitted: usize,
    signed: Signed,
    built_at_ms: i64,
}

/// Minimum interval between two alarms due to an oversized allowlist per scope.
const ALLOWLIST_ALARM_INTERVAL: Duration = Duration::from_secs(300);

/// Time of the last alarm per scope (throttled).
static ALLOWLIST_ALARMS: Mutex<Option<HashMap<String, std::time::Instant>>> = Mutex::new(None);

/// Alarm: the allowlist of a scope exceeds [`MAX_SIGNED_ALLOWLIST_ENTRIES`].
/// Receivers reject snapshots with more entries, so only a truncated
/// state is distributed. At most one alarm per scope per [`ALLOWLIST_ALARM_INTERVAL`].
pub(crate) fn alarm_allowlist_over_cap(scope: &str, entries: usize) {
    let now = std::time::Instant::now();
    let mut guard = ALLOWLIST_ALARMS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let map = guard.get_or_insert_with(HashMap::new);
    if map
        .get(scope)
        .is_some_and(|last| now.duration_since(*last) < ALLOWLIST_ALARM_INTERVAL)
    {
        return;
    }
    map.insert(scope.to_owned(), now);
    crate::metrics::allowlist_over_cap(scope);
    tracing::error!(
        scope,
        entries,
        max = MAX_SIGNED_ALLOWLIST_ENTRIES,
        "ALARM: allowlist exceeds the signed limit; receivers reject snapshots above it, only the first entries are distributed"
    );
}

/// Sorts and deduplicates the networks and limits them to `max` entries (the first
/// in sorted order). Returns the networks and the number of omitted entries.
pub(crate) fn cap_allowlist(mut nets: Vec<IpNet>, max: usize) -> (Vec<IpNet>, usize) {
    nets.sort();
    nets.dedup();
    let omitted = nets.len().saturating_sub(max);
    nets.truncate(max);
    (nets, omitted)
}

/// Master allowlist of a zone for distribution to clients and bouncers: global
/// plus zonal networks, without the built-in protected networks (every receiver has those itself).
/// Limited to [`MAX_SIGNED_ALLOWLIST_ENTRIES`], otherwise receivers reject every snapshot.
pub(crate) fn zone_allowlist(allow: &Allowlists, zone_id: &str) -> Vec<IpPrefix> {
    let mut nets = allow.global_effective_nets();
    nets.extend(allow.zone_nets(zone_id));
    let (nets, omitted) = cap_allowlist(nets, MAX_SIGNED_ALLOWLIST_ENTRIES);
    if omitted > 0 {
        alarm_allowlist_over_cap(
            &format!("zone:{zone_id}"),
            nets.len().saturating_add(omitted),
        );
    }
    nets.iter().map(net_to_ip_prefix).collect()
}

/// Last signed snapshot per zone: concurrent subscribes of the same version
/// do not sign again. Reuse only happens with identical content (version,
/// decisions, allowlist) and a young age; the zone lock serializes build and signature.
#[derive(Default)]
struct SnapshotCache {
    zones: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<CachedSnapshot>>>>>,
}

impl SnapshotCache {
    fn slot(&self, zone_id: &str) -> Arc<tokio::sync::Mutex<Option<CachedSnapshot>>> {
        self.zones
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(zone_id.to_owned())
            .or_default()
            .clone()
    }
}

/// Implementation of the `ClientService`.
pub struct ClientServiceImpl<S> {
    state: Arc<MasterState<S>>,
    subscribe_limiter: Keyed,
    heartbeat_limiter: Keyed,
    renew_limiter: Keyed,
    /// Time of the last `touch_client` per client.
    touched: Mutex<HashMap<String, i64>>,
    snapshots: Arc<SnapshotCache>,
}

impl<S> ClientServiceImpl<S> {
    /// New service on the shared state.
    #[must_use]
    pub fn new(state: Arc<MasterState<S>>) -> Self {
        let cfg = &state.cfg;
        Self {
            subscribe_limiter: keyed(cfg.subscribe_per_minute, cfg.subscribe_burst),
            heartbeat_limiter: keyed(cfg.heartbeat_per_minute, cfg.heartbeat_burst),
            renew_limiter: keyed(RENEW_ATTEMPTS_PER_MINUTE, RENEW_ATTEMPTS_BURST),
            touched: Mutex::new(HashMap::new()),
            snapshots: Arc::new(SnapshotCache::default()),
            state,
        }
    }
}

/// Signs in `spawn_blocking` (the hybrid signature is computationally intensive).
async fn sign_blocking<F>(key: &Arc<HybridKeyPair>, what: &'static str, f: F) -> Result<Signed, End>
where
    F: FnOnce(&HybridKeyPair) -> Result<Signed, BlocklistError> + Send + 'static,
{
    let key = key.clone();
    match tokio::task::spawn_blocking(move || f(&key)).await {
        Ok(Ok(signed)) => Ok(signed),
        Ok(Err(e)) => {
            tracing::error!(error = %e, what, "signing failed");
            Err(End)
        }
        Err(e) => {
            tracing::error!(error = %e, what, "signing task failed");
            Err(End)
        }
    }
}

fn internal(e: impl std::fmt::Display) -> Status {
    tracing::error!(error = %e, "internal error");
    Status::internal("internal error")
}

fn unauthenticated(reason: &str) -> Status {
    tracing::warn!(reason, "request denied");
    Status::unauthenticated("unauthenticated")
}

/// Kind of call (determines rate limit and session registration).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    Push,
    Subscribe,
    Heartbeat,
    Renew,
}

/// Authenticated participant of a call.
struct Authed {
    zone_id: String,
    client_id: String,
    kind: ClientKind,
    record: ClientRecord,
    peer: PeerInfo,
    /// Session registration (push, subscribe); created before the status check.
    guard: Option<SessionGuard>,
}

impl<S: MasterStore> ClientServiceImpl<S> {
    /// Stage (a): identity from the channel, status from the store.
    async fn authenticate<T>(
        &self,
        request: &Request<T>,
        allowed: &[ClientKind],
        call: Call,
    ) -> Result<Authed, Status> {
        let peer = request
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| internal("peer info missing"))?;
        let (zone_id, client_id, kind) = match &peer.identity {
            Some(Identity::Client { zone_id, client_id }) => {
                (zone_id.clone(), client_id.clone(), ClientKind::Client)
            }
            Some(Identity::Bouncer {
                zone_id,
                bouncer_id,
            }) => (zone_id.clone(), bouncer_id.clone(), ClientKind::Bouncer),
            _ => return Err(unauthenticated("identity kind not allowed")),
        };
        if !allowed.contains(&kind) {
            tracing::warn!(zone = %zone_id, id = %client_id, ?kind, "role not permitted for this call");
            return Err(Status::permission_denied("permission denied"));
        }
        let key = format!("{zone_id}/{client_id}");
        let guard = match call {
            Call::Push => Some(self.state.sessions.register(&zone_id, &client_id)),
            Call::Subscribe => {
                if self.subscribe_limiter.check_key(&key).is_err() {
                    tracing::warn!(client = %key, "subscribe rate limit exceeded");
                    return Err(Status::resource_exhausted("rate limit exceeded"));
                }
                let cfg = &self.state.cfg;
                let guard = self
                    .state
                    .sessions
                    .register_stream(
                        &zone_id,
                        &client_id,
                        cfg.max_streams_per_client,
                        cfg.max_streams_total,
                    )
                    .map_err(|TooManyStreams| {
                        tracing::warn!(client = %key, "stream limit reached");
                        Status::resource_exhausted("too many streams")
                    })?;
                Some(guard)
            }
            Call::Heartbeat => {
                if self.heartbeat_limiter.check_key(&key).is_err() {
                    tracing::warn!(client = %key, "heartbeat rate limit exceeded");
                    return Err(Status::resource_exhausted("rate limit exceeded"));
                }
                None
            }
            Call::Renew => {
                if self.renew_limiter.check_key(&key).is_err() {
                    tracing::warn!(client = %key, "renew rate limit exceeded");
                    return Err(Status::resource_exhausted("rate limit exceeded"));
                }
                None
            }
        };
        // The resolver checked the status when the connection was set up; connections
        // live longer than one status, so it is checked again on each call. The session is
        // registered beforehand: if the client is blocked/removed afterwards, `terminate`
        // ends this session, and if it was blocked before, the check sees it.
        let record = self
            .state
            .store
            .get_client(&zone_id, &client_id)
            .await
            .map_err(internal)?
            .ok_or_else(|| unauthenticated("client unknown"))?;
        if record.kind != kind
            || record.status != ClientStatus::Active
            || record.key_id.as_slice() != peer.key_id.as_bytes().as_slice()
        {
            return Err(unauthenticated("client not active or key mismatch"));
        }
        let addr = peer.remote_addr.ip();
        // A changed address protects new blocks at once and may raise an alarm. Existing blocks
        // are not adjusted for it; only an administrator's confirmation does that.
        let changed = self.state.client_ip_seen(&zone_id, &client_id, addr).await;
        self.state.report_client_ip_overflow().await;
        if changed {
            let text = swarmblock_core::net::normalize_ip(addr).to_string();
            if let Err(e) = self
                .state
                .store
                .set_client_last_addr(&zone_id, &client_id, &text)
                .await
            {
                tracing::warn!(error = %e, "cannot persist client address");
            }
        }
        Ok(Authed {
            zone_id,
            client_id,
            kind,
            record,
            peer,
            guard,
        })
    }

    /// At most every [`TOUCH_INTERVAL_MS`] per client written to the DB; records the
    /// time before writing (an error is retried at the next interval).
    fn touch_due(&self, auth: &Authed, now: i64) -> bool {
        let mut map = self
            .touched
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if map.len() >= TOUCH_CLEANUP_THRESHOLD {
            map.retain(|_, t| now.saturating_sub(*t) < TOUCH_INTERVAL_MS);
        }
        let key = format!("{}/{}", auth.zone_id, auth.client_id);
        match map.get(&key) {
            Some(last) if now.saturating_sub(*last) < TOUCH_INTERVAL_MS => false,
            _ => {
                map.insert(key, now);
                true
            }
        }
    }

    /// Certificate renewal. Identity (zone, ID, kind) and hybrid key
    /// come from the channel and the store; only the public
    /// Ed25519 key is taken from the CSR. The old certificate remains valid as the previous
    /// serial number (at most `prev_cert_grace`, until the first connection
    /// with the new certificate).
    ///
    /// Order (fail-closed): audit `client.cert_renew_intended`, then update of the
    /// certificate, then result audit `client.cert_renewed` (not fatal). The
    /// minimum interval applies only to a renewal with the **current**
    /// certificate: whoever presents the previous certificate never used the new one (the
    /// response was evidently lost) and may renew again immediately; the previous
    /// certificate is replaced afterwards, so this can happen at most once per renewal.
    async fn renew_inner(&self, auth: &Authed, req: RenewRequest) -> Result<RenewResponse, Status> {
        let st = &self.state;
        let key = format!("{}/{}", auth.zone_id, auth.client_id);
        if req.csr_der.is_empty() || req.csr_der.len() > crate::enroll::MAX_CSR_LEN {
            return Err(Status::invalid_argument("invalid request"));
        }
        if req.proof.len() != HYBRID_SIGNATURE_LEN {
            return Err(Status::invalid_argument("invalid request"));
        }
        let now = st.now();
        let min_interval =
            i64::try_from(st.cfg.cert_renew_min_interval.as_millis()).unwrap_or(i64::MAX);

        // The presented certificate must be the current one or (transition) the previous one
        // and must not be revoked (the connection may be older than the revocation).
        let presented = auth
            .peer
            .peer_cert_der
            .as_deref()
            .ok_or_else(|| unauthenticated("no client certificate"))?;
        let serial = cert_serial(presented).map_err(|_| unauthenticated("bad certificate"))?;
        let is_current = auth.record.cert_serial.as_deref() == Some(serial.as_slice());
        let is_previous = auth.record.prev_cert_serial.as_deref() == Some(serial.as_slice())
            && prev_serial_in_grace(auth.record.cert_renewed_at, now, st.cfg.prev_cert_grace);
        if !is_current && !is_previous {
            return Err(unauthenticated("certificate serial is not current"));
        }
        let Some(current_serial) = auth.record.cert_serial.clone() else {
            return Err(unauthenticated("no current certificate serial"));
        };
        // With the previous certificate, a revocation of the current serial number also counts.
        let mut checks = vec![
            (RevocationKind::CertSerial, serial.clone()),
            (RevocationKind::KeyId, auth.record.key_id.to_vec()),
        ];
        if is_previous {
            checks.push((RevocationKind::CertSerial, current_serial.clone()));
        }
        for (kind, value) in checks {
            if st.store.is_revoked(kind, &value).await.map_err(internal)? {
                return Err(unauthenticated("certificate or key revoked"));
            }
        }
        // Rate limit only for a renewal with the current certificate (see above).
        let min_interval = if is_current { min_interval } else { 0 };
        if is_current
            && auth
                .record
                .cert_renewed_at
                .is_some_and(|at| now.saturating_sub(at) < min_interval)
        {
            tracing::warn!(client = %key, "certificate renewal too frequent");
            return Err(Status::resource_exhausted("rate limit exceeded"));
        }

        // Proof: hybrid signature of the registered key over BLAKE3(csr)||exporter.
        let msg = renew_proof_message(&req.csr_der, &auth.peer.exporter);
        let verified = match (
            HybridSignature::from_bytes(&req.proof),
            HybridPublicKey::from_bytes(&auth.record.hybrid_public_key),
        ) {
            (Ok(sig), Ok(pk)) => {
                tokio::task::spawn_blocking(move || pk.verify(CTX_RENEW, &msg, &sig))
                    .await
                    .map_err(internal)?
                    .is_ok()
            }
            _ => false,
        };
        if !verified {
            return Err(unauthenticated("renewal proof invalid"));
        }
        validate_csr(&req.csr_der).map_err(|_| Status::invalid_argument("invalid request"))?;

        let identity = match auth.kind {
            ClientKind::Client => Identity::Client {
                zone_id: auth.zone_id.clone(),
                client_id: auth.client_id.clone(),
            },
            ClientKind::Bouncer => Identity::Bouncer {
                zone_id: auth.zone_id.clone(),
                bouncer_id: auth.client_id.clone(),
            },
        };
        let cert_der = st
            .identity
            .ca
            .issue_from_csr(&req.csr_der, &identity, st.client_cert_validity)
            .map_err(internal)?;
        let new_serial = cert_serial(&cert_der).map_err(internal)?;
        let not_after_ms = cert_validity(&cert_der).map_err(internal)?.not_after_ms;

        let kind_label = match auth.kind {
            ClientKind::Client => "client",
            ClientKind::Bouncer => "bouncer",
        };
        let details = |result: &str| {
            serde_json::json!({
                "kind": kind_label,
                "result": result,
                "key_id": hex(&auth.record.key_id),
                "old_serial": hex(&current_serial),
                "new_serial": hex(&new_serial),
                "not_after_ms": not_after_ms,
                "remote_ip": auth.peer.remote_addr.ip().to_string(),
            })
        };
        // Intent first and fail-closed: nothing is issued without an audit entry.
        st.audit_checked(
            "client",
            "client.cert_renew_intended",
            Some(key.clone()),
            details("intended"),
        )
        .await
        .map_err(internal)?;
        match st
            .store
            .renew_client_cert(
                &auth.zone_id,
                &auth.client_id,
                &current_serial,
                &new_serial,
                now,
                min_interval,
            )
            .await
            .map_err(internal)?
        {
            CertRenewal::Renewed => {}
            CertRenewal::RateLimited => {
                return Err(Status::resource_exhausted("rate limit exceeded"));
            }
            CertRenewal::Conflict => {
                tracing::warn!(client = %key, "certificate renewal conflicts with a concurrent change");
                return Err(Status::aborted("conflict"));
            }
        }
        // Result audit: the update is committed, an error here must no longer
        // prevent the response.
        st.audit(
            "client",
            "client.cert_renewed",
            Some(key),
            details("renewed"),
        )
        .await;
        Ok(RenewResponse {
            cert_der,
            ca_chain_der: vec![st.identity.ca.cert_der().to_vec()],
            not_after_ms,
        })
    }

    async fn push_inner(&self, auth: &Authed, signed: Signed) -> Result<PushAck, Status> {
        let st = &self.state;
        let cfg = &st.cfg;
        let ctx = ClientCtx {
            zone_id: auth.zone_id.clone(),
            client_id: auth.client_id.clone(),
            remote_addr: auth.peer.remote_addr,
            trust: auth.record.trust,
        };
        let key = format!("{}/{}", auth.zone_id, auth.client_id);

        // (b) Rate limit and size limit
        if st.push_limiter.check_key(&key).is_err() {
            crate::metrics::batch_rejected(&auth.zone_id, "rate_limited");
            st.report_abuse(
                &ctx,
                PenaltyReason::RateLimitViolation,
                serde_json::json!({ "limit": "push" }),
            )
            .await;
            return Err(Status::resource_exhausted("rate limit exceeded"));
        }
        if signed.payload.len() > cfg.max_push_bytes {
            crate::metrics::batch_rejected(&auth.zone_id, "too_large");
            tracing::warn!(client = %key, len = signed.payload.len(), "batch too large");
            return Err(Status::resource_exhausted("batch too large"));
        }

        // (c) Replay, read-only. The batch ID is in the payload; it is only
        // decoded for this, not evaluated (evaluation only after the signature).
        let batch = SignalBatch::decode(signed.payload.as_slice()).map_err(|_| {
            crate::metrics::batch_rejected(&auth.zone_id, "malformed");
            Status::invalid_argument("invalid batch")
        })?;
        if batch.batch_id.len() != 16 {
            crate::metrics::batch_rejected(&auth.zone_id, "malformed");
            return Err(Status::invalid_argument("invalid batch"));
        }
        // Count before replay access, verification cost budget and signature.
        if batch.signals.len() > cfg.max_signals_per_batch {
            tracing::warn!(client = %key, n = batch.signals.len(), "too many signals in batch");
            crate::metrics::batch_rejected(&auth.zone_id, "too_many_signals");
            return Err(Status::invalid_argument("too many signals"));
        }
        if st
            .store
            .has_seen_batch(&auth.client_id, &batch.batch_id)
            .await
            .map_err(internal)?
        {
            tracing::warn!(client = %key, "replayed batch rejected");
            crate::metrics::batch_rejected(&auth.zone_id, "replay");
            return Err(Status::already_exists("batch already seen"));
        }

        // (d) Key and hybrid signature, limited by the verification cost budget
        if signed.key_id.as_slice() != auth.record.key_id.as_slice() {
            crate::metrics::batch_rejected(&auth.zone_id, "invalid_signature");
            st.report_abuse(
                &ctx,
                PenaltyReason::InvalidSignature,
                serde_json::json!({ "problem": "foreign key id" }),
            )
            .await;
            return Err(unauthenticated("signature key id mismatch"));
        }
        if st.verify_limiter.check_key(&key).is_err() {
            crate::metrics::batch_rejected(&auth.zone_id, "verification_budget");
            st.report_abuse(
                &ctx,
                PenaltyReason::RateLimitViolation,
                serde_json::json!({ "limit": "verification budget" }),
            )
            .await;
            return Err(Status::resource_exhausted("rate limit exceeded"));
        }
        let verified = match (
            HybridSignature::from_bytes(&signed.signature),
            HybridPublicKey::from_bytes(&auth.record.hybrid_public_key),
        ) {
            (Ok(sig), Ok(pk)) => {
                let payload = signed.payload.clone();
                tokio::task::spawn_blocking(move || pk.verify(CTX_SIGNAL_BATCH, &payload, &sig))
                    .await
                    .map_err(internal)?
                    .is_ok()
            }
            _ => false,
        };
        if !verified {
            crate::metrics::batch_rejected(&auth.zone_id, "invalid_signature");
            st.report_abuse(
                &ctx,
                PenaltyReason::InvalidSignature,
                serde_json::json!({ "problem": "signature invalid" }),
            )
            .await;
            return Err(unauthenticated("batch signature invalid"));
        }
        // Only now is the replay state changed.
        if !st
            .store
            .record_batch(&auth.client_id, &batch.batch_id, st.now())
            .await
            .map_err(internal)?
        {
            crate::metrics::batch_rejected(&auth.zone_id, "replay");
            return Err(Status::already_exists("batch already seen"));
        }

        // (e) functional processing
        // If processing fails internally (e.g. DB error), the batch ID is forgotten again:
        // the client repeats the batch and does not get `AlreadyExists` for
        // signals that were never processed. Partially processed batches are
        // harmless: signals are deduplicated by `signal_id` (see
        // `process_batch`), so the repetition does not count already recorded signals twice.
        match st.process_batch(&ctx, &batch).await {
            Ok(ack) => Ok(ack),
            Err(e) => {
                if let Err(fe) = st
                    .store
                    .forget_batch(&auth.client_id, &batch.batch_id)
                    .await
                {
                    tracing::error!(error = %fe, client = %key, "cannot forget failed batch");
                }
                Err(internal(e))
            }
        }
    }
}

#[tonic::async_trait]
impl<S: MasterStore> ClientService for ClientServiceImpl<S> {
    async fn push_signals(&self, request: Request<Signed>) -> Result<Response<PushAck>, Status> {
        let mut auth = self
            .authenticate(&request, &[ClientKind::Client], Call::Push)
            .await?;
        let mut guard = auth.guard.take().ok_or_else(|| internal("no session"))?;
        let signed = request.into_inner();
        tokio::select! {
            () = guard.terminated() => Err(Status::aborted("session terminated")),
            r = self.push_inner(&auth, signed) => r.map(Response::new),
        }
    }

    type SubscribeStream = ReceiverStream<Result<SyncMessage, Status>>;

    async fn subscribe(
        &self,
        request: Request<SubscribeRequest>,
    ) -> Result<Response<Self::SubscribeStream>, Status> {
        let mut auth = self
            .authenticate(
                &request,
                &[ClientKind::Client, ClientKind::Bouncer],
                Call::Subscribe,
            )
            .await?;
        let from_version = request.into_inner().from_version;
        let guard = auth.guard.take().ok_or_else(|| internal("no session"))?;
        // Subscribe first, then read: so nothing is lost between reading and the live stream.
        let sub = self
            .state
            .bus
            .subscribe(&auth.zone_id)
            .await
            .map_err(internal)?;
        let (tx, rx) = mpsc::channel(STREAM_BUFFER);
        let task = SubscribeTask {
            state: self.state.clone(),
            zone_id: auth.zone_id,
            client_id: auth.client_id,
            kind: auth.kind,
            key_id: auth.record.key_id,
            cursor: 0,
            sent_allowlist: Vec::new(),
            truncation_audited: false,
            tx,
            guard,
            snapshots: self.snapshots.clone(),
            _stream_gauge: crate::metrics::StreamGauge::open(),
        };
        tokio::spawn(task.run(from_version, sub));
        Ok(Response::new(ReceiverStream::new(rx)))
    }

    async fn renew(
        &self,
        request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, Status> {
        let auth = self
            .authenticate(
                &request,
                &[ClientKind::Client, ClientKind::Bouncer],
                Call::Renew,
            )
            .await?;
        let kind = match auth.kind {
            ClientKind::Client => "client",
            ClientKind::Bouncer => "bouncer",
        };
        match self.renew_inner(&auth, request.into_inner()).await {
            Ok(resp) => {
                crate::metrics::cert_renewal(kind, "success");
                Ok(Response::new(resp))
            }
            Err(status) => {
                crate::metrics::cert_renewal(
                    kind,
                    match status.code() {
                        tonic::Code::ResourceExhausted => "rate_limited",
                        tonic::Code::InvalidArgument => "invalid",
                        tonic::Code::Unauthenticated => "denied",
                        _ => "internal",
                    },
                );
                Err(status)
            }
        }
    }

    async fn heartbeat(
        &self,
        request: Request<HeartbeatRequest>,
    ) -> Result<Response<HeartbeatResponse>, Status> {
        let auth = self
            .authenticate(
                &request,
                &[ClientKind::Client, ClientKind::Bouncer],
                Call::Heartbeat,
            )
            .await?;
        let now = self.state.now();
        if self.touch_due(&auth, now) {
            self.state
                .store
                .touch_client(&auth.zone_id, &auth.client_id, now)
                .await
                .map_err(internal)?;
        }
        // An invalid enforcer report is dropped and counted; it never fails the heartbeat.
        let hb = request.into_inner();
        crate::enforcer_report::record_heartbeat(
            &self.state,
            &auth.zone_id,
            &auth.client_id,
            hb.report,
            hb.enforcer_unreachable,
        )
        .await;
        Ok(Response::new(HeartbeatResponse {
            server_time_ms: now,
        }))
    }
}

/// A running blocklist subscription.
struct SubscribeTask<S> {
    state: Arc<MasterState<S>>,
    zone_id: String,
    client_id: String,
    kind: ClientKind,
    key_id: [u8; 32],
    /// Version that the client has after the messages sent so far.
    cursor: u64,
    /// Master allowlist that the client received with the last message.
    sent_allowlist: Vec<IpPrefix>,
    truncation_audited: bool,
    tx: mpsc::Sender<Result<SyncMessage, Status>>,
    guard: SessionGuard,
    snapshots: Arc<SnapshotCache>,
    _stream_gauge: crate::metrics::StreamGauge,
}

/// Event of the main loop (the futures of the `select!` are released afterwards).
enum Wake {
    Terminated,
    Shutdown,
    ClientGone,
    Bus(Box<Result<DeltaEvent, BusError>>),
    Control,
    Renew,
    ControlTick,
}

/// End the stream.
struct End;

impl<S: MasterStore> SubscribeTask<S> {
    async fn run(mut self, from_version: u64, mut sub: Box<dyn DeltaStream>) {
        let mut shutdown = self.state.shutdown_watch();
        let mut control_rx = self.state.control_watch();
        let mut renew = tokio::time::interval(self.state.cfg.snapshot_renew_interval);
        let mut control_tick = tokio::time::interval(self.state.cfg.control_interval);
        renew.tick().await;
        control_tick.tick().await;

        let result = self.initial(from_version).await;
        if result.is_ok() {
            loop {
                let wake = tokio::select! {
                    () = self.guard.terminated() => Wake::Terminated,
                    () = async { let _ = shutdown.wait_for(|s| *s).await; } => Wake::Shutdown,
                    () = self.tx.closed() => Wake::ClientGone,
                    r = sub.recv() => Wake::Bus(Box::new(r)),
                    r = control_rx.changed() => if r.is_ok() { Wake::Control } else { Wake::Shutdown },
                    _ = renew.tick() => Wake::Renew,
                    _ = control_tick.tick() => Wake::ControlTick,
                };
                let step = match wake {
                    Wake::Terminated => {
                        let _ = self.tx.try_send(Err(Status::aborted("session terminated")));
                        Err(End)
                    }
                    Wake::Shutdown | Wake::ClientGone => Err(End),
                    Wake::Bus(r) => match *r {
                        Ok(ev) => self.on_event(ev).await,
                        Err(BusError::Lagged(n)) => {
                            tracing::warn!(zone = %self.zone_id, client = %self.client_id, missed = n, "subscriber lagged; resync with snapshot");
                            self.send_snapshot().await
                        }
                        Err(_) => Err(End),
                    },
                    Wake::Control => self.on_control().await,
                    Wake::Renew => self.send_snapshot().await,
                    Wake::ControlTick => match self.still_active().await {
                        true => self.send_control().await,
                        false => {
                            let _ = self.tx.try_send(Err(Status::aborted("session terminated")));
                            Err(End)
                        }
                    },
                };
                if step.is_err() {
                    break;
                }
            }
        }
        tracing::debug!(zone = %self.zone_id, client = %self.client_id, "subscribe stream ended");
    }

    async fn initial(&mut self, from_version: u64) -> Result<(), End> {
        if from_version == 0 {
            self.send_snapshot().await?;
        } else {
            self.send_delta_since(from_version).await?;
        }
        self.send_control().await
    }

    /// Re-check control information. If the master allowlist of the zone has changed,
    /// a new signed snapshot goes out first (same version, new content).
    async fn on_control(&mut self) -> Result<(), End> {
        if self.allowlist_changed() {
            self.send_snapshot().await?;
        }
        self.send_control().await
    }

    fn current_allowlist(&self) -> Vec<IpPrefix> {
        zone_allowlist(&self.state.allow(), &self.zone_id)
    }

    fn allowlist_changed(&self) -> bool {
        self.current_allowlist() != self.sent_allowlist
    }

    async fn still_active(&self) -> bool {
        match self
            .state
            .store
            .get_client(&self.zone_id, &self.client_id)
            .await
        {
            Ok(Some(r)) => r.status == ClientStatus::Active && r.key_id == self.key_id,
            Ok(None) => false,
            // Store error: do not abort the stream.
            Err(_) => true,
        }
    }

    async fn send(&self, msg: sync_message::Message) -> Result<(), End> {
        let item = Ok(SyncMessage { message: Some(msg) });
        match tokio::time::timeout(SEND_TIMEOUT, self.tx.send(item)).await {
            Ok(Ok(())) => Ok(()),
            Ok(Err(_)) => Err(End),
            Err(_) => {
                tracing::warn!(zone = %self.zone_id, client = %self.client_id, "client too slow; stream closed");
                Err(End)
            }
        }
    }

    /// Zone version and allowlist of the snapshot, read without the decision list.
    async fn snapshot_key(&self) -> Result<(u64, Vec<IpPrefix>), End> {
        let _allow_guard = self.state.allowlist_lock.read().await;
        let zone = self
            .state
            .store
            .get_zone(&self.zone_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "snapshot failed");
                End
            })?
            .ok_or(End)?;
        let allowlist = zone_allowlist(&self.state.allow(), &self.zone_id);
        Ok((zone.version, allowlist))
    }

    async fn send_snapshot(&mut self) -> Result<(), End> {
        let slot = self.snapshots.slot(&self.zone_id);
        let mut cached = slot.lock().await;
        let now = self.state.now();
        // Cheap check first: while the zone version and the allowlist are unchanged and the cached
        // snapshot is young, its signed copy goes out again without reading the decisions. A
        // decision that expires in between is not a problem: clients drop expired entries themselves.
        let (key_version, key_allowlist) = self.snapshot_key().await?;
        let cheap = cached
            .as_ref()
            .filter(|c| {
                c.snapshot.version == key_version
                    && c.snapshot.allowlist == key_allowlist
                    && now >= c.built_at_ms
                    && now.saturating_sub(c.built_at_ms) < SNAPSHOT_REUSE_MS
            })
            .map(|c| {
                (
                    c.snapshot.version,
                    c.snapshot.allowlist.clone(),
                    c.omitted,
                    c.signed.clone(),
                )
            });
        let (version, allowlist, omitted, signed) = if let Some(hit) = cheap {
            hit
        } else {
            let (snapshot, omitted) =
                self.state
                    .build_snapshot(&self.zone_id)
                    .await
                    .map_err(|e| {
                        tracing::error!(error = %e, "snapshot failed");
                        End
                    })?;
            let reusable = cached.as_ref().is_some_and(|c| {
                c.snapshot.version == snapshot.version
                    && c.snapshot.decisions == snapshot.decisions
                    && c.snapshot.allowlist == snapshot.allowlist
                    && c.omitted == omitted
                    && now.saturating_sub(c.built_at_ms) < SNAPSHOT_REUSE_MS
                    && now >= c.built_at_ms
            });
            let signed = if let (true, Some(c)) = (reusable, cached.as_ref()) {
                c.signed.clone()
            } else {
                let to_sign = snapshot.clone();
                let signed =
                    sign_blocking(&self.state.identity.signing_key, "snapshot", move |k| {
                        sign_snapshot(k, &to_sign)
                    })
                    .await?;
                *cached = Some(CachedSnapshot {
                    snapshot: snapshot.clone(),
                    omitted,
                    signed: signed.clone(),
                    built_at_ms: now,
                });
                signed
            };
            (snapshot.version, snapshot.allowlist, omitted, signed)
        };
        drop(cached);
        if omitted > 0 {
            crate::metrics::snapshot_truncated(&self.zone_id);
            tracing::error!(zone = %self.zone_id, omitted, "ALARM: snapshot truncated; lowest scores omitted");
            if !self.truncation_audited {
                self.truncation_audited = true;
                self.state
                    .audit(
                        "system",
                        "snapshot.truncated",
                        Some(self.zone_id.clone()),
                        serde_json::json!({ "omitted": omitted, "client_id": self.client_id }),
                    )
                    .await;
            }
        }
        self.send(sync_message::Message::Snapshot(signed)).await?;
        crate::metrics::snapshot_sent(&self.zone_id);
        self.cursor = version;
        self.sent_allowlist = allowlist;
        Ok(())
    }

    /// Delta from `from` to `to`. `allowlist` is the allowlist that belongs to version `to`;
    /// the caller guarantees this (see `on_event` and `send_delta_since`).
    fn delta(
        &self,
        from: u64,
        to: u64,
        ops: Vec<DeltaOp>,
        allowlist: Vec<IpPrefix>,
    ) -> BlocklistDelta {
        let now = self.state.now();
        BlocklistDelta {
            zone_id: self.zone_id.clone(),
            from_version: from,
            to_version: to,
            valid_until_ms: self.state.valid_until(now),
            master_time_ms: now,
            ops,
            allowlist,
        }
    }

    async fn send_delta(&mut self, delta: BlocklistDelta) -> Result<(), End> {
        let to = delta.to_version;
        let allowlist = delta.allowlist.clone();
        let signed = sign_blocking(&self.state.identity.signing_key, "delta", move |k| {
            sign_delta(k, &delta)
        })
        .await?;
        self.send(sync_message::Message::Delta(signed)).await?;
        crate::metrics::delta_sent(&self.zone_id);
        self.cursor = to;
        self.sent_allowlist = allowlist;
        Ok(())
    }

    async fn send_delta_since(&mut self, from: u64) -> Result<(), End> {
        // Read the version (from the log) and the allowlist under the same read lock: an
        // allowlist change never lands in between, so the delta carries its version's list.
        let guard = self.state.allowlist_lock.read().await;
        let result = self
            .state
            .store
            .changes_since(&self.zone_id, from)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "changes_since failed");
                End
            })?;
        let allowlist = zone_allowlist(&self.state.allow(), &self.zone_id);
        drop(guard);
        match result {
            ChangesResult::Changes(c)
                if !c.entries.is_empty()
                    && c.entries.len() <= self.state.cfg.snapshot_max_entries =>
            {
                let ops = c.entries.into_iter().map(op_of).collect();
                let delta = self.delta(from, c.to_version, ops, allowlist);
                self.send_delta(delta).await
            }
            // Nothing new (renew validity), too much, or cursor unusable.
            _ => self.send_snapshot().await,
        }
    }

    async fn on_event(&mut self, ev: DeltaEvent) -> Result<(), End> {
        let v = ev.change.version();
        if v <= self.cursor {
            return Ok(());
        }
        if v == self.cursor + 1 {
            // Without a version gap there was no allowlist change since the cursor, so the
            // delta carries the cursor's allowlist (not the current one, which may belong to
            // a later version).
            let allowlist = self.sent_allowlist.clone();
            let delta = self.delta(self.cursor, v, vec![op_of(ev.change)], allowlist);
            self.send_delta(delta).await
        } else {
            // Gap (e.g. reordered events): catch up from the log.
            let from = self.cursor;
            self.send_delta_since(from).await
        }
    }

    async fn send_control(&mut self) -> Result<(), End> {
        let info = self
            .state
            .build_control(&self.zone_id, self.kind, &self.client_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "building control info failed");
                End
            })?;
        let signed = sign_blocking(&self.state.identity.signing_key, "control", move |k| {
            sign_control(k, &info)
        })
        .await?;
        self.send(sync_message::Message::Control(signed)).await
    }
}

fn op_of(change: Change) -> DeltaOp {
    DeltaOp {
        op: Some(match change {
            Change::Upsert(body) => delta_op::Op::Upsert(body),
            Change::Remove { decision_id, .. } => delta_op::Op::Remove(Remove { decision_id }),
        }),
    }
}

#[cfg(test)]
mod allowlist_cap_tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn under_the_cap_nothing_is_omitted() {
        let (nets, omitted) = cap_allowlist(vec![net("46.2.0.0/16"), net("46.1.0.0/16")], 5);
        assert_eq!(omitted, 0);
        assert_eq!(nets, vec![net("46.1.0.0/16"), net("46.2.0.0/16")]);
    }

    #[test]
    fn over_the_cap_keeps_the_first_sorted_entries() {
        let input: Vec<IpNet> = (0..=MAX_SIGNED_ALLOWLIST_ENTRIES as u32 + 2)
            .rev()
            .map(|i| {
                IpNet::from(std::net::IpAddr::V4(std::net::Ipv4Addr::from(
                    0x2e00_0000 + i,
                )))
            })
            .collect();
        let total = input.len();
        let (nets, omitted) = cap_allowlist(input, MAX_SIGNED_ALLOWLIST_ENTRIES);
        assert_eq!(nets.len(), MAX_SIGNED_ALLOWLIST_ENTRIES);
        assert_eq!(omitted, total - MAX_SIGNED_ALLOWLIST_ENTRIES);
        assert!(nets.windows(2).all(|w| w[0] < w[1]), "sorted and unique");
        assert_eq!(nets[0], net("46.0.0.0/32"));
    }

    #[test]
    fn duplicates_do_not_count_against_the_cap() {
        let input = vec![net("46.1.0.0/16"), net("46.1.0.0/16")];
        let (nets, omitted) = cap_allowlist(input, 1);
        assert_eq!(omitted, 0);
        assert_eq!(nets, vec![net("46.1.0.0/16")]);
    }
}
