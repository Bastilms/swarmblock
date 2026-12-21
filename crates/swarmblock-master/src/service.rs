//! `ClientService` auf dem Strict-Listener (TECH_STACK 1.3, 5.2, 5.5).
//!
//! Identitaet (Zone, Client-/Bouncer-ID) stammt ausschliesslich aus
//! [`PeerInfo`]; Request-Felder bestimmen sie nie. Nach aussen gibt es nur
//! generische Fehler, Details stehen im Log.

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

/// Zeitlimit fuer das Zustellen einer Nachricht an einen langsamen Client.
const SEND_TIMEOUT: Duration = Duration::from_secs(30);
/// Puffer je Stream.
const STREAM_BUFFER: usize = 16;

/// Hoechstens alle so viele Millisekunden schreibt ein Heartbeat `last_seen` in die DB.
const TOUCH_INTERVAL_MS: i64 = 30_000;
/// Ab dieser Zahl gemerkter Heartbeat-Zeitpunkte werden abgelaufene entfernt.
const TOUCH_CLEANUP_THRESHOLD: usize = 10_000;
/// `Renew`-Versuche pro Minute und Client (Schutz vor teuren Proof-Pruefungen; der
/// Mindestabstand erfolgreicher Erneuerungen ist `cert_renew_min_interval`).
const RENEW_ATTEMPTS_PER_MINUTE: u32 = 6;
/// Burst der `Renew`-Versuche pro Client.
const RENEW_ATTEMPTS_BURST: u32 = 3;
/// Hoechstalter eines wiederverwendeten, signierten Snapshots.
const SNAPSHOT_REUSE_MS: i64 = 30_000;

type Keyed = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

fn keyed(per_minute: u32, burst: u32) -> Keyed {
    let rate = NonZeroU32::new(per_minute).unwrap_or(NonZeroU32::MIN);
    let burst = NonZeroU32::new(burst).unwrap_or(NonZeroU32::MIN);
    RateLimiter::keyed(Quota::per_minute(rate).allow_burst(burst))
}

/// Zuletzt gebauter und signierter Snapshot einer Zone.
struct CachedSnapshot {
    snapshot: BlocklistSnapshot,
    omitted: usize,
    signed: Signed,
    built_at_ms: i64,
}

/// Mindestabstand zwischen zwei Alarmen wegen einer zu grossen Allowlist je Scope.
const ALLOWLIST_ALARM_INTERVAL: Duration = Duration::from_secs(300);

/// Zeitpunkt des letzten Alarms je Scope (gedrosselt).
static ALLOWLIST_ALARMS: Mutex<Option<HashMap<String, std::time::Instant>>> = Mutex::new(None);

/// Alarm: Die Allowlist eines Scopes ueberschreitet [`MAX_SIGNED_ALLOWLIST_ENTRIES`].
/// Empfaenger lehnen Snapshots mit mehr Eintraegen ab, deshalb wird nur ein gekuerzter
/// Stand verteilt. Je Scope hoechstens ein Alarm pro [`ALLOWLIST_ALARM_INTERVAL`].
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

/// Sortiert und dedupliziert die Netze und begrenzt sie auf `max` Eintraege (die ersten
/// in sortierter Reihenfolge). Liefert die Netze und die Zahl der weggelassenen Eintraege.
pub(crate) fn cap_allowlist(mut nets: Vec<IpNet>, max: usize) -> (Vec<IpNet>, usize) {
    nets.sort();
    nets.dedup();
    let omitted = nets.len().saturating_sub(max);
    nets.truncate(max);
    (nets, omitted)
}

/// Master-Allowlist einer Zone für die Verteilung an Clients und Bouncer: globale
/// plus zonale Netze, ohne die eingebauten Schutznetze (die hat jeder Empfänger selbst).
/// Begrenzt auf [`MAX_SIGNED_ALLOWLIST_ENTRIES`], sonst lehnen Empfänger jeden Snapshot ab.
pub(crate) fn zone_allowlist(allow: &Allowlists, zone_id: &str) -> Vec<IpPrefix> {
    let mut nets = allow.global_nets();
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

/// Letzter signierter Snapshot je Zone: gleichzeitige Subscribes derselben Version
/// signieren nicht erneut. Wiederverwendet wird nur bei identischem Inhalt (Version,
/// Decisions, Allowlist) und jungem Alter; die Zone-Sperre serialisiert Bau und Signatur.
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

/// Implementierung des `ClientService`.
pub struct ClientServiceImpl<S> {
    state: Arc<MasterState<S>>,
    subscribe_limiter: Keyed,
    heartbeat_limiter: Keyed,
    renew_limiter: Keyed,
    /// Zeitpunkt des letzten `touch_client` je Client.
    touched: Mutex<HashMap<String, i64>>,
    snapshots: Arc<SnapshotCache>,
}

impl<S> ClientServiceImpl<S> {
    /// Neuer Dienst auf dem gemeinsamen Zustand.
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

/// Signiert in `spawn_blocking` (hybride Signatur ist rechenintensiv).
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

/// Art des Aufrufs (bestimmt Rate-Limit und Session-Registrierung).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Call {
    Push,
    Subscribe,
    Heartbeat,
    Renew,
}

/// Authentifizierter Teilnehmer eines Aufrufs.
struct Authed {
    zone_id: String,
    client_id: String,
    kind: ClientKind,
    record: ClientRecord,
    peer: PeerInfo,
    /// Session-Registrierung (Push, Subscribe); wird vor der Statuspruefung angelegt.
    guard: Option<SessionGuard>,
}

impl<S: MasterStore> ClientServiceImpl<S> {
    /// Stufe (a): Identitaet aus dem Kanal, Status aus dem Store.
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
        // Der Resolver hat den Status beim Verbindungsaufbau geprueft; Verbindungen
        // leben laenger als ein Status, daher je Aufruf erneut. Die Session ist vorher
        // registriert: Wird der Client danach gesperrt/entfernt, beendet `terminate`
        // diese Session, und wurde er davor gesperrt, sieht die Pruefung es.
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
        let changed = self.state.note_client_ip(&zone_id, &client_id, addr);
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

    /// Hoechstens alle [`TOUCH_INTERVAL_MS`] je Client in die DB schreiben; merkt den
    /// Zeitpunkt vor dem Schreiben (ein Fehler wird beim naechsten Intervall wiederholt).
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

    /// Zertifikatserneuerung. Identitaet (Zone, ID, Art) und hybrider Schluessel
    /// stammen aus dem Kanal und dem Store; vom CSR wird nur der oeffentliche
    /// Ed25519-Schluessel uebernommen. Das alte Zertifikat bleibt als vorherige
    /// Seriennummer gueltig (hoechstens `prev_cert_grace`, bis zur ersten Verbindung
    /// mit dem neuen Zertifikat).
    ///
    /// Reihenfolge (fail-closed): Audit `client.cert_renew_intended`, dann Update des
    /// Zertifikats, dann Ergebnis-Audit `client.cert_renewed` (nicht fatal). Das
    /// Mindestintervall gilt nur fuer eine Erneuerung mit dem **aktuellen**
    /// Zertifikat: Wer das vorherige Zertifikat vorlegt, hat das neue nie benutzt (die
    /// Antwort ging offenbar verloren) und darf sofort erneut erneuern; das vorherige
    /// Zertifikat ist danach ersetzt, sodass dies je Erneuerung hoechstens einmal geht.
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

        // Das vorgelegte Zertifikat muss das aktuelle oder (Uebergang) das vorherige sein
        // und darf nicht widerrufen sein (die Verbindung kann aelter als der Widerruf sein).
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
        // Mit dem vorherigen Zertifikat zaehlt auch ein Widerruf der aktuellen Seriennummer.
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
        // Rate-Limit nur bei Erneuerung mit dem aktuellen Zertifikat (siehe oben).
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

        // Proof: hybride Signatur des registrierten Schluessels ueber BLAKE3(csr)||exporter.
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
        // Absicht zuerst und fail-closed: ohne Audit-Eintrag wird nichts ausgestellt.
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
        // Ergebnis-Audit: das Update ist committed, ein Fehler hier darf die Antwort
        // nicht mehr verhindern.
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

        // (b) Rate-Limit und Groessenlimit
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

        // (c) Replay, nur lesend. Die Batch-ID steht im Payload; er wird dafuer
        // nur dekodiert, nicht ausgewertet (Auswertung erst nach der Signatur).
        let batch = SignalBatch::decode(signed.payload.as_slice()).map_err(|_| {
            crate::metrics::batch_rejected(&auth.zone_id, "malformed");
            Status::invalid_argument("invalid batch")
        })?;
        if batch.batch_id.len() != 16 {
            crate::metrics::batch_rejected(&auth.zone_id, "malformed");
            return Err(Status::invalid_argument("invalid batch"));
        }
        // Anzahl vor Replay-Zugriff, Pruefkosten-Budget und Signatur.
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

        // (d) Schluessel und hybride Signatur, begrenzt durch das Pruefkosten-Budget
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
        // Erst jetzt wird der Replay-Zustand veraendert.
        if !st
            .store
            .record_batch(&auth.client_id, &batch.batch_id, st.now())
            .await
            .map_err(internal)?
        {
            crate::metrics::batch_rejected(&auth.zone_id, "replay");
            return Err(Status::already_exists("batch already seen"));
        }

        // (e) fachliche Verarbeitung
        // Scheitert die Verarbeitung intern (z. B. DB-Fehler), wird die Batch-ID wieder
        // vergessen: Der Client wiederholt den Batch und bekommt kein `AlreadyExists` fuer
        // Signale, die nie verarbeitet wurden. Teilweise verarbeitete Batches sind
        // unschaedlich: Signale werden nach `signal_id` dedupliziert (siehe
        // `process_batch`), die Wiederholung zaehlt bereits erfasste Signale nicht doppelt.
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
        // Zuerst abonnieren, dann lesen: so geht zwischen Lesen und Live-Strom nichts verloren.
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
        Ok(Response::new(HeartbeatResponse {
            server_time_ms: now,
        }))
    }
}

/// Eine laufende Blocklisten-Subscription.
struct SubscribeTask<S> {
    state: Arc<MasterState<S>>,
    zone_id: String,
    client_id: String,
    kind: ClientKind,
    key_id: [u8; 32],
    /// Version, die der Client nach den bisher gesendeten Nachrichten hat.
    cursor: u64,
    /// Master-Allowlist, die der Client mit der letzten Nachricht erhalten hat.
    sent_allowlist: Vec<IpPrefix>,
    truncation_audited: bool,
    tx: mpsc::Sender<Result<SyncMessage, Status>>,
    guard: SessionGuard,
    snapshots: Arc<SnapshotCache>,
    _stream_gauge: crate::metrics::StreamGauge,
}

/// Ereignis der Hauptschleife (die Futures der `select!` sind danach freigegeben).
enum Wake {
    Terminated,
    Shutdown,
    ClientGone,
    Bus(Box<Result<DeltaEvent, BusError>>),
    Control,
    Renew,
    ControlTick,
}

/// Stream beenden.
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

    /// Steuerinformation neu prüfen. Hat sich die Master-Allowlist der Zone geändert,
    /// geht vorher ein neuer signierter Snapshot hinaus (gleiche Version, neuer Inhalt).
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
            // Store-Fehler: Stream nicht abbrechen.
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

    async fn send_snapshot(&mut self) -> Result<(), End> {
        let slot = self.snapshots.slot(&self.zone_id);
        let mut cached = slot.lock().await;
        let (snapshot, omitted) = self
            .state
            .build_snapshot(&self.zone_id)
            .await
            .map_err(|e| {
                tracing::error!(error = %e, "snapshot failed");
                End
            })?;
        let now = self.state.now();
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
            let signed = sign_blocking(&self.state.identity.signing_key, "snapshot", move |k| {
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
        let version = snapshot.version;
        let allowlist = snapshot.allowlist;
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
            // Nichts Neues (Gueltigkeit erneuern), zu viel oder Cursor unbrauchbar.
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
            // Luecke (z. B. umsortierte Ereignisse): aus dem Log nachholen.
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
