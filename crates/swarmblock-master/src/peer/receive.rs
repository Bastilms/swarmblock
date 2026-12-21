//! Empfang von Peer-Nachrichten (TECH_STACK 5.2 "Pruefreihenfolge", teure Pruefungen
//! zuletzt). Je eingehendem `Signed`:
//!
//! 1. **(a) Status:** Peer unbekannt/deaktiviert -> verwerfen. `receive_mode = none`
//!    -> sofort verwerfen, zaehlen (Metrik, gedrosselt Audit), keine weitere Pruefung.
//! 2. **(b) Limits:** Nachrichten-Rate-Limit, Groessenlimit, `Signed.key_id` ==
//!    gepinnter Peer-Schluessel, Struktur (`PeerEnvelope` dekodierbar, Body vorhanden)
//!    und Hop-Limit.
//! 3. **(c) Replay, nur lesend:** Sequenz > zuletzt gesehene, `valid_until` > jetzt,
//!    `valid_from` <= jetzt + Toleranz. Der Replay-Zustand wird hier nicht veraendert.
//! 4. **Pruefkosten-Budget:** Signaturpruefungen je Peer begrenzt; gebucht werden die
//!    Huellensignatur und bei Decisions die Kettensignaturen (Ursprung + je Hop).
//!    Revocation, Dispute und Schluesselverzeichnis kosten je eine weitere Pruefung (die
//!    innere Signatur); ein `AggregateBatch` ist vor der Signaturpruefung auf
//!    `peer.aggregate_max_batch` Eintraege begrenzt.
//! 5. **(d) Signatur:** hybride Signatur (`CTX_PEER_ENVELOPE`) ueber die Payload gegen
//!    den gepinnten Schluessel (Ed25519 zuerst, dann ML-DSA-65). Erst danach wird die
//!    Sequenznummer atomar (Compare-and-set) persistiert.
//! 6. **(e) Zustellung** an das [`PeerInbox`].
//!
//! Entscheidung zur Dekodierung: Die Sequenz/das Fenster stehen in der signierten
//! Payload. Die Payload wird deshalb vor der Signaturpruefung nur *strukturell*
//! dekodiert (Groesse vorher begrenzt, prost-Rekursionslimit); ihre Werte dienen
//! ausschliesslich den billigen Vorpruefungen und werden erst nach gueltiger
//! Signatur wirksam (Persistierung der Sequenz, Zustellung). Eine Nachricht, die die
//! Signatur nicht besteht, aendert den Replay-Zustand nie.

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

/// Inhalt einer Peer-Nachricht.
#[derive(Debug, Clone, PartialEq)]
pub enum PeerBody {
    /// Decision mit Herkunftskette.
    Decision(Decision),
    /// Aggregierte Signale.
    Aggregates(AggregateBatch),
    /// Origin-signierte Ruecknahme einer Decision (`DecisionRevocation`).
    Revocation(Signed),
    /// Vom Community-Master signiertes Schluesselverzeichnis (`KeyDirectory`).
    KeyDirectory(Signed),
    /// Origin-signierter Einspruch eines Sub-Masters gegen eine Community-Decision.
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

/// Eine geprueft (Kanal, Replay, Signatur) empfangene Nachricht.
#[derive(Debug, Clone)]
pub struct InboundMessage {
    /// Absender laut Peer-Tabelle.
    pub peer_id: String,
    /// Rolle des Absenders laut Peer-Tabelle.
    pub role: PeerRole,
    /// Empfangsmodus des Absenders zum Zeitpunkt des Empfangs.
    pub receive_mode: ReceiveMode,
    /// Sequenznummer der Huelle.
    pub sequence: u64,
    /// Empfangszeitpunkt.
    pub received_at: Millis,
    /// Inhalt. Die Origin-/Hop-Pruefung steht noch aus (7b).
    pub body: PeerBody,
}

/// Uebernimmt geprueft empfangene Nachrichten (in 7a nur Ablage in `peer_inbox`;
/// die fachliche Bewertung folgt in 7b).
#[async_trait]
pub trait PeerInbox: Send + Sync {
    /// Nimmt die Nachricht entgegen.
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError>;
}

/// Standard-Inbox: legt die Nachricht als Metadaten (Absender, Art, Hops, Groesse,
/// BLAKE3-Hash) in `peer_inbox` ab; die volle Payload nur auf ausdruecklichen Wunsch
/// ([`StoreInbox::store`]). Je Peer werden hoechstens `max_rows` Zeilen gehalten,
/// die aeltesten werden verdraengt.
pub struct StoreInbox<S> {
    store: Arc<S>,
    max_rows: u64,
}

impl<S> StoreInbox<S> {
    /// Neue Inbox auf dem Store mit dem Standard-Zeilenlimit je Peer.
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

    /// Setzt das Zeilenlimit je Peer.
    #[must_use]
    pub fn with_max_rows(mut self, max_rows: usize) -> Self {
        self.max_rows = u64::try_from(max_rows).unwrap_or(u64::MAX).max(1);
        self
    }
}

impl<S: PeerStore + 'static> StoreInbox<S> {
    /// Legt die Nachricht ab; `keep_payload` nimmt die volle Payload mit auf.
    pub async fn store(&self, msg: InboundMessage, keep_payload: bool) -> Result<(), MasterError> {
        // Revocations und Verzeichnisse werden nicht in der Eingangsablage gefuehrt
        // (Zaehler und Audit der fachlichen Bewertung genuegen).
        let (kind, origin_claimed, hops, payload) = match &msg.body {
            PeerBody::Revocation(_) | PeerBody::KeyDirectory(_) | PeerBody::Dispute(_) => {
                return Ok(())
            }
            PeerBody::Decision(d) => {
                // Ungepruefte Behauptung; die Pruefung (verify_chain) macht 7b.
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

/// Zustand einer laufenden Empfangs-Session.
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
    /// Zustand fuer eine neue Session: gepinnter Schluessel, zuletzt gesehene
    /// Sequenz (aus der Datenbank) und Limits des Peers.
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

/// Ergebnis der Verarbeitung einer Nachricht.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    /// Geprueft und zugestellt.
    Accepted,
    /// Verworfen (Grund wie in den Metriken).
    Dropped(&'static str),
}

/// Verarbeitet eine eingehende Nachricht in der Reihenfolge von 5.2.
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
    // (a) Status und Empfangsmodus.
    let peer = hub.registry.get(&st.peer_id).ok_or("peer_removed")?;
    if !peer.enabled {
        return Err("peer_disabled");
    }
    if peer.receive_mode == ReceiveMode::Off {
        return Err("receive_mode_none");
    }
    // (b) Rate-Limit, Groesse, Schluessel, Struktur, Hop-Limit.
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
    // Aufwand der Signaturpruefungen: Huelle (1) und bei Decisions Ursprung (1) plus
    // je Hop eine Kettensignatur; bei Revocation/Verzeichnis die innere Signatur.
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
    // (c) Replay, nur lesend.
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
    // Pruefkosten-Budget (Huellen- und Kettensignaturen), dann (d) Signatur.
    let cost = NonZeroU32::new(verify_cost).unwrap_or(NonZeroU32::MIN);
    if !matches!(st.verify_limiter.check_n(cost), Ok(Ok(()))) {
        return Err("verify_budget");
    }
    let sig = HybridSignature::from_bytes(&signed.signature).map_err(|_| "bad_signature")?;
    st.pinned
        .verify(CTX_PEER_ENVELOPE, &signed.payload, &sig)
        .map_err(|_| "bad_signature")?;
    // Erst nach gueltiger Signatur: Sequenz atomar persistieren.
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
    // (e) Zustellung.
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
