//! Signierte Blockliste und Dry-Run-Steuerinformation (TECH_STACK.md
//! Abschnitt 3 "Signatur der Blockliste", 2.2, 5.5, 6.2).
//!
//! * Master-Seite: [`sign_snapshot`], [`sign_delta`], [`sign_control`].
//! * Empfänger: [`BlocklistReceiver`] (Snapshots/Deltas) und
//!   [`ControlReceiver`] (Dry-Run-Steuerinformation).
//! * [`BlocklistReceiver::desired_blocks`] berechnet die effektive
//!   Sperrmenge (Allow-Vorrang, Never-Block/Allowlist ausschneiden).
//! * Die Master-Allowlist der Zone (global + zonal, ohne eingebaute
//!   Schutznetze) ist Teil der signierten Snapshots und Deltas; der Empfänger
//!   schneidet sie zusätzlich zu seinen lokalen Listen aus
//!   ([`BlocklistReceiver::master_allowlist`],
//!   [`BlocklistReceiver::protected_with_allowlist`]).
//!
//! # Entscheidungen
//!
//! * **Prüfreihenfolge** (alle Empfänger): `key_id` == Key-ID des *gepinnten*
//!   Schlüssels (ein mitgelieferter Schlüssel wird nie benutzt) →
//!   Größenlimit → hybride Signatur mit dem Kontext der Nachrichtenart →
//!   erst dann Dekodierung → Zone → Version → `valid_until` → Inhalt.
//! * **Ungültige Einträge** in einem gültig signierten Snapshot/Delta werden
//!   *einzeln* verworfen und gezählt ([`ReceiverStats::discarded_entries`]);
//!   die übrige Liste bleibt nutzbar. Begründung: die Signatur belegt, dass
//!   der Master die Liste so ausgegeben hat; ein einzelner fehlerhafter
//!   Eintrag (z. B. zu breites Präfix) darf nicht die gesamte Durchsetzung
//!   lahmlegen. Der fehlerhafte Eintrag selbst wird nie durchgesetzt.
//!   Einträge mit fremder `zone_id` zählen ebenfalls als ungültig.
//! * **Fehler** lassen den Zustand unverändert (Änderungen werden auf einer
//!   Kopie berechnet und erst am Ende übernommen).
//! * **Ablauf**: Der letzte gültige Stand bleibt gespeichert, wird aber ab
//!   seinem eigenen `valid_until` nicht mehr geliefert
//!   ([`BlocklistReceiver::status`] = [`ListStatus::Expired`],
//!   [`BlocklistReceiver::current_entries`] leer).
//! * **Verdrängung** bei `max_entries`: zuerst abgelaufene Einträge, dann
//!   Nicht-Allow-Einträge vor Allow-Einträgen (ein verdrängtes Allow würde
//!   einen Block wieder scharf schalten), dann niedrigster Score, dann
//!   kürzeste Rest-TTL.
//! * **`max_parts`** in [`BlocklistReceiver::desired_blocks`] ist ein
//!   Gesamtbudget für alle durch Ausschneiden entstehenden Teilpräfixe; wird
//!   es überschritten, wird der betreffende Eintrag mit Report abgelehnt
//!   (nie teilweise gesperrt).
//! * Zeiten sind Unix-Millisekunden (`i64`), wie im Proto.

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Instant;

use ipnet::IpNet;
use prost::Message;
use swarmblock_proto::v1::{
    delta_op, target_dry_run, Action, BlocklistDelta, BlocklistSnapshot, ControlInfo, DecisionBody,
    DecisionSource, DryRunSetting, IpPrefix, OverrideClass, Signed,
};
use thiserror::Error;

use crate::crypto::{
    CryptoError, HybridKeyPair, HybridPublicKey, HybridSignature, KeyId, CTX_BLOCKLIST_DELTA,
    CTX_BLOCKLIST_SNAPSHOT, CTX_CONTROL_INFO,
};
use crate::net::{check_prefix, normalize_net, NetError, PrefixClass, PrefixLimits, ProtectedSet};

/// Standard-Größenlimit für den Payload (16 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Obergrenze für die Master-Allowlist im signierten Payload: globale und
/// zonale Liste mit je höchstens 1.000 Einträgen (Master-Grenze
/// `allowlist::MAX_ALLOWLIST_ENTRIES`).
pub const MAX_SIGNED_ALLOWLIST_ENTRIES: usize = 2_000;

/// Fehler bei Prüfung und Anwendung signierter Listen.
#[derive(Debug, Error)]
pub enum BlocklistError {
    /// `key_id` passt nicht zum gepinnten Master-Schlüssel.
    #[error("key_id does not match the pinned master key")]
    KeyIdMismatch,
    /// Payload überschreitet das Größenlimit.
    #[error("payload of {len} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge {
        /// Tatsächliche Größe.
        len: usize,
        /// Erlaubte Größe.
        max: usize,
    },
    /// Signatur ungültig oder nicht parsbar.
    #[error("signature verification failed: {0}")]
    Signature(#[source] CryptoError),
    /// Signieren fehlgeschlagen.
    #[error("signing failed: {0}")]
    Signing(#[source] CryptoError),
    /// Payload nicht dekodierbar.
    #[error("payload decoding failed: {0}")]
    Decode(#[from] prost::DecodeError),
    /// Fremde Zone.
    #[error("zone mismatch: expected {expected:?}, got {got:?}")]
    ZoneMismatch {
        /// Erwartete Zone.
        expected: String,
        /// Gelieferte Zone.
        got: String,
    },
    /// Version älter als die zuletzt akzeptierte (Rollback-Schutz).
    #[error("rollback: version {got} is older than last accepted {last}")]
    Rollback {
        /// Gelieferte Version.
        got: u64,
        /// Zuletzt akzeptierte Version.
        last: u64,
    },
    /// `valid_until` ist abgelaufen.
    #[error("valid_until {valid_until_ms} is not after now {now_ms}")]
    Expired {
        /// Gelieferter Ablaufzeitpunkt.
        valid_until_ms: i64,
        /// Aktuelle Zeit.
        now_ms: i64,
    },
    /// Delta passt nicht auf den aktuellen Stand: Snapshot nötig.
    #[error(
        "delta does not apply (current version {current:?}, delta from {from}): snapshot needed"
    )]
    NeedSnapshot {
        /// Aktuelle Version, falls vorhanden.
        current: Option<u64>,
        /// `from_version` des Deltas.
        from: u64,
    },
    /// `to_version` nicht größer als `from_version`.
    #[error("delta to_version {to} is not greater than from_version {from}")]
    InvalidDeltaVersions {
        /// `from_version`.
        from: u64,
        /// `to_version`.
        to: u64,
    },
    /// Master-Allowlist überschreitet [`MAX_SIGNED_ALLOWLIST_ENTRIES`].
    #[error("allowlist of {len} entries exceeds limit of {max}")]
    AllowlistTooLarge {
        /// Tatsächliche Anzahl.
        len: usize,
        /// Erlaubte Anzahl.
        max: usize,
    },
    /// Ein Eintrag der Master-Allowlist ist ungültig (Länge, Präfix /0).
    #[error("invalid allowlist entry: {0}")]
    AllowlistMalformed(String),
}

/// Fehler bei Konvertierung/Validierung einzelner Einträge.
#[derive(Debug, Error, PartialEq)]
pub enum DecisionError {
    /// Adresse hat nicht 4 oder 16 Byte.
    #[error("address must be 4 or 16 bytes, got {0}")]
    BadAddressLength(usize),
    /// Präfixlänge außerhalb des Bereichs.
    #[error("prefix length {0} out of range")]
    BadPrefixLength(u32),
    /// Präfix verletzt die Grenzen.
    #[error("prefix rejected: {0}")]
    Prefix(#[from] NetError),
    /// `decision_id` nicht 16 Byte.
    #[error("decision_id must be 16 bytes, got {0}")]
    BadDecisionId(usize),
    /// Ziel fehlt.
    #[error("target missing")]
    MissingTarget,
    /// Unbekannte oder unspezifizierte Action.
    #[error("unknown action {0}")]
    BadAction(i32),
    /// Unbekannte Quelle.
    #[error("unknown source {0}")]
    BadSource(i32),
    /// Unbekannte Override-Klasse.
    #[error("unknown override class {0}")]
    BadOverrideClass(i32),
    /// Score oder Confidence nicht endlich.
    #[error("score/confidence must be finite")]
    NonFinite,
    /// `strike` > 255.
    #[error("strike {0} exceeds 255")]
    BadStrike(u32),
    /// `expires_at` nicht nach `created_at`.
    #[error("expires_at must be after created_at")]
    BadLifetime,
    /// Breites Präfix ohne `ADMIN_WIDE`.
    #[error("wide prefix requires override_class ADMIN_WIDE")]
    WideWithoutAdminWide,
    /// `ADMIN_WIDE` ohne `source == MANUAL`.
    #[error("ADMIN_WIDE requires source MANUAL")]
    AdminWideNotManual,
    /// `ADMIN_WIDE` ohne `audit_id`.
    #[error("ADMIN_WIDE requires a non-empty audit_id")]
    AdminWideNoAudit,
    /// `ADMIN_WIDE` mit `shareable == true`.
    #[error("ADMIN_WIDE must not be shareable")]
    AdminWideShareable,
    /// TTL über dem Deckel für `ADMIN_WIDE`.
    #[error("ADMIN_WIDE TTL {ttl_ms} ms exceeds cap {cap_ms} ms")]
    AdminWideTtl {
        /// Tatsächliche TTL.
        ttl_ms: i64,
        /// Deckel.
        cap_ms: i64,
    },
    /// Eintrag gehört zu einer anderen Zone.
    #[error("decision belongs to another zone")]
    ZoneMismatch,
}

/// Grenzen für die Validierung von Decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionLimits {
    /// Präfixgrenzen.
    pub prefix: PrefixLimits,
    /// Maximale TTL (ms) für `ADMIN_WIDE`-Einträge.
    pub admin_wide_max_ttl_ms: i64,
}

impl Default for DecisionLimits {
    fn default() -> Self {
        Self {
            prefix: PrefixLimits::default(),
            admin_wide_max_ttl_ms: 7 * 24 * 3600 * 1000,
        }
    }
}

/// Validierte Decision.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidDecision {
    /// UUIDv7 (16 Byte).
    pub decision_id: Vec<u8>,
    /// Version der Decision.
    pub version: u64,
    /// Normalisiertes Ziel.
    pub net: IpNet,
    /// Aktion.
    pub action: Action,
    /// Quelle.
    pub source: DecisionSource,
    /// Score.
    pub score: f32,
    /// Confidence.
    pub confidence: f32,
    /// Erzeugungszeit (ms).
    pub created_at_ms: i64,
    /// Ablaufzeit (ms).
    pub expires_at_ms: i64,
    /// Backoff-Stufe.
    pub strike: u8,
    /// Breite des Ziels.
    pub class: PrefixClass,
    /// `override_class == ADMIN_WIDE`.
    pub admin_wide: bool,
    /// Audit-Verweis.
    pub audit_id: String,
}

/// `IpPrefix` → `IpNet` (Längen geprüft, normalisiert).
pub fn ip_prefix_to_net(p: &IpPrefix) -> Result<IpNet, DecisionError> {
    let ip = match p.addr.len() {
        4 => {
            let mut b = [0u8; 4];
            b.copy_from_slice(&p.addr);
            IpAddr::from(b)
        }
        16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(&p.addr);
            IpAddr::from(b)
        }
        n => return Err(DecisionError::BadAddressLength(n)),
    };
    let len =
        u8::try_from(p.prefix_len).map_err(|_| DecisionError::BadPrefixLength(p.prefix_len))?;
    let net = IpNet::new(ip, len).map_err(|_| DecisionError::BadPrefixLength(p.prefix_len))?;
    Ok(normalize_net(net))
}

/// `IpNet` → `IpPrefix` (normalisiert).
#[must_use]
pub fn net_to_ip_prefix(net: &IpNet) -> IpPrefix {
    let net = normalize_net(*net);
    let addr = match net.addr() {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    };
    IpPrefix {
        addr,
        prefix_len: u32::from(net.prefix_len()),
    }
}

/// Validiert eine Decision (Details siehe Moduldokumentation und TECH_STACK 6.2).
pub fn validate_decision(
    body: &DecisionBody,
    limits: &DecisionLimits,
) -> Result<ValidDecision, DecisionError> {
    if body.decision_id.len() != 16 {
        return Err(DecisionError::BadDecisionId(body.decision_id.len()));
    }
    let action =
        Action::try_from(body.action).map_err(|_| DecisionError::BadAction(body.action))?;
    if action == Action::Unspecified {
        return Err(DecisionError::BadAction(body.action));
    }
    let source =
        DecisionSource::try_from(body.source).map_err(|_| DecisionError::BadSource(body.source))?;
    if source == DecisionSource::Unspecified {
        return Err(DecisionError::BadSource(body.source));
    }
    let override_class = OverrideClass::try_from(body.override_class)
        .map_err(|_| DecisionError::BadOverrideClass(body.override_class))?;
    if !body.score.is_finite() || !body.confidence.is_finite() {
        return Err(DecisionError::NonFinite);
    }
    let strike = u8::try_from(body.strike).map_err(|_| DecisionError::BadStrike(body.strike))?;
    if body.expires_at_ms <= body.created_at_ms {
        return Err(DecisionError::BadLifetime);
    }
    let target = body.target.as_ref().ok_or(DecisionError::MissingTarget)?;
    let net = ip_prefix_to_net(target)?;
    let admin_wide = override_class == OverrideClass::AdminWide;
    let class = check_prefix(&net, &limits.prefix, admin_wide)?;
    if class == PrefixClass::Wide && !admin_wide {
        return Err(DecisionError::WideWithoutAdminWide);
    }
    if admin_wide {
        if source != DecisionSource::Manual {
            return Err(DecisionError::AdminWideNotManual);
        }
        if body.audit_id.is_empty() {
            return Err(DecisionError::AdminWideNoAudit);
        }
        if body.shareable {
            return Err(DecisionError::AdminWideShareable);
        }
        let ttl_ms = body.expires_at_ms.saturating_sub(body.created_at_ms);
        if ttl_ms > limits.admin_wide_max_ttl_ms {
            return Err(DecisionError::AdminWideTtl {
                ttl_ms,
                cap_ms: limits.admin_wide_max_ttl_ms,
            });
        }
    }
    Ok(ValidDecision {
        decision_id: body.decision_id.clone(),
        version: body.version,
        net,
        action,
        source,
        score: body.score,
        confidence: body.confidence,
        created_at_ms: body.created_at_ms,
        expires_at_ms: body.expires_at_ms,
        strike,
        class,
        admin_wide,
        audit_id: body.audit_id.clone(),
    })
}

// ---------------------------------------------------------------------
// Signieren (Master-Seite)
// ---------------------------------------------------------------------

fn sign_payload(
    key: &HybridKeyPair,
    ctx: &[u8],
    payload: Vec<u8>,
) -> Result<Signed, BlocklistError> {
    let sig = key.sign(ctx, &payload).map_err(BlocklistError::Signing)?;
    Ok(Signed {
        payload,
        key_id: key.key_id().as_bytes().to_vec(),
        signature: sig.to_bytes(),
    })
}

/// Signiert einen Snapshot (Kontext `CTX_BLOCKLIST_SNAPSHOT`).
pub fn sign_snapshot(key: &HybridKeyPair, s: &BlocklistSnapshot) -> Result<Signed, BlocklistError> {
    sign_payload(key, CTX_BLOCKLIST_SNAPSHOT, s.encode_to_vec())
}

/// Signiert ein Delta (Kontext `CTX_BLOCKLIST_DELTA`).
pub fn sign_delta(key: &HybridKeyPair, d: &BlocklistDelta) -> Result<Signed, BlocklistError> {
    sign_payload(key, CTX_BLOCKLIST_DELTA, d.encode_to_vec())
}

/// Signiert eine Steuerinformation (Kontext `CTX_CONTROL_INFO`).
pub fn sign_control(key: &HybridKeyPair, c: &ControlInfo) -> Result<Signed, BlocklistError> {
    sign_payload(key, CTX_CONTROL_INFO, c.encode_to_vec())
}

/// Gemeinsame Prüfung: key_id, Größe, Signatur (vor der Dekodierung).
fn verify_signed(
    signed: &Signed,
    pinned: &HybridPublicKey,
    ctx: &[u8],
    max_payload_bytes: usize,
) -> Result<(), BlocklistError> {
    let expected = KeyId::from_public_key(pinned);
    if signed.key_id.as_slice() != expected.as_bytes().as_slice() {
        return Err(BlocklistError::KeyIdMismatch);
    }
    if signed.payload.len() > max_payload_bytes {
        return Err(BlocklistError::PayloadTooLarge {
            len: signed.payload.len(),
            max: max_payload_bytes,
        });
    }
    let sig = HybridSignature::from_bytes(&signed.signature).map_err(BlocklistError::Signature)?;
    pinned
        .verify(ctx, &signed.payload, &sig)
        .map_err(BlocklistError::Signature)
}

// ---------------------------------------------------------------------
// Blocklisten-Empfänger
// ---------------------------------------------------------------------

/// Zähler des Empfängers (kumulativ, nur bei erfolgreichen Anwendungen).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiverStats {
    /// Einzeln verworfene ungültige Einträge.
    pub discarded_entries: u64,
    /// Wegen `max_entries` verdrängte Einträge.
    pub evicted_entries: u64,
}

/// Zustand der Liste relativ zur Zeit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListStatus {
    /// Noch nie ein gültiger Stand empfangen.
    Empty,
    /// Gültig.
    Valid,
    /// `valid_until` des letzten gültigen Standes ist abgelaufen.
    Expired,
}

#[derive(Debug, Clone)]
struct ListState {
    version: u64,
    valid_until_ms: i64,
    entries: BTreeMap<Vec<u8>, ValidDecision>,
}

/// Empfängerzustand.
#[derive(Debug, Clone, Default)]
pub struct ReceiverState {
    last_accepted_version: u64,
    current: Option<ListState>,
    stats: ReceiverStats,
    /// Master-Allowlist des zuletzt akzeptierten Standes.
    allowlist: Vec<IpNet>,
}

/// Grund der Ablehnung eines Eintrags in [`DesiredSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Ausschneiden würde das Teilpräfix-Budget überschreiten.
    TooManyParts,
}

/// Ein Eintrag wurde um geschützte/erlaubte Adressen beschnitten.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutReport {
    /// Betroffene Decision.
    pub decision_id: Vec<u8>,
    /// Ursprüngliches Ziel.
    pub original: IpNet,
    /// Anzahl entstandener Teilpräfixe (0 = vollständig geschützt).
    pub parts: usize,
}

/// Ein Eintrag wurde nicht durchgesetzt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectReport {
    /// Betroffene Decision.
    pub decision_id: Vec<u8>,
    /// Ziel.
    pub target: IpNet,
    /// Grund.
    pub reason: RejectReason,
}

/// Effektive Sperrmenge.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesiredSet {
    /// `(Netz, expires_at_ms, decision_id)`.
    pub blocks: Vec<(IpNet, i64, Vec<u8>)>,
    /// Beschnittene Einträge.
    pub cut: Vec<CutReport>,
    /// Abgelehnte Einträge.
    pub rejected: Vec<RejectReport>,
}

/// Prüft und hält die signierte Blockliste einer Zone.
#[derive(Debug, Clone)]
pub struct BlocklistReceiver {
    /// Gepinnter hybrider Master-Schlüssel.
    pub pinned_master_key: HybridPublicKey,
    /// Eigene Zone.
    pub zone_id: String,
    /// Validierungsgrenzen.
    pub limits: DecisionLimits,
    /// Maximale Zahl gehaltener Einträge.
    pub max_entries: usize,
    /// Größenlimit für den signierten Payload.
    pub max_payload_bytes: usize,
    /// Zustand.
    pub state: ReceiverState,
}

/// Prüft die Master-Allowlist aus einem signierten Payload (Länge, Präfixe).
fn parse_allowlist(entries: &[IpPrefix]) -> Result<Vec<IpNet>, BlocklistError> {
    if entries.len() > MAX_SIGNED_ALLOWLIST_ENTRIES {
        return Err(BlocklistError::AllowlistTooLarge {
            len: entries.len(),
            max: MAX_SIGNED_ALLOWLIST_ENTRIES,
        });
    }
    entries
        .iter()
        .map(|p| {
            let net = ip_prefix_to_net(p)
                .map_err(|e| BlocklistError::AllowlistMalformed(e.to_string()))?;
            if net.prefix_len() == 0 {
                return Err(BlocklistError::AllowlistMalformed(format!(
                    "{net} would allow everything"
                )));
            }
            Ok(net)
        })
        .collect()
}

fn evict_to_limit(
    entries: &mut BTreeMap<Vec<u8>, ValidDecision>,
    max_entries: usize,
    now_ms: i64,
) -> u64 {
    if entries.len() <= max_entries {
        return 0;
    }
    let before = entries.len();
    entries.retain(|_, d| d.expires_at_ms > now_ms);
    if entries.len() > max_entries {
        let excess = entries.len() - max_entries;
        let mut order: Vec<&ValidDecision> = entries.values().collect();
        order.sort_by(|a, b| {
            (a.action == Action::Allow)
                .cmp(&(b.action == Action::Allow))
                .then(a.score.total_cmp(&b.score))
                .then(a.expires_at_ms.cmp(&b.expires_at_ms))
                .then_with(|| a.decision_id.cmp(&b.decision_id))
        });
        let victims: Vec<Vec<u8>> = order
            .into_iter()
            .take(excess)
            .map(|d| d.decision_id.clone())
            .collect();
        for id in victims {
            entries.remove(&id);
        }
    }
    (before - entries.len()) as u64
}

impl BlocklistReceiver {
    /// Neuer Empfänger ohne Zustand.
    #[must_use]
    pub fn new(
        pinned_master_key: HybridPublicKey,
        zone_id: impl Into<String>,
        limits: DecisionLimits,
        max_entries: usize,
    ) -> Self {
        Self {
            pinned_master_key,
            zone_id: zone_id.into(),
            limits,
            max_entries,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            state: ReceiverState::default(),
        }
    }

    /// Zähler.
    #[must_use]
    pub fn stats(&self) -> ReceiverStats {
        self.state.stats
    }

    /// Zuletzt akzeptierte Version (Rollback-Schutz).
    #[must_use]
    pub fn last_accepted_version(&self) -> u64 {
        self.state.last_accepted_version
    }

    /// Version des aktuellen Standes.
    #[must_use]
    pub fn current_version(&self) -> Option<u64> {
        self.state.current.as_ref().map(|c| c.version)
    }

    /// `valid_until` des aktuellen Standes (Unix-Millisekunden).
    #[must_use]
    pub fn valid_until_ms(&self) -> Option<i64> {
        self.state.current.as_ref().map(|c| c.valid_until_ms)
    }

    /// Status zum Zeitpunkt `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: i64) -> ListStatus {
        match &self.state.current {
            None => ListStatus::Empty,
            Some(c) if c.valid_until_ms > now_ms => ListStatus::Valid,
            Some(_) => ListStatus::Expired,
        }
    }

    /// Einträge des aktuellen Standes; leer, wenn kein Stand oder abgelaufen
    /// (`valid_until`). Einträge mit eigener abgelaufener TTL sind enthalten
    /// und werden erst in [`Self::desired_blocks`] gefiltert.
    #[must_use]
    pub fn current_entries(&self, now_ms: i64) -> Vec<&ValidDecision> {
        match &self.state.current {
            Some(c) if c.valid_until_ms > now_ms => c.entries.values().collect(),
            _ => Vec::new(),
        }
    }

    /// Master-Allowlist der Zone aus dem zuletzt akzeptierten Stand (ohne
    /// eingebaute Schutznetze). Bleibt auch nach Ablauf von `valid_until`
    /// erhalten: Abgelaufene Stände heben keine Schutzwirkung auf.
    #[must_use]
    pub fn master_allowlist(&self) -> &[IpNet] {
        &self.state.allowlist
    }

    /// `base` zuzüglich der Master-Allowlist: Menge, die nie gesperrt wird.
    #[must_use]
    pub fn protected_with_allowlist(&self, base: &ProtectedSet) -> ProtectedSet {
        let mut set = base.clone();
        for n in &self.state.allowlist {
            set.insert(*n);
        }
        set
    }

    fn check_zone(&self, got: &str) -> Result<(), BlocklistError> {
        if got == self.zone_id {
            Ok(())
        } else {
            Err(BlocklistError::ZoneMismatch {
                expected: self.zone_id.clone(),
                got: got.to_owned(),
            })
        }
    }

    fn validate_entry(&self, body: &DecisionBody) -> Result<ValidDecision, DecisionError> {
        if body.zone_id != self.zone_id {
            return Err(DecisionError::ZoneMismatch);
        }
        validate_decision(body, &self.limits)
    }

    /// Wendet einen signierten Snapshot an (ersetzt den Stand).
    pub fn apply_snapshot(&mut self, signed: &Signed, now_ms: i64) -> Result<(), BlocklistError> {
        verify_signed(
            signed,
            &self.pinned_master_key,
            CTX_BLOCKLIST_SNAPSHOT,
            self.max_payload_bytes,
        )?;
        let snap = BlocklistSnapshot::decode(signed.payload.as_slice())?;
        self.check_zone(&snap.zone_id)?;
        let allowlist = parse_allowlist(&snap.allowlist)?;
        if snap.version < self.state.last_accepted_version {
            return Err(BlocklistError::Rollback {
                got: snap.version,
                last: self.state.last_accepted_version,
            });
        }
        if snap.valid_until_ms <= now_ms {
            return Err(BlocklistError::Expired {
                valid_until_ms: snap.valid_until_ms,
                now_ms,
            });
        }
        let mut entries = BTreeMap::new();
        let mut discarded = 0u64;
        for body in &snap.decisions {
            match self.validate_entry(body) {
                Ok(v) => {
                    entries.insert(v.decision_id.clone(), v);
                }
                Err(_) => discarded += 1,
            }
        }
        let evicted = evict_to_limit(&mut entries, self.max_entries, now_ms);
        self.state.current = Some(ListState {
            version: snap.version,
            valid_until_ms: snap.valid_until_ms,
            entries,
        });
        self.state.allowlist = allowlist;
        self.state.last_accepted_version = snap.version;
        self.state.stats.discarded_entries += discarded;
        self.state.stats.evicted_entries += evicted;
        Ok(())
    }

    /// Wendet ein signiertes Delta an.
    pub fn apply_delta(&mut self, signed: &Signed, now_ms: i64) -> Result<(), BlocklistError> {
        verify_signed(
            signed,
            &self.pinned_master_key,
            CTX_BLOCKLIST_DELTA,
            self.max_payload_bytes,
        )?;
        let delta = BlocklistDelta::decode(signed.payload.as_slice())?;
        self.check_zone(&delta.zone_id)?;
        let allowlist = parse_allowlist(&delta.allowlist)?;
        if delta.to_version <= delta.from_version {
            return Err(BlocklistError::InvalidDeltaVersions {
                from: delta.from_version,
                to: delta.to_version,
            });
        }
        if delta.to_version < self.state.last_accepted_version {
            return Err(BlocklistError::Rollback {
                got: delta.to_version,
                last: self.state.last_accepted_version,
            });
        }
        let current = match &self.state.current {
            Some(c) if c.version == delta.from_version => c,
            other => {
                return Err(BlocklistError::NeedSnapshot {
                    current: other.as_ref().map(|c| c.version),
                    from: delta.from_version,
                })
            }
        };
        if delta.valid_until_ms <= now_ms {
            return Err(BlocklistError::Expired {
                valid_until_ms: delta.valid_until_ms,
                now_ms,
            });
        }
        let mut entries = current.entries.clone();
        let mut discarded = 0u64;
        for op in &delta.ops {
            match &op.op {
                Some(delta_op::Op::Upsert(body)) => match self.validate_entry(body) {
                    Ok(v) => {
                        entries.insert(v.decision_id.clone(), v);
                    }
                    Err(_) => discarded += 1,
                },
                Some(delta_op::Op::Remove(r)) => {
                    entries.remove(&r.decision_id);
                }
                None => discarded += 1,
            }
        }
        let evicted = evict_to_limit(&mut entries, self.max_entries, now_ms);
        self.state.current = Some(ListState {
            version: delta.to_version,
            valid_until_ms: delta.valid_until_ms,
            entries,
        });
        self.state.allowlist = allowlist;
        self.state.last_accepted_version = delta.to_version;
        self.state.stats.discarded_entries += discarded;
        self.state.stats.evicted_entries += evicted;
        Ok(())
    }

    /// Effektive Sperrmenge zum Zeitpunkt `now_ms`.
    ///
    /// Nur `BLOCK` mit `expires_at > now` (und gültigem Stand); `ALLOW` hat
    /// Vorrang, `protected` (Never-Block/Allowlist) wird ausgeschnitten,
    /// `OBSERVE` nie durchgesetzt. `max_parts` ist das Gesamtbudget für
    /// beim Ausschneiden entstehende Teilpräfixe.
    #[must_use]
    pub fn desired_blocks(
        &self,
        now_ms: i64,
        protected: &ProtectedSet,
        max_parts: usize,
    ) -> DesiredSet {
        let mut out = DesiredSet::default();
        let entries = self.current_entries(now_ms);
        let mut shield = self.protected_with_allowlist(protected);
        for d in &entries {
            if d.action == Action::Allow && d.expires_at_ms > now_ms {
                shield.insert(d.net);
            }
        }
        let mut budget = max_parts;
        for d in entries {
            if d.action != Action::Block || d.expires_at_ms <= now_ms {
                continue;
            }
            if !shield.overlaps(&d.net) {
                out.blocks
                    .push((d.net, d.expires_at_ms, d.decision_id.clone()));
                continue;
            }
            match shield.cut_gaps_limited(&d.net, budget) {
                Ok(parts) => {
                    budget -= parts.len();
                    out.cut.push(CutReport {
                        decision_id: d.decision_id.clone(),
                        original: d.net,
                        parts: parts.len(),
                    });
                    for p in parts {
                        out.blocks.push((p, d.expires_at_ms, d.decision_id.clone()));
                    }
                }
                Err(_) => out.rejected.push(RejectReport {
                    decision_id: d.decision_id.clone(),
                    target: d.net,
                    reason: RejectReason::TooManyParts,
                }),
            }
        }
        out
    }
}

// ---------------------------------------------------------------------
// Dry-Run-Steuerinformation
// ---------------------------------------------------------------------

/// Eigene Identität für die Bindung des Ziel-Schalters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRef {
    /// Client-ID.
    Client(String),
    /// Bouncer-ID.
    Bouncer(String),
}

/// Lokaler Dry-Run-Schalter (Konfiguration, nur root/Enforcer ändert ihn).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalDryRun {
    /// Eingeschaltet.
    pub enabled: bool,
    /// Optionale lokale Befristung (monotone Zeit).
    pub until: Option<Instant>,
}

/// Quelle eines wirksamen Dry-Runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunSource {
    /// Lokaler Schalter.
    Local,
    /// Master-global.
    MasterGlobal,
    /// Zone.
    Zone,
    /// Ziel (Client/Bouncer).
    Target,
    /// Es wurde noch nie ein gültiges Control-Frame akzeptiert (fail-safe:
    /// bis dahin keine neuen Sperren).
    AwaitingControl,
}

/// Alarm im Dry-Run-Status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunAlarm {
    /// `valid_until` der Steuerinformation abgelaufen, Master unerreichbar;
    /// der zuletzt gültige Zustand bleibt wirksam.
    ControlExpired,
}

/// Wirksamer Dry-Run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunStatus {
    /// Dry-Run wirksam (Oder-Verknüpfung).
    pub active: bool,
    /// Beteiligte Quellen.
    pub sources: Vec<DryRunSource>,
    /// Ggf. Alarm.
    pub alarm: Option<DryRunAlarm>,
}

#[derive(Debug, Clone, Copy)]
struct Switch {
    enabled: bool,
    until_ms: Option<i64>,
}

impl From<Option<&DryRunSetting>> for Switch {
    fn from(s: Option<&DryRunSetting>) -> Self {
        s.map_or(
            Self {
                enabled: false,
                until_ms: None,
            },
            |s| Self {
                enabled: s.enabled,
                until_ms: s.until_ms,
            },
        )
    }
}

#[derive(Debug, Clone, Copy)]
struct ActiveControl {
    valid_until_ms: i64,
    master_time_ms: i64,
    received_at: Instant,
    master: Switch,
    zone: Switch,
    target: Option<Switch>,
}

/// Zustand des Steuerinformations-Empfängers.
#[derive(Debug, Clone, Default)]
pub struct ControlState {
    last_accepted_version: u64,
    current: Option<ActiveControl>,
}

/// Prüft und hält die signierte Dry-Run-Steuerinformation.
#[derive(Debug, Clone)]
pub struct ControlReceiver {
    /// Gepinnter hybrider Master-Schlüssel.
    pub pinned_master_key: HybridPublicKey,
    /// Eigene Zone.
    pub zone_id: String,
    /// Eigene Ziel-Identität.
    pub own_target: TargetRef,
    /// Größenlimit für den signierten Payload.
    pub max_payload_bytes: usize,
    /// Zustand.
    pub state: ControlState,
}

impl ControlReceiver {
    /// Neuer Empfänger ohne Zustand.
    #[must_use]
    pub fn new(
        pinned_master_key: HybridPublicKey,
        zone_id: impl Into<String>,
        own_target: TargetRef,
    ) -> Self {
        Self {
            pinned_master_key,
            zone_id: zone_id.into(),
            own_target,
            max_payload_bytes: DEFAULT_MAX_PAYLOAD_BYTES,
            state: ControlState::default(),
        }
    }

    /// Wendet signierte Steuerinformation an. `now_wall_ms` dient nur der
    /// Prüfung von `valid_until` beim Empfang; Fristen danach laufen über
    /// `now_monotonic`. Bei Fehlern bleibt der Zustand unverändert.
    pub fn apply_control(
        &mut self,
        signed: &Signed,
        now_wall_ms: i64,
        now_monotonic: Instant,
    ) -> Result<(), BlocklistError> {
        verify_signed(
            signed,
            &self.pinned_master_key,
            CTX_CONTROL_INFO,
            self.max_payload_bytes,
        )?;
        let info = ControlInfo::decode(signed.payload.as_slice())?;
        if info.zone_id != self.zone_id {
            return Err(BlocklistError::ZoneMismatch {
                expected: self.zone_id.clone(),
                got: info.zone_id,
            });
        }
        if info.version < self.state.last_accepted_version {
            return Err(BlocklistError::Rollback {
                got: info.version,
                last: self.state.last_accepted_version,
            });
        }
        if info.valid_until_ms <= now_wall_ms {
            return Err(BlocklistError::Expired {
                valid_until_ms: info.valid_until_ms,
                now_ms: now_wall_ms,
            });
        }
        let target = info.target_dry_run.as_ref().and_then(|t| {
            let bound = match (&t.target, &self.own_target) {
                (Some(target_dry_run::Target::ClientId(id)), TargetRef::Client(own))
                | (Some(target_dry_run::Target::BouncerId(id)), TargetRef::Bouncer(own)) => {
                    id == own
                }
                _ => false,
            };
            bound.then(|| Switch::from(t.setting.as_ref()))
        });
        self.state.current = Some(ActiveControl {
            valid_until_ms: info.valid_until_ms,
            master_time_ms: info.master_time_ms,
            received_at: now_monotonic,
            master: info.master_dry_run.as_ref().into(),
            zone: info.zone_dry_run.as_ref().into(),
            target,
        });
        self.state.last_accepted_version = info.version;
        Ok(())
    }

    /// Wirksamer Dry-Run. Solange noch nie ein gültiges Control-Frame
    /// akzeptiert wurde, gilt fail-safe Dry-Run
    /// ([`DryRunSource::AwaitingControl`]). Ablaufzeitpunkte (`until_ms`) werden gegen
    /// "signierte Master-Zeit + monoton verstrichene Zeit seit Empfang"
    /// geprüft; eine abgelaufene bewusste Frist schaltet nur diesen Schalter
    /// aus. Läuft `valid_until` ab und ist der Master nicht erreichbar,
    /// bleibt der zuletzt gültige Zustand bestehen und es gibt
    /// [`DryRunAlarm::ControlExpired`]. Ist der Master erreichbar, bleibt der
    /// Zustand ebenfalls bestehen (kein Scharfschalten durch bloßen Ablauf
    /// der Signaturgültigkeit), ohne Alarm.
    #[must_use]
    pub fn effective_dry_run(
        &self,
        local: LocalDryRun,
        now_monotonic: Instant,
        master_reachable: bool,
    ) -> DryRunStatus {
        let mut sources = Vec::new();
        let mut alarm = None;
        if local.enabled && local.until.is_none_or(|u| now_monotonic < u) {
            sources.push(DryRunSource::Local);
        }
        if self.state.current.is_none() {
            sources.push(DryRunSource::AwaitingControl);
        }
        if let Some(c) = &self.state.current {
            let elapsed = now_monotonic.saturating_duration_since(c.received_at);
            let elapsed_ms = i64::try_from(elapsed.as_millis()).unwrap_or(i64::MAX);
            let master_now = c.master_time_ms.saturating_add(elapsed_ms);
            let on = |s: &Switch| s.enabled && s.until_ms.is_none_or(|u| master_now < u);
            if on(&c.master) {
                sources.push(DryRunSource::MasterGlobal);
            }
            if on(&c.zone) {
                sources.push(DryRunSource::Zone);
            }
            if c.target.as_ref().is_some_and(on) {
                sources.push(DryRunSource::Target);
            }
            if master_now >= c.valid_until_ms && !master_reachable {
                alarm = Some(DryRunAlarm::ControlExpired);
            }
        }
        DryRunStatus {
            active: !sources.is_empty(),
            sources,
            alarm,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    use swarmblock_proto::v1::{DeltaOp, Remove, TargetDryRun};

    const NOW: i64 = 1_000_000;
    const ZONE: &str = "zone-a";

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn body(id: u8, target: &str, action: Action) -> DecisionBody {
        DecisionBody {
            decision_id: vec![id; 16],
            version: 1,
            zone_id: ZONE.into(),
            target: Some(net_to_ip_prefix(&net(target))),
            action: action as i32,
            source: DecisionSource::Local as i32,
            score: 5.0,
            confidence: 0.9,
            created_at_ms: NOW - 1000,
            expires_at_ms: NOW + 100_000,
            ..Default::default()
        }
    }

    fn snapshot(version: u64, decisions: Vec<DecisionBody>) -> BlocklistSnapshot {
        BlocklistSnapshot {
            zone_id: ZONE.into(),
            version,
            valid_until_ms: NOW + 60_000,
            master_time_ms: NOW,
            decisions,
            allowlist: Vec::new(),
        }
    }

    fn receiver(key: &HybridKeyPair) -> BlocklistReceiver {
        BlocklistReceiver::new(
            key.public_key().clone(),
            ZONE,
            DecisionLimits::default(),
            100,
        )
    }

    fn upsert(b: DecisionBody) -> DeltaOp {
        DeltaOp {
            op: Some(delta_op::Op::Upsert(b)),
        }
    }

    fn delta(from: u64, to: u64, ops: Vec<DeltaOp>) -> BlocklistDelta {
        BlocklistDelta {
            zone_id: ZONE.into(),
            from_version: from,
            to_version: to,
            valid_until_ms: NOW + 60_000,
            master_time_ms: NOW,
            ops,
            allowlist: Vec::new(),
        }
    }

    fn allow_prefix(s: &str) -> IpPrefix {
        net_to_ip_prefix(&net(s))
    }

    #[test]
    fn snapshot_roundtrip() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let s = sign_snapshot(
            &key,
            &snapshot(3, vec![body(1, "192.0.2.1/32", Action::Block)]),
        )
        .unwrap();
        r.apply_snapshot(&s, NOW).unwrap();
        assert_eq!(r.current_version(), Some(3));
        assert_eq!(r.status(NOW), ListStatus::Valid);
        assert_eq!(r.current_entries(NOW).len(), 1);
    }

    #[test]
    fn foreign_key_and_wrong_key_id_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = snapshot(1, vec![]);
        let s = sign_snapshot(&other, &snap).unwrap();
        assert!(matches!(
            r.apply_snapshot(&s, NOW),
            Err(BlocklistError::KeyIdMismatch)
        ));
        // richtige key_id, Signatur aber vom fremden Schlüssel
        let mut forged = sign_snapshot(&other, &snap).unwrap();
        forged.key_id = key.key_id().as_bytes().to_vec();
        assert!(matches!(
            r.apply_snapshot(&forged, NOW),
            Err(BlocklistError::Signature(_))
        ));
        assert_eq!(r.status(NOW), ListStatus::Empty);
    }

    #[test]
    fn wrong_context_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = snapshot(1, vec![]);
        for ctx in [CTX_BLOCKLIST_DELTA, CTX_CONTROL_INFO] {
            let s = sign_payload(&key, ctx, snap.encode_to_vec()).unwrap();
            assert!(matches!(
                r.apply_snapshot(&s, NOW),
                Err(BlocklistError::Signature(_))
            ));
        }
        // und umgekehrt: Snapshot-Kontext für Delta
        let d = sign_payload(
            &key,
            CTX_BLOCKLIST_SNAPSHOT,
            delta(0, 1, vec![]).encode_to_vec(),
        )
        .unwrap();
        assert!(matches!(
            r.apply_delta(&d, NOW),
            Err(BlocklistError::Signature(_))
        ));
    }

    #[test]
    fn tampered_payload_and_oversize_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let mut s = sign_snapshot(&key, &snapshot(1, vec![])).unwrap();
        s.payload.push(0);
        assert!(matches!(
            r.apply_snapshot(&s, NOW),
            Err(BlocklistError::Signature(_))
        ));
        r.max_payload_bytes = 1;
        let s = sign_snapshot(
            &key,
            &snapshot(1, vec![body(1, "192.0.2.1/32", Action::Block)]),
        )
        .unwrap();
        assert!(matches!(
            r.apply_snapshot(&s, NOW),
            Err(BlocklistError::PayloadTooLarge { .. })
        ));
    }

    #[test]
    fn wrong_zone_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let mut snap = snapshot(1, vec![]);
        snap.zone_id = "zone-b".into();
        let s = sign_snapshot(&key, &snap).unwrap();
        assert!(matches!(
            r.apply_snapshot(&s, NOW),
            Err(BlocklistError::ZoneMismatch { .. })
        ));
    }

    #[test]
    fn rollback_rejected_same_version_ok() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        r.apply_snapshot(&sign_snapshot(&key, &snapshot(5, vec![])).unwrap(), NOW)
            .unwrap();
        let old = sign_snapshot(&key, &snapshot(4, vec![])).unwrap();
        assert!(matches!(
            r.apply_snapshot(&old, NOW),
            Err(BlocklistError::Rollback { got: 4, last: 5 })
        ));
        assert_eq!(r.current_version(), Some(5));
        r.apply_snapshot(&sign_snapshot(&key, &snapshot(5, vec![])).unwrap(), NOW)
            .unwrap();
    }

    #[test]
    fn expired_valid_until_rejected_and_state_expires() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let mut snap = snapshot(1, vec![body(1, "192.0.2.1/32", Action::Block)]);
        snap.valid_until_ms = NOW;
        assert!(matches!(
            r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW),
            Err(BlocklistError::Expired { .. })
        ));
        // gültiger Stand läuft später ab: bleibt gespeichert, wird nicht geliefert
        r.apply_snapshot(
            &sign_snapshot(
                &key,
                &snapshot(1, vec![body(1, "192.0.2.1/32", Action::Block)]),
            )
            .unwrap(),
            NOW,
        )
        .unwrap();
        assert_eq!(r.current_entries(NOW + 59_999).len(), 1);
        assert_eq!(r.status(NOW + 60_000), ListStatus::Expired);
        assert!(r.current_entries(NOW + 60_000).is_empty());
        assert!(r
            .desired_blocks(NOW + 60_000, &ProtectedSet::new(), 10)
            .blocks
            .is_empty());
        assert_eq!(r.current_version(), Some(1));
    }

    #[test]
    fn delta_applies_and_gap_needs_snapshot() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let d = sign_delta(&key, &delta(0, 1, vec![])).unwrap();
        assert!(matches!(
            r.apply_delta(&d, NOW),
            Err(BlocklistError::NeedSnapshot { current: None, .. })
        ));
        r.apply_snapshot(
            &sign_snapshot(
                &key,
                &snapshot(1, vec![body(1, "192.0.2.1/32", Action::Block)]),
            )
            .unwrap(),
            NOW,
        )
        .unwrap();
        let gap = sign_delta(&key, &delta(2, 3, vec![])).unwrap();
        assert!(matches!(
            r.apply_delta(&gap, NOW),
            Err(BlocklistError::NeedSnapshot {
                current: Some(1),
                from: 2
            })
        ));
        let bad = sign_delta(&key, &delta(1, 1, vec![])).unwrap();
        assert!(matches!(
            r.apply_delta(&bad, NOW),
            Err(BlocklistError::InvalidDeltaVersions { .. })
        ));
        assert_eq!(r.current_version(), Some(1));
        let ok = sign_delta(
            &key,
            &delta(
                1,
                2,
                vec![
                    upsert(body(2, "192.0.2.2/32", Action::Block)),
                    DeltaOp {
                        op: Some(delta_op::Op::Remove(Remove {
                            decision_id: vec![1; 16],
                        })),
                    },
                ],
            ),
        )
        .unwrap();
        r.apply_delta(&ok, NOW).unwrap();
        assert_eq!(r.current_version(), Some(2));
        let e = r.current_entries(NOW);
        assert_eq!(e.len(), 1);
        assert_eq!(e[0].net, net("192.0.2.2/32"));
    }

    #[test]
    fn invalid_entries_discarded_individually() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let mut wide_admin_no_audit = body(3, "10.0.0.0/16", Action::Block);
        wide_admin_no_audit.override_class = OverrideClass::AdminWide as i32;
        wide_admin_no_audit.source = DecisionSource::Manual as i32;
        let mut nan = body(4, "192.0.2.4/32", Action::Block);
        nan.score = f32::NAN;
        let mut wrong_zone = body(6, "192.0.2.6/32", Action::Block);
        wrong_zone.zone_id = "zone-b".into();
        let snap = snapshot(
            1,
            vec![
                body(1, "192.0.2.1/32", Action::Block),
                body(2, "10.0.0.0/16", Action::Block),
                wide_admin_no_audit,
                nan,
                body(5, "0.0.0.0/0", Action::Block),
                wrong_zone,
            ],
        );
        r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW)
            .unwrap();
        assert_eq!(r.current_entries(NOW).len(), 1);
        assert_eq!(r.stats().discarded_entries, 5);
    }

    #[test]
    fn validate_decision_rules() {
        let l = DecisionLimits::default();
        let mut ok = body(1, "10.0.0.0/16", Action::Block);
        ok.override_class = OverrideClass::AdminWide as i32;
        ok.source = DecisionSource::Manual as i32;
        ok.audit_id = "audit-1".into();
        let v = validate_decision(&ok, &l).unwrap();
        assert_eq!(v.class, PrefixClass::Wide);
        let mut shareable = ok.clone();
        shareable.shareable = true;
        assert_eq!(
            validate_decision(&shareable, &l),
            Err(DecisionError::AdminWideShareable)
        );
        let mut not_manual = ok.clone();
        not_manual.source = DecisionSource::Local as i32;
        assert_eq!(
            validate_decision(&not_manual, &l),
            Err(DecisionError::AdminWideNotManual)
        );
        let mut long = ok.clone();
        long.expires_at_ms = long.created_at_ms + l.admin_wide_max_ttl_ms + 1;
        assert!(matches!(
            validate_decision(&long, &l),
            Err(DecisionError::AdminWideTtl { .. })
        ));
        let mut strike = body(1, "192.0.2.1/32", Action::Block);
        strike.strike = 256;
        assert_eq!(
            validate_decision(&strike, &l),
            Err(DecisionError::BadStrike(256))
        );
        let mut life = body(1, "192.0.2.1/32", Action::Block);
        life.expires_at_ms = life.created_at_ms;
        assert_eq!(
            validate_decision(&life, &l),
            Err(DecisionError::BadLifetime)
        );
        let mut addr = body(1, "192.0.2.1/32", Action::Block);
        addr.target = Some(IpPrefix {
            addr: vec![1, 2, 3],
            prefix_len: 24,
        });
        assert_eq!(
            validate_decision(&addr, &l),
            Err(DecisionError::BadAddressLength(3))
        );
        let mut plen = body(1, "192.0.2.1/32", Action::Block);
        plen.target = Some(IpPrefix {
            addr: vec![1, 2, 3, 4],
            prefix_len: 33,
        });
        assert_eq!(
            validate_decision(&plen, &l),
            Err(DecisionError::BadPrefixLength(33))
        );
    }

    #[test]
    fn prefix_conversion_roundtrip_and_normalization() {
        let p = net_to_ip_prefix(&net("2001:db8::/64"));
        assert_eq!(p.addr.len(), 16);
        assert_eq!(ip_prefix_to_net(&p).unwrap(), net("2001:db8::/64"));
        let unnormalized = IpPrefix {
            addr: vec![192, 0, 2, 77],
            prefix_len: 24,
        };
        assert_eq!(
            ip_prefix_to_net(&unnormalized).unwrap(),
            net("192.0.2.0/24")
        );
    }

    #[test]
    fn desired_blocks_filters_and_allow_wins() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let mut expired = body(2, "192.0.2.2/32", Action::Block);
        expired.expires_at_ms = NOW + 1;
        let snap = snapshot(
            1,
            vec![
                body(1, "192.0.2.0/24", Action::Block),
                expired,
                body(3, "198.51.100.1/32", Action::Observe),
                body(4, "192.0.2.128/25", Action::Allow),
            ],
        );
        r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW)
            .unwrap();
        let d = r.desired_blocks(NOW + 10, &ProtectedSet::new(), 100);
        let nets: Vec<IpNet> = d.blocks.iter().map(|b| b.0).collect();
        assert_eq!(nets, vec![net("192.0.2.0/25")]);
        assert_eq!(d.blocks[0].1, NOW + 100_000);
        assert_eq!(d.cut.len(), 1);
        assert!(d.rejected.is_empty());
    }

    #[test]
    fn desired_blocks_cuts_protected_address() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = snapshot(1, vec![body(1, "192.0.2.0/24", Action::Block)]);
        r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW)
            .unwrap();
        let mut p = ProtectedSet::new();
        p.insert_addr("192.0.2.10".parse().unwrap());
        let d = r.desired_blocks(NOW, &p, 100);
        assert_eq!(d.blocks.len(), 8);
        assert!(d
            .blocks
            .iter()
            .all(|b| !b.0.contains(&"192.0.2.10".parse::<IpAddr>().unwrap())));
        assert_eq!(d.cut[0].parts, 8);
    }

    #[test]
    fn desired_blocks_max_parts_rejects_with_report() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = snapshot(1, vec![body(1, "192.0.2.0/24", Action::Block)]);
        r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW)
            .unwrap();
        let mut p = ProtectedSet::new();
        p.insert_addr("192.0.2.10".parse().unwrap());
        let d = r.desired_blocks(NOW, &p, 3);
        assert!(d.blocks.is_empty());
        assert_eq!(d.rejected.len(), 1);
        assert_eq!(d.rejected[0].reason, RejectReason::TooManyParts);
    }

    #[test]
    fn max_entries_evicts_lowest_score() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        r.max_entries = 2;
        let mut a = body(1, "192.0.2.1/32", Action::Block);
        a.score = 1.0;
        let mut b = body(2, "192.0.2.2/32", Action::Block);
        b.score = 9.0;
        let mut c = body(3, "192.0.2.3/32", Action::Block);
        c.score = 5.0;
        r.apply_snapshot(
            &sign_snapshot(&key, &snapshot(1, vec![a, b, c])).unwrap(),
            NOW,
        )
        .unwrap();
        let ids: Vec<u8> = r
            .current_entries(NOW)
            .iter()
            .map(|d| d.decision_id[0])
            .collect();
        assert_eq!(ids, vec![2, 3]);
        assert_eq!(r.stats().evicted_entries, 1);
    }

    // ----- Dry-Run -----

    const MASTER_TIME: i64 = 5_000_000;

    fn control(version: u64) -> ControlInfo {
        ControlInfo {
            zone_id: ZONE.into(),
            version,
            valid_until_ms: MASTER_TIME + 60_000,
            master_time_ms: MASTER_TIME,
            master_dry_run: None,
            zone_dry_run: None,
            target_dry_run: None,
        }
    }

    fn setting(enabled: bool, until_ms: Option<i64>) -> Option<DryRunSetting> {
        Some(DryRunSetting { enabled, until_ms })
    }

    fn off() -> LocalDryRun {
        LocalDryRun {
            enabled: false,
            until: None,
        }
    }

    fn ctl_receiver(key: &HybridKeyPair) -> ControlReceiver {
        ControlReceiver::new(
            key.public_key().clone(),
            ZONE,
            TargetRef::Client("client-1".into()),
        )
    }

    #[test]
    fn dry_run_awaiting_control_is_fail_safe() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        let s = r.effective_dry_run(off(), t0, true);
        assert!(s.active);
        assert_eq!(s.sources, vec![DryRunSource::AwaitingControl]);
        r.apply_control(&sign_control(&key, &control(1)).unwrap(), MASTER_TIME, t0)
            .unwrap();
        assert!(!r.effective_dry_run(off(), t0, true).active);
    }

    #[test]
    fn dry_run_or_combination() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        let mut c = control(1);
        c.zone_dry_run = setting(true, None);
        c.target_dry_run = Some(TargetDryRun {
            target: Some(target_dry_run::Target::ClientId("client-1".into())),
            setting: setting(true, None),
        });
        r.apply_control(&sign_control(&key, &c).unwrap(), MASTER_TIME, t0)
            .unwrap();
        let s = r.effective_dry_run(off(), t0, true);
        assert!(s.active);
        assert_eq!(s.sources, vec![DryRunSource::Zone, DryRunSource::Target]);
        assert_eq!(s.alarm, None);
        let local = LocalDryRun {
            enabled: true,
            until: None,
        };
        assert_eq!(r.effective_dry_run(local, t0, true).sources.len(), 3);
        // Nichts gesetzt: aus
        let mut r2 = ctl_receiver(&key);
        r2.apply_control(&sign_control(&key, &control(1)).unwrap(), MASTER_TIME, t0)
            .unwrap();
        assert!(!r2.effective_dry_run(off(), t0, true).active);
    }

    #[test]
    fn dry_run_foreign_target_ignored() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        let mut c = control(1);
        c.target_dry_run = Some(TargetDryRun {
            target: Some(target_dry_run::Target::ClientId("client-2".into())),
            setting: setting(true, None),
        });
        r.apply_control(&sign_control(&key, &c).unwrap(), MASTER_TIME, t0)
            .unwrap();
        assert!(!r.effective_dry_run(off(), t0, true).active);
        // Bouncer-ID gleichen Wertes bindet nicht an einen Client
        c.target_dry_run = Some(TargetDryRun {
            target: Some(target_dry_run::Target::BouncerId("client-1".into())),
            setting: setting(true, None),
        });
        r.apply_control(&sign_control(&key, &c).unwrap(), MASTER_TIME, t0)
            .unwrap();
        assert!(!r.effective_dry_run(off(), t0, true).active);
    }

    #[test]
    fn dry_run_deadline_uses_monotonic_time() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        let mut c = control(1);
        c.master_dry_run = setting(true, Some(MASTER_TIME + 10_000));
        // Wanduhr beim Empfang beliebig (nur valid_until-Prüfung)
        r.apply_control(
            &sign_control(&key, &c).unwrap(),
            MASTER_TIME - 1_000_000,
            t0,
        )
        .unwrap();
        assert!(
            r.effective_dry_run(off(), t0 + Duration::from_secs(5), true)
                .active
        );
        let s = r.effective_dry_run(off(), t0 + Duration::from_secs(11), true);
        assert!(!s.active);
        assert_eq!(s.alarm, None);
    }

    #[test]
    fn dry_run_expired_control_unreachable_master_stays_active_with_alarm() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        let mut c = control(1);
        c.master_dry_run = setting(true, None);
        r.apply_control(&sign_control(&key, &c).unwrap(), MASTER_TIME, t0)
            .unwrap();
        let later = t0 + Duration::from_secs(120);
        let s = r.effective_dry_run(off(), later, false);
        assert!(s.active);
        assert_eq!(s.alarm, Some(DryRunAlarm::ControlExpired));
        let s = r.effective_dry_run(off(), later, true);
        assert!(s.active);
        assert_eq!(s.alarm, None);
    }

    #[test]
    fn dry_run_forged_control_ignored() {
        let key = HybridKeyPair::generate().unwrap();
        let other = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        let mut on = control(1);
        on.master_dry_run = setting(true, None);
        r.apply_control(&sign_control(&key, &on).unwrap(), MASTER_TIME, t0)
            .unwrap();
        // gefälscht (fremder Schlüssel), falscher Kontext, Rollback: Zustand bleibt
        let off_info = control(2);
        assert!(r
            .apply_control(&sign_control(&other, &off_info).unwrap(), MASTER_TIME, t0)
            .is_err());
        let wrong_ctx =
            sign_payload(&key, CTX_BLOCKLIST_SNAPSHOT, off_info.encode_to_vec()).unwrap();
        assert!(r.apply_control(&wrong_ctx, MASTER_TIME, t0).is_err());
        let mut old = control(0);
        old.master_dry_run = None;
        assert!(matches!(
            r.apply_control(&sign_control(&key, &old).unwrap(), MASTER_TIME, t0),
            Err(BlocklistError::Rollback { .. })
        ));
        assert!(r.effective_dry_run(off(), t0, true).active);
    }

    #[test]
    fn dry_run_local_deadline_and_zone_mismatch() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = ctl_receiver(&key);
        let t0 = Instant::now();
        r.apply_control(&sign_control(&key, &control(1)).unwrap(), MASTER_TIME, t0)
            .unwrap();
        let local = LocalDryRun {
            enabled: true,
            until: Some(t0 + Duration::from_secs(5)),
        };
        assert!(r.effective_dry_run(local, t0, true).active);
        assert!(
            !r.effective_dry_run(local, t0 + Duration::from_secs(5), true)
                .active
        );
        let mut c = control(2);
        c.zone_id = "zone-b".into();
        assert!(matches!(
            r.apply_control(&sign_control(&key, &c).unwrap(), MASTER_TIME, t0),
            Err(BlocklistError::ZoneMismatch { .. })
        ));
    }

    #[test]
    fn allowlist_roundtrip_and_cut_out_of_blocks() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = BlocklistSnapshot {
            allowlist: vec![allow_prefix("192.0.2.128/25")],
            ..snapshot(1, vec![body(1, "192.0.2.0/24", Action::Block)])
        };
        r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW)
            .unwrap();
        assert_eq!(r.master_allowlist(), &[net("192.0.2.128/25")]);
        let d = r.desired_blocks(NOW, &ProtectedSet::new(), 100);
        assert_eq!(d.cut.len(), 1);
        let addr = |s: &str| s.parse::<IpAddr>().unwrap();
        assert!(d.blocks.iter().any(|b| b.0.contains(&addr("192.0.2.5"))));
        assert!(d.blocks.iter().all(|b| !b.0.contains(&addr("192.0.2.200"))));
        assert!(r
            .protected_with_allowlist(&ProtectedSet::new())
            .overlaps(&net("192.0.2.200/32")));
    }

    #[test]
    fn allowlist_is_covered_by_signature() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = BlocklistSnapshot {
            allowlist: vec![allow_prefix("203.0.113.0/24")],
            ..snapshot(1, vec![])
        };
        let s = sign_snapshot(&key, &snap).unwrap();
        // Manipulation: zusätzliches Netz in den signierten Bytes, alte Signatur.
        let mut forged = BlocklistSnapshot::decode(s.payload.as_slice()).unwrap();
        forged.allowlist.clear();
        let tampered = Signed {
            payload: forged.encode_to_vec(),
            ..s.clone()
        };
        assert!(matches!(
            r.apply_snapshot(&tampered, NOW),
            Err(BlocklistError::Signature(_))
        ));
        assert!(r.master_allowlist().is_empty());
        r.apply_snapshot(&s, NOW).unwrap();
        assert_eq!(r.master_allowlist(), &[net("203.0.113.0/24")]);
    }

    #[test]
    fn delta_replaces_allowlist_and_rejected_delta_keeps_it() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let snap = BlocklistSnapshot {
            allowlist: vec![allow_prefix("203.0.113.0/24")],
            ..snapshot(1, vec![])
        };
        r.apply_snapshot(&sign_snapshot(&key, &snap).unwrap(), NOW)
            .unwrap();
        let d = BlocklistDelta {
            allowlist: vec![allow_prefix("198.51.100.0/24")],
            ..delta(1, 2, vec![])
        };
        r.apply_delta(&sign_delta(&key, &d).unwrap(), NOW).unwrap();
        assert_eq!(r.master_allowlist(), &[net("198.51.100.0/24")]);
        // Ungültige Allowlist (/0) im Delta: abgelehnt, Stand unverändert.
        let bad = BlocklistDelta {
            allowlist: vec![allow_prefix("0.0.0.0/0")],
            ..delta(2, 3, vec![])
        };
        assert!(matches!(
            r.apply_delta(&sign_delta(&key, &bad).unwrap(), NOW),
            Err(BlocklistError::AllowlistMalformed(_))
        ));
        assert_eq!(r.master_allowlist(), &[net("198.51.100.0/24")]);
        assert_eq!(r.current_version(), Some(2));
    }

    #[test]
    fn oversized_and_malformed_allowlist_rejected() {
        let key = HybridKeyPair::generate().unwrap();
        let mut r = receiver(&key);
        let too_many: Vec<IpPrefix> = (0..=MAX_SIGNED_ALLOWLIST_ENTRIES)
            .map(|i| allow_prefix(&format!("10.{}.{}.1/32", i / 256 % 256, i % 256)))
            .collect();
        let s = sign_snapshot(
            &key,
            &BlocklistSnapshot {
                allowlist: too_many,
                ..snapshot(1, vec![])
            },
        )
        .unwrap();
        assert!(matches!(
            r.apply_snapshot(&s, NOW),
            Err(BlocklistError::AllowlistTooLarge { max, .. }) if max == MAX_SIGNED_ALLOWLIST_ENTRIES
        ));
        let zero = BlocklistSnapshot {
            allowlist: vec![allow_prefix("::/0")],
            ..snapshot(1, vec![])
        };
        assert!(matches!(
            r.apply_snapshot(&sign_snapshot(&key, &zero).unwrap(), NOW),
            Err(BlocklistError::AllowlistMalformed(_))
        ));
        let short = BlocklistSnapshot {
            allowlist: vec![IpPrefix {
                addr: vec![10, 0, 0],
                prefix_len: 24,
            }],
            ..snapshot(1, vec![])
        };
        assert!(matches!(
            r.apply_snapshot(&sign_snapshot(&key, &short).unwrap(), NOW),
            Err(BlocklistError::AllowlistMalformed(_))
        ));
        assert_eq!(r.status(NOW), ListStatus::Empty);
        // Exakt die Obergrenze ist erlaubt.
        let max: Vec<IpPrefix> = (0..MAX_SIGNED_ALLOWLIST_ENTRIES)
            .map(|i| allow_prefix(&format!("10.{}.{}.1/32", i / 256 % 256, i % 256)))
            .collect();
        let ok = BlocklistSnapshot {
            allowlist: max,
            ..snapshot(1, vec![])
        };
        r.apply_snapshot(&sign_snapshot(&key, &ok).unwrap(), NOW)
            .unwrap();
        assert_eq!(r.master_allowlist().len(), MAX_SIGNED_ALLOWLIST_ENTRIES);
    }
}
