//! Signed blocklist and dry-run control information (TECH_STACK.md section 3
//! "Signature of the blocklist", 2.2, 5.5, 6.2).
//!
//! * Master side: [`sign_snapshot`], [`sign_delta`], [`sign_control`].
//! * Recipient: [`BlocklistReceiver`] (snapshots/deltas) and
//!   [`ControlReceiver`] (dry-run control information).
//! * [`BlocklistReceiver::desired_blocks`] computes the effective block set
//!   (allow takes precedence; never-block/allowlist carved out).
//! * The master allowlist of the zone (global + zonal, without built-in
//!   protected networks) is part of the signed snapshots and deltas; the recipient
//!   additionally carves it out of its local lists
//!   ([`BlocklistReceiver::master_allowlist`],
//!   [`BlocklistReceiver::protected_with_allowlist`]).
//!
//! # Decisions
//!
//! * **Check order** (all recipients): `key_id` == key ID of the *pinned* key (a
//!   supplied key is never used) → size limit → hybrid signature with the context
//!   of the message type → only then decoding → zone → version → `valid_until` → content.
//! * **Invalid entries** in a validly signed snapshot/delta are discarded
//!   *individually* and counted ([`ReceiverStats::discarded_entries`]); the rest of
//!   the list remains usable. Rationale: the signature proves that the master issued
//!   the list in this form; a single faulty entry (e.g. a prefix that is too broad)
//!   must not cripple enforcement as a whole. The faulty entry itself is never
//!   enforced. Entries with a foreign `zone_id` likewise count as invalid.
//! * **Errors** leave the state unchanged (changes are computed on a copy and only
//!   applied at the end).
//! * **Expiry**: after its `valid_until` the last valid state stays in force
//!   ([`BlocklistReceiver::status`] = [`ListStatus::Expired`]); each entry then ends at
//!   its own `expires_at` (ADR-0025). Callers decide whether an expired state is used.
//! * **Eviction** at `max_entries`: first expired entries, then non-allow entries
//!   before allow entries (an evicted allow would re-activate a block), then lowest
//!   score, then shortest remaining TTL.
//! * **`max_parts`** in [`BlocklistReceiver::desired_blocks`] is a total budget for
//!   all partial prefixes produced by carving out; if it is exceeded, the entry in
//!   question is rejected with a report (never partially blocked).
//! * Times are Unix milliseconds (`i64`), as in the proto.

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

/// Default size limit for the payload (16 MiB).
pub const DEFAULT_MAX_PAYLOAD_BYTES: usize = 16 * 1024 * 1024;

/// Upper limit for the master allowlist in the signed payload: global and
/// zonal list with at most 1,000 entries each (master limit
/// `allowlist::MAX_ALLOWLIST_ENTRIES`).
pub const MAX_SIGNED_ALLOWLIST_ENTRIES: usize = 2_000;

/// Errors when checking and applying signed lists.
#[derive(Debug, Error)]
pub enum BlocklistError {
    /// `key_id` does not match the pinned master key.
    #[error("key_id does not match the pinned master key")]
    KeyIdMismatch,
    /// Payload exceeds the size limit.
    #[error("payload of {len} bytes exceeds limit of {max} bytes")]
    PayloadTooLarge {
        /// Actual size.
        len: usize,
        /// Permitted size.
        max: usize,
    },
    /// Signature invalid or not parseable.
    #[error("signature verification failed: {0}")]
    Signature(#[source] CryptoError),
    /// Signing failed.
    #[error("signing failed: {0}")]
    Signing(#[source] CryptoError),
    /// Payload cannot be decoded.
    #[error("payload decoding failed: {0}")]
    Decode(#[from] prost::DecodeError),
    /// Foreign zone.
    #[error("zone mismatch: expected {expected:?}, got {got:?}")]
    ZoneMismatch {
        /// Expected zone.
        expected: String,
        /// Delivered zone.
        got: String,
    },
    /// Version older than the last accepted one (rollback protection).
    #[error("rollback: version {got} is older than last accepted {last}")]
    Rollback {
        /// Delivered version.
        got: u64,
        /// Last accepted version.
        last: u64,
    },
    /// `valid_until` has expired.
    #[error("valid_until {valid_until_ms} is not after now {now_ms}")]
    Expired {
        /// Delivered expiry time.
        valid_until_ms: i64,
        /// Current time.
        now_ms: i64,
    },
    /// Delta does not fit the current state: snapshot required.
    #[error(
        "delta does not apply (current version {current:?}, delta from {from}): snapshot needed"
    )]
    NeedSnapshot {
        /// Current version, if any.
        current: Option<u64>,
        /// `from_version` of the delta.
        from: u64,
    },
    /// `to_version` not greater than `from_version`.
    #[error("delta to_version {to} is not greater than from_version {from}")]
    InvalidDeltaVersions {
        /// `from_version`.
        from: u64,
        /// `to_version`.
        to: u64,
    },
    /// Master allowlist exceeds [`MAX_SIGNED_ALLOWLIST_ENTRIES`].
    #[error("allowlist of {len} entries exceeds limit of {max}")]
    AllowlistTooLarge {
        /// Actual number.
        len: usize,
        /// Permitted number.
        max: usize,
    },
    /// An entry of the master allowlist is invalid (length, prefix /0).
    #[error("invalid allowlist entry: {0}")]
    AllowlistMalformed(String),
}

/// Errors when converting/validating individual entries.
#[derive(Debug, Error, PartialEq)]
pub enum DecisionError {
    /// Address is neither 4 nor 16 bytes.
    #[error("address must be 4 or 16 bytes, got {0}")]
    BadAddressLength(usize),
    /// Prefix length out of range.
    #[error("prefix length {0} out of range")]
    BadPrefixLength(u32),
    /// Prefix violates the bounds.
    #[error("prefix rejected: {0}")]
    Prefix(#[from] NetError),
    /// `decision_id` is not 16 bytes.
    #[error("decision_id must be 16 bytes, got {0}")]
    BadDecisionId(usize),
    /// Target missing.
    #[error("target missing")]
    MissingTarget,
    /// Unknown or unspecified action.
    #[error("unknown action {0}")]
    BadAction(i32),
    /// Unknown source.
    #[error("unknown source {0}")]
    BadSource(i32),
    /// Unknown override class.
    #[error("unknown override class {0}")]
    BadOverrideClass(i32),
    /// Score or confidence not finite.
    #[error("score/confidence must be finite")]
    NonFinite,
    /// `strike` > 255.
    #[error("strike {0} exceeds 255")]
    BadStrike(u32),
    /// `expires_at` not after `created_at`.
    #[error("expires_at must be after created_at")]
    BadLifetime,
    /// Broad prefix without `ADMIN_WIDE`.
    #[error("wide prefix requires override_class ADMIN_WIDE")]
    WideWithoutAdminWide,
    /// `ADMIN_WIDE` without `source == MANUAL`.
    #[error("ADMIN_WIDE requires source MANUAL")]
    AdminWideNotManual,
    /// `ADMIN_WIDE` without `audit_id`.
    #[error("ADMIN_WIDE requires a non-empty audit_id")]
    AdminWideNoAudit,
    /// `ADMIN_WIDE` with `shareable == true`.
    #[error("ADMIN_WIDE must not be shareable")]
    AdminWideShareable,
    /// TTL above the cap for `ADMIN_WIDE`.
    #[error("ADMIN_WIDE TTL {ttl_ms} ms exceeds cap {cap_ms} ms")]
    AdminWideTtl {
        /// Actual TTL.
        ttl_ms: i64,
        /// Cap.
        cap_ms: i64,
    },
    /// Entry belongs to another zone.
    #[error("decision belongs to another zone")]
    ZoneMismatch,
}

/// Limits for validating decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DecisionLimits {
    /// Prefix bounds.
    pub prefix: PrefixLimits,
    /// Maximum TTL (ms) for `ADMIN_WIDE` entries.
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

/// Validated decision.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidDecision {
    /// UUIDv7 (16 bytes).
    pub decision_id: Vec<u8>,
    /// Version of the decision.
    pub version: u64,
    /// Normalized target.
    pub net: IpNet,
    /// Action.
    pub action: Action,
    /// Source.
    pub source: DecisionSource,
    /// Score.
    pub score: f32,
    /// Confidence.
    pub confidence: f32,
    /// Creation time (ms).
    pub created_at_ms: i64,
    /// Expiry time (ms).
    pub expires_at_ms: i64,
    /// Backoff level.
    pub strike: u8,
    /// Width of the target.
    pub class: PrefixClass,
    /// `override_class == ADMIN_WIDE`.
    pub admin_wide: bool,
    /// Audit reference.
    pub audit_id: String,
}

/// `IpPrefix` → `IpNet` (lengths checked, normalized).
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

/// `IpNet` → `IpPrefix` (normalized).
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

/// Validates a decision (details see module documentation and TECH_STACK 6.2).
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
// Signing (master side)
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

/// Signs a snapshot (context `CTX_BLOCKLIST_SNAPSHOT`).
pub fn sign_snapshot(key: &HybridKeyPair, s: &BlocklistSnapshot) -> Result<Signed, BlocklistError> {
    sign_payload(key, CTX_BLOCKLIST_SNAPSHOT, s.encode_to_vec())
}

/// Signs a delta (context `CTX_BLOCKLIST_DELTA`).
pub fn sign_delta(key: &HybridKeyPair, d: &BlocklistDelta) -> Result<Signed, BlocklistError> {
    sign_payload(key, CTX_BLOCKLIST_DELTA, d.encode_to_vec())
}

/// Signs control information (context `CTX_CONTROL_INFO`).
pub fn sign_control(key: &HybridKeyPair, c: &ControlInfo) -> Result<Signed, BlocklistError> {
    sign_payload(key, CTX_CONTROL_INFO, c.encode_to_vec())
}

/// Common check: key_id, size, signature (before decoding).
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
// Blocklist receiver
// ---------------------------------------------------------------------

/// Counters of the receiver (cumulative, only for successful applications).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ReceiverStats {
    /// Individually discarded invalid entries.
    pub discarded_entries: u64,
    /// Entries evicted because of `max_entries`.
    pub evicted_entries: u64,
}

/// State of the list relative to the time.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ListStatus {
    /// No valid state received yet.
    Empty,
    /// Valid.
    Valid,
    /// `valid_until` of the last valid state has expired.
    Expired,
}

#[derive(Debug, Clone)]
struct ListState {
    version: u64,
    valid_until_ms: i64,
    entries: BTreeMap<Vec<u8>, ValidDecision>,
}

/// Receiver state.
#[derive(Debug, Clone, Default)]
pub struct ReceiverState {
    last_accepted_version: u64,
    current: Option<ListState>,
    stats: ReceiverStats,
    /// Master allowlist of the last accepted state.
    allowlist: Vec<IpNet>,
}

/// Reason for rejecting an entry in [`DesiredSet`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RejectReason {
    /// Carving out would exceed the partial-prefix budget.
    TooManyParts,
}

/// An entry was trimmed by protected/allowed addresses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutReport {
    /// Affected decision.
    pub decision_id: Vec<u8>,
    /// Original target.
    pub original: IpNet,
    /// Number of resulting partial prefixes (0 = fully protected).
    pub parts: usize,
}

/// An entry was not enforced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RejectReport {
    /// Affected decision.
    pub decision_id: Vec<u8>,
    /// Target.
    pub target: IpNet,
    /// Reason.
    pub reason: RejectReason,
}

/// Effective block set.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DesiredSet {
    /// `(network, expires_at_ms, decision_id)`.
    pub blocks: Vec<(IpNet, i64, Vec<u8>)>,
    /// Trimmed entries.
    pub cut: Vec<CutReport>,
    /// Rejected entries.
    pub rejected: Vec<RejectReport>,
}

/// Checks and holds the signed blocklist of a zone.
#[derive(Debug, Clone)]
pub struct BlocklistReceiver {
    /// Pinned hybrid master key.
    pub pinned_master_key: HybridPublicKey,
    /// Own zone.
    pub zone_id: String,
    /// Validation bounds.
    pub limits: DecisionLimits,
    /// Maximum number of held entries.
    pub max_entries: usize,
    /// Size limit for the signed payload.
    pub max_payload_bytes: usize,
    /// State.
    pub state: ReceiverState,
}

/// Checks the master allowlist from a signed payload (length, prefixes).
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
    /// New receiver without state.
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

    /// Counters.
    #[must_use]
    pub fn stats(&self) -> ReceiverStats {
        self.state.stats
    }

    /// Last accepted version (rollback protection).
    #[must_use]
    pub fn last_accepted_version(&self) -> u64 {
        self.state.last_accepted_version
    }

    /// Version of the current state.
    #[must_use]
    pub fn current_version(&self) -> Option<u64> {
        self.state.current.as_ref().map(|c| c.version)
    }

    /// `valid_until` of the current state (Unix milliseconds).
    #[must_use]
    pub fn valid_until_ms(&self) -> Option<i64> {
        self.state.current.as_ref().map(|c| c.valid_until_ms)
    }

    /// Status at time `now_ms`.
    #[must_use]
    pub fn status(&self, now_ms: i64) -> ListStatus {
        match &self.state.current {
            None => ListStatus::Empty,
            Some(c) if c.valid_until_ms > now_ms => ListStatus::Valid,
            Some(_) => ListStatus::Expired,
        }
    }

    /// Entries of the current state; empty if there is no state. Also delivered after
    /// `valid_until` (see [`Self::status`]). Entries with an expired TTL are included and
    /// are only filtered in [`Self::desired_blocks`].
    #[must_use]
    pub fn current_entries(&self) -> Vec<&ValidDecision> {
        self.state
            .current
            .as_ref()
            .map_or_else(Vec::new, |c| c.entries.values().collect())
    }

    /// Master allowlist of the zone from the last accepted state (without built-in
    /// protected networks). Remains in effect even after `valid_until` has expired:
    /// expired states do not cancel the protective effect.
    #[must_use]
    pub fn master_allowlist(&self) -> &[IpNet] {
        &self.state.allowlist
    }

    /// `base` plus the master allowlist: set that is never blocked.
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

    /// Applies a signed snapshot (replaces the state).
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

    /// Applies a signed delta.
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

    /// Effective block set at time `now_ms`.
    ///
    /// Only `BLOCK` with `expires_at > now`, also from an expired state; `ALLOW` takes
    /// precedence, `protected` (never-block/allowlist) is carved out,
    /// `OBSERVE` is never enforced. `max_parts` is the total budget for
    /// partial prefixes produced by carving out.
    #[must_use]
    pub fn desired_blocks(
        &self,
        now_ms: i64,
        protected: &ProtectedSet,
        max_parts: usize,
    ) -> DesiredSet {
        let mut out = DesiredSet::default();
        let entries = self.current_entries();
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
// Dry-run control information
// ---------------------------------------------------------------------

/// Own identity for binding the target switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TargetRef {
    /// Client ID.
    Client(String),
    /// Bouncer ID.
    Bouncer(String),
}

/// Local dry-run switch (configuration; only root/enforcer changes it).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LocalDryRun {
    /// Switched on.
    pub enabled: bool,
    /// Optional local time limit (monotonic time).
    pub until: Option<Instant>,
}

/// Source of an effective dry run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunSource {
    /// Local switch.
    Local,
    /// Master-global.
    MasterGlobal,
    /// Zone.
    Zone,
    /// Target (client/bouncer).
    Target,
    /// No valid control frame has ever been accepted (fail-safe: until then no
    /// new blocks).
    AwaitingControl,
}

/// Alarm in dry-run status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DryRunAlarm {
    /// `valid_until` of the control information has expired, master unreachable;
    /// the last valid state remains in effect.
    ControlExpired,
}

/// Effective dry run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunStatus {
    /// Dry run in effect (OR combination).
    pub active: bool,
    /// Contributing sources.
    pub sources: Vec<DryRunSource>,
    /// Alarm, if any.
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

/// State of the control information receiver.
#[derive(Debug, Clone, Default)]
pub struct ControlState {
    last_accepted_version: u64,
    current: Option<ActiveControl>,
}

/// Checks and holds the signed dry-run control information.
#[derive(Debug, Clone)]
pub struct ControlReceiver {
    /// Pinned hybrid master key.
    pub pinned_master_key: HybridPublicKey,
    /// Own zone.
    pub zone_id: String,
    /// Own target identity.
    pub own_target: TargetRef,
    /// Size limit for the signed payload.
    pub max_payload_bytes: usize,
    /// State.
    pub state: ControlState,
}

impl ControlReceiver {
    /// New receiver without state.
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

    /// Applies signed control information. `now_wall_ms` is only used for checking
    /// `valid_until` on receipt; deadlines afterwards run via `now_monotonic`.
    /// On errors the state remains unchanged.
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

    /// Effective dry run. As long as no valid control frame has ever been accepted,
    /// fail-safe dry run applies ([`DryRunSource::AwaitingControl`]). Expiry times
    /// (`until_ms`) are checked against "signed master time + monotonic time elapsed
    /// since receipt"; an expired deliberate deadline only switches off this switch.
    /// If `valid_until` expires and the master is unreachable, the last valid state
    /// remains in place and [`DryRunAlarm::ControlExpired`] is raised. If the master
    /// is reachable, the state likewise remains in place (no switch to live enforcement
    /// merely because the signature validity has expired), without an alarm.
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
        assert_eq!(r.current_entries().len(), 1);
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
        // correct key_id, but signature from the foreign key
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
        // and vice versa: snapshot context for delta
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
        // valid state expires later: stays stored, is not delivered
        r.apply_snapshot(
            &sign_snapshot(
                &key,
                &snapshot(1, vec![body(1, "192.0.2.1/32", Action::Block)]),
            )
            .unwrap(),
            NOW,
        )
        .unwrap();
        assert_eq!(r.current_entries().len(), 1);
        assert_eq!(r.status(NOW + 60_000), ListStatus::Expired);
        // the expired state still delivers its entries until their own expiry (NOW + 100s)
        assert_eq!(
            r.desired_blocks(NOW + 60_000, &ProtectedSet::new(), 10)
                .blocks
                .len(),
            1
        );
        assert!(r
            .desired_blocks(NOW + 100_000, &ProtectedSet::new(), 10)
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
        let e = r.current_entries();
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
        assert_eq!(r.current_entries().len(), 1);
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
            .current_entries()
            .iter()
            .map(|d| d.decision_id[0])
            .collect();
        assert_eq!(ids, vec![2, 3]);
        assert_eq!(r.stats().evicted_entries, 1);
    }

    // ----- Dry run -----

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
        // Nothing set: off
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
        // A bouncer ID of the same value does not bind to a client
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
        // Wall clock on receipt arbitrary (only the valid_until check)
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
        // forged (foreign key), wrong context, rollback: state remains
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
        // Manipulation: additional network in the signed bytes, old signature.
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
        // Invalid allowlist (/0) in the delta: rejected, state unchanged.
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
        // Exactly the upper limit is permitted.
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
