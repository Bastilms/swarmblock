//! Shared runtime state of the master: store, identity, bus, sessions,
//! allowlists, limiters and the evaluation states per zone.
//!
//! The functional parts are in `signals` (signal processing/decisions),
//! `service` (gRPC), `admin` (administration functions) and `jobs`.

use std::collections::{BTreeMap, HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::num::NonZeroU32;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, RwLock, RwLockReadGuard};

use governor::clock::DefaultClock;
use governor::state::keyed::DefaultKeyedStateStore;
use governor::{Quota, RateLimiter};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use swarmblock_core::blocklist::{DecisionLimits, DEFAULT_MAX_PAYLOAD_BYTES};
use swarmblock_core::net::{normalize_ip, normalize_net, PrefixLimits, ProtectedSet};
use swarmblock_core::scoring::{ClientInfo, ScoreBoard, TrustLedger, ZonePolicy};
use swarmblock_proto::v1::{
    target_dry_run, Action, BlocklistSnapshot, ControlInfo, DecisionBody, DryRunSetting,
    TargetDryRun,
};
use tokio::sync::{watch, Mutex as AsyncMutex, RwLock as AsyncRwLock};

use crate::allowlist::{overlapping_nets, Allowlists};
use crate::bus::{BroadcastBus, DecisionBus, DeltaEvent};
use crate::clock::Clock;
use crate::config::{MasterConfig, ServiceConfig};
use crate::error::MasterError;
use crate::identity::MasterIdentity;
use crate::own_addresses::{OwnAddressState, SystemOwnAddresses};
use crate::peer::PeerHub;
use crate::sessions::SessionRegistry;
use crate::store::{
    AccessStore, AllowlistStore, ApiTokenStore, AuditLog, Change, ClientKind, ClientStatus,
    ClientStore, CommunityStore, DecisionStore, Millis, NewAuditEvent, PeerDecisionStore,
    PeerStore, ReplayStore, RevocationStore, StateStore, StrikeStore, TokenStore, UserStore,
    ZoneStore,
};

/// State key: master-wide dry run (JSON).
pub const STATE_DRY_RUN_MASTER: &str = "dry_run_master";

/// All store capabilities that the master needs.
pub trait MasterStore:
    ZoneStore
    + ClientStore
    + RevocationStore
    + DecisionStore
    + StrikeStore
    + ReplayStore
    + AuditLog
    + StateStore
    + ApiTokenStore
    + UserStore
    + AllowlistStore
    + PeerStore
    + PeerDecisionStore
    + CommunityStore
    + AccessStore
    + TokenStore
    + Send
    + Sync
    + 'static
{
}

impl<T> MasterStore for T where
    T: ZoneStore
        + ClientStore
        + RevocationStore
        + DecisionStore
        + StrikeStore
        + ReplayStore
        + AuditLog
        + StateStore
        + ApiTokenStore
        + UserStore
        + AllowlistStore
        + PeerStore
        + PeerDecisionStore
        + CommunityStore
        + AccessStore
        + TokenStore
        + Send
        + Sync
        + 'static
{
}

type KeyedLimiter = RateLimiter<String, DefaultKeyedStateStore<String>, DefaultClock>;

/// From this number of tracked keys on, the limiters are cleaned up.
const LIMITER_CLEANUP_THRESHOLD: usize = 10_000;
/// Maximum number of tracked reporters per counting key.
pub(crate) const MAX_REPORTERS_PER_KEY: usize = 32;
/// Validity of the cached number of active clients.
const ACTIVE_CLIENTS_TTL_MS: Millis = 10_000;
/// Maximum number of remembered client addresses.
const MAX_CLIENT_IPS: usize = 100_000;
/// Minimum interval between two reports due to discarded client addresses.
const CLIENT_IP_OVERFLOW_THROTTLE_MS: Millis = 60 * 1000;
/// Width of a statistics bucket for signal counters.
const STATS_BUCKET_MS: Millis = 10 * 60 * 1000;
/// Retention of the signal counters in memory.
pub const STATS_RETENTION_MS: Millis = 24 * 60 * 60 * 1000;
/// Maximum number of different counting keys (zone, client, scenario).
const MAX_STATS_KEYS: usize = 50_000;

/// Signal counters per (zone, client, scenario): buckets `(start, count)`.
type SignalStats = HashMap<(String, String, String), VecDeque<(Millis, u32)>>;

/// Persisted master dry run.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DryRunState {
    /// Switched on.
    pub enabled: bool,
    /// Expiry time (Unix milliseconds).
    pub until: Option<Millis>,
}

impl From<DryRunState> for DryRunSetting {
    fn from(s: DryRunState) -> Self {
        Self {
            enabled: s.enabled,
            until_ms: if s.enabled { s.until } else { None },
        }
    }
}

/// Earlier report of a client for a counting key (for trust confirmations).
#[derive(Debug, Clone)]
pub(crate) struct Reporter {
    pub info: ClientInfo,
    pub at: i64,
}

/// Bounded window of seen `signal_id`s of a client (time and count).
#[derive(Debug, Default)]
pub(crate) struct SeenSignals {
    ids: HashSet<[u8; 16]>,
    order: std::collections::VecDeque<([u8; 16], Millis)>,
}

impl SeenSignals {
    /// Records the ID; `false` if it was already seen in the window (duplicate).
    pub(crate) fn insert(
        &mut self,
        id: [u8; 16],
        now: Millis,
        window_ms: Millis,
        capacity: usize,
    ) -> bool {
        self.expire(now, window_ms);
        if self.ids.contains(&id) {
            return false;
        }
        while self.order.len() >= capacity {
            if let Some((old, _)) = self.order.pop_front() {
                self.ids.remove(&old);
            } else {
                break;
            }
        }
        self.ids.insert(id);
        self.order.push_back((id, now));
        true
    }

    /// Removes entries that are older than the window.
    pub(crate) fn expire(&mut self, now: Millis, window_ms: Millis) {
        while let Some((id, at)) = self.order.front().copied() {
            if now.saturating_sub(at) < window_ms {
                break;
            }
            self.order.pop_front();
            self.ids.remove(&id);
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.order.is_empty()
    }
}

/// Alarms of address changes are written at most once per (zone, client, address); the
/// remembered set is bounded.
pub(crate) const MAX_ALARMED_ADDRESSES: usize = 100_000;
/// Covering checks of a changed client address: at most one per client and this interval.
pub(crate) const ADDRESS_CHECK_INTERVAL_MS: Millis = 10 * 60_000;
/// `alarm.client_address_changed` audit entries: at most one per client and hour.
pub(crate) const ADDRESS_AUDIT_INTERVAL_MS: Millis = 3_600_000;
/// Changed addresses whose covering check was skipped by the interval, remembered per client
/// (the most recent ones; they are checked at the next free slot).
pub(crate) const MAX_SKIPPED_ADDRESSES: usize = 16;
/// Skipped covering checks of one client within an hour above which one aggregated audit entry
/// (`alarm.client_address_checks_skipped`) is written.
pub(crate) const SKIPPED_CHECKS_AUDIT_THRESHOLD: u64 = 10;
/// Alarm of a failing retry: at most once per scope and this interval while it keeps failing.
pub(crate) const RETRY_ALARM_INTERVAL_MS: Millis = 24 * 3_600_000;
/// Retroactive adjustments of DNS-resolved peer addresses per endpoint and hour.
pub(crate) const DNS_ADJUST_PER_HOUR: usize = 16;
/// A resolved peer address is admitted to retroactive adjustment only once it was first seen
/// this long ago (and was seen again in the next consecutive refresh).
pub(crate) const DNS_ADMIT_MIN_AGE_MS: Millis = 30 * 60_000;
/// Retry backoff of a failed adjustment scope: the first delay, doubled per further failure,
/// and the maximum delay.
pub(crate) const RETRY_BACKOFF_BASE_MS: Millis = 10 * 60_000;
pub(crate) const RETRY_BACKOFF_MAX_MS: Millis = 6 * 3_600_000;
/// Remembered `admin_wide` keep alarms (see `kept_alarms`).
pub(crate) const MAX_KEPT_ALARMS: usize = 100_000;
/// One hour in milliseconds (window of the DNS adjustment cap).
const HOUR_MS: Millis = 3_600_000;

/// Retroactively adjusted DNS addresses of one peer endpoint and the times of the adjustments.
#[derive(Debug, Default)]
pub(crate) struct DnsAdjustBudget {
    /// Addresses in the adjustment set (they stay while the name resolves to them).
    pub adjusted: Vec<IpAddr>,
    /// Times (Unix ms) of the adjustments of the last hour, one per address.
    pub stamps: VecDeque<Millis>,
    /// Time of the last `alarm.peer_address_adjust_capped` (at most one per hour).
    pub capped_alarm_at: Option<Millis>,
}

/// Backoff before the next run of a failed scope after `failures` failed runs: the base delay,
/// doubled per further failure, at most [`RETRY_BACKOFF_MAX_MS`].
pub(crate) fn retry_backoff_ms(failures: u32) -> Millis {
    let shift = failures.saturating_sub(1).min(20);
    RETRY_BACKOFF_BASE_MS
        .saturating_mul(1_i64 << shift)
        .min(RETRY_BACKOFF_MAX_MS)
}

/// Outcome of the DNS rule for one endpoint (see `plan_dns_adjustments`).
pub(crate) struct DnsPlan {
    endpoint: String,
    chosen: Vec<IpAddr>,
    capped: usize,
    capped_alarm: bool,
}

/// Retry state of one failed scope.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetryState {
    /// Failed runs of the scope so far.
    pub failures: u32,
    /// Earliest time of the next run.
    pub next_at: Millis,
}

/// Failed scopes of one kind of adjustment, each with its own backoff. The key `None` is the
/// global scope (for never-block runs: all zones).
#[derive(Debug, Default)]
pub(crate) struct DirtyScope {
    targets: BTreeMap<Option<String>, RetryState>,
    /// Time of the last retry-failure alarm per target (kept across the retries of the target).
    alarmed_at: BTreeMap<Option<String>, Millis>,
}

impl DirtyScope {
    /// Marks `zone` as failed (`None`: global) after a run that is not a retry. A new entry
    /// starts with one failure. An existing entry keeps its failure count, and its next run is
    /// at most one base backoff away, so a new failure is not held back by an old backoff.
    pub(crate) fn mark(&mut self, zone: Option<&str>, now: Millis) {
        let soonest = now.saturating_add(retry_backoff_ms(1));
        self.targets
            .entry(zone.map(str::to_owned))
            .and_modify(|s| s.next_at = s.next_at.min(soonest))
            .or_insert(RetryState {
                failures: 1,
                next_at: soonest,
            });
    }

    /// Records a failed retry of `zone` after `failures` failed runs in total. Returns whether
    /// an alarm is due: at the first retry failure of the scope, then once per
    /// [`RETRY_ALARM_INTERVAL_MS`] while it keeps failing.
    pub(crate) fn record_failure(
        &mut self,
        zone: Option<&str>,
        failures: u32,
        now: Millis,
    ) -> bool {
        let key = zone.map(str::to_owned);
        self.targets.insert(
            key.clone(),
            RetryState {
                failures,
                next_at: now.saturating_add(retry_backoff_ms(failures)),
            },
        );
        let due = match self.alarmed_at.get(&key) {
            None => true,
            Some(at) => now.saturating_sub(*at) >= RETRY_ALARM_INTERVAL_MS,
        };
        if due {
            self.alarmed_at.insert(key, now);
        }
        due
    }

    /// Forgets the alarm state of `zone` after its retry succeeded: a later failure alarms again.
    pub(crate) fn forget_alarm(&mut self, zone: Option<&str>) {
        self.alarmed_at.remove(&zone.map(str::to_owned));
    }

    /// Puts a taken target back (see [`TakenRetries`]). An existing entry keeps the earlier
    /// next run and the higher failure count.
    fn restore(&mut self, zone: Option<&str>, state: RetryState) {
        self.targets
            .entry(zone.map(str::to_owned))
            .and_modify(|s| {
                s.next_at = s.next_at.min(state.next_at);
                s.failures = s.failures.max(state.failures);
            })
            .or_insert(state);
    }

    /// Removes the targets whose retry is due at `now` and returns them with their failure
    /// counts. With `global_covers_zones` (never-block runs) a due global target is a full pass
    /// over all zones: the zone entries are then covered by it and dropped.
    pub(crate) fn take_due(
        &mut self,
        now: Millis,
        global_covers_zones: bool,
    ) -> Vec<(Option<String>, u32)> {
        let due: Vec<Option<String>> = self
            .targets
            .iter()
            .filter(|(_, s)| s.next_at <= now)
            .map(|(z, _)| z.clone())
            .collect();
        let mut out = Vec::new();
        for zone in due {
            if let Some(state) = self.targets.remove(&zone) {
                out.push((zone, state.failures));
            }
        }
        if global_covers_zones && out.iter().any(|(z, _)| z.is_none()) {
            self.targets.clear();
            out.retain(|(z, _)| z.is_none());
        }
        out
    }
}

/// Pending re-runs of the adjustments after a failure (retry job).
#[derive(Debug, Default)]
pub(crate) struct PendingAdjust {
    pub never_block: DirtyScope,
    pub allowlist: DirtyScope,
}

/// Retry targets taken out of [`PendingAdjust`] for one retry pass. A target is finished when
/// its run has been handled ([`Self::finish`], after a failure is recorded again). Targets still
/// open when the guard is dropped (a panic, or an aborted task) are put back, due at `now`, so
/// the next pass retries them with their failure count.
pub(crate) struct TakenRetries<'a> {
    pending: &'a Mutex<PendingAdjust>,
    now: Millis,
    /// Open targets: (never-block scope, zone, failure count).
    open: Vec<(bool, Option<String>, u32)>,
}

impl<'a> TakenRetries<'a> {
    /// Takes the given targets (zone, failure count) of both scopes as open.
    pub(crate) fn new(
        pending: &'a Mutex<PendingAdjust>,
        now: Millis,
        allowlist: &[(Option<String>, u32)],
        never_block: &[(Option<String>, u32)],
    ) -> Self {
        let open = allowlist
            .iter()
            .map(|(z, f)| (false, z.clone(), *f))
            .chain(never_block.iter().map(|(z, f)| (true, z.clone(), *f)))
            .collect();
        Self { pending, now, open }
    }

    /// Marks a target as handled.
    pub(crate) fn finish(&mut self, never_block: bool, zone: Option<&str>) {
        if let Some(i) = self
            .open
            .iter()
            .position(|(n, z, _)| *n == never_block && z.as_deref() == zone)
        {
            self.open.remove(i);
        }
    }
}

impl Drop for TakenRetries<'_> {
    fn drop(&mut self) {
        if self.open.is_empty() {
            return;
        }
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (never_block, zone, failures) in self.open.drain(..) {
            let state = RetryState {
                failures,
                next_at: self.now,
            };
            let scope = if never_block {
                &mut pending.never_block
            } else {
                &mut pending.allowlist
            };
            scope.restore(zone.as_deref(), state);
        }
    }
}

/// Key of the confirmed address of a client in `master_state`.
fn confirmed_addr_key(zone_id: &str, client_id: &str) -> String {
    format!("confirmed_client_addr:{zone_id}:{client_id}")
}

/// Key of the open address alarm of a client in `master_state`.
fn open_alarm_key(zone_id: &str, client_id: &str) -> String {
    format!("client_address_alarm:{zone_id}:{client_id}")
}

/// Rate limit state of the address changes of one client (see `check_address_change`).
#[derive(Debug, Default)]
pub(crate) struct AddressChangeBudget {
    /// Time of the last covering check (`None`: none yet).
    last_check: Option<Millis>,
    /// Address of the last covering check (or the confirmed address that was taken as checked).
    /// Set only after a successful check, so a skipped or failed check stays pending until a
    /// later session runs it.
    checked_addr: Option<IpAddr>,
    /// Changed addresses whose covering check was skipped since the last audit entry.
    skipped_checks: u64,
    /// Hour (Unix ms, start of the hour) of the last audit entry.
    audited_hour: Option<Millis>,
    /// Alarms of changed addresses that were not audited since the last audit entry.
    suppressed_addresses: u64,
    /// Changed addresses whose covering check was skipped by the interval, oldest first, at most
    /// [`MAX_SKIPPED_ADDRESSES`]. Checked at the next free slot, even when the client is back at
    /// `checked_addr`. In memory only: not carried over a restart.
    skipped_addrs: VecDeque<IpAddr>,
    /// Skipped addresses dropped from `skipped_addrs` since the last aggregated audit entry
    /// (`alarm.client_address_checks_skipped`), which reports and resets it.
    dropped_skipped: u64,
    /// Start of the hour of `skips_this_hour`.
    skip_hour: Option<Millis>,
    /// Skipped covering checks in the hour starting at `skip_hour`.
    skips_this_hour: u64,
    /// Hour of the last `alarm.client_address_checks_skipped` audit entry.
    skip_audited_hour: Option<Millis>,
}

impl AddressChangeBudget {
    /// Counts one skipped covering check at `now`. Returns the count of the hour when the
    /// aggregated audit entry is due: once per hour, when the count exceeds
    /// [`SKIPPED_CHECKS_AUDIT_THRESHOLD`].
    fn count_skip(&mut self, now: Millis) -> Option<u64> {
        let hour = now - now.rem_euclid(ADDRESS_AUDIT_INTERVAL_MS);
        if self.skip_hour != Some(hour) {
            self.skip_hour = Some(hour);
            self.skips_this_hour = 0;
        }
        self.skips_this_hour += 1;
        if self.skips_this_hour > SKIPPED_CHECKS_AUDIT_THRESHOLD
            && self.skip_audited_hour != Some(hour)
        {
            self.skip_audited_hour = Some(hour);
            return Some(self.skips_this_hour);
        }
        None
    }
}

/// Appends `ip` as the most recent entry of `list`, without duplicates. At most
/// [`MAX_SKIPPED_ADDRESSES`] entries are kept; the oldest are dropped. Returns the number of
/// dropped addresses.
pub(crate) fn remember_skipped(list: &mut VecDeque<IpAddr>, ip: IpAddr) -> u64 {
    list.retain(|x| *x != ip);
    list.push_back(ip);
    let mut dropped = 0;
    while list.len() > MAX_SKIPPED_ADDRESSES {
        list.pop_front();
        dropped += 1;
    }
    dropped
}

/// What an address check of a client does (see `check_address_change`).
enum AddressSlot {
    /// Nothing to do.
    Nothing,
    /// Interval not passed: the change was remembered. Carries the aggregated audit values if
    /// due: the skipped checks of the hour and the addresses dropped since the last entry.
    Skipped(Option<(u64, u64)>),
    /// Covering checks of these addresses now; `old` is the last checked address before.
    Check {
        old: Option<IpAddr>,
        targets: Vec<IpAddr>,
    },
}

/// Evaluation state of a zone.
pub(crate) struct ZoneRuntime {
    pub policy: ZonePolicy,
    pub board: ScoreBoard,
    pub ledger: TrustLedger,
    pub seeded: HashSet<String>,
    pub dirty: HashSet<String>,
    pub reporters: HashMap<IpNet, BTreeMap<String, Reporter>>,
    /// Seen `signal_id`s per client (dedup).
    pub seen_signals: HashMap<String, SeenSignals>,
    pub active_clients: Option<(u32, Millis)>,
}

/// Result of recording a client address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum ClientIpInsert {
    /// Newly recorded or changed.
    Changed,
    /// Unchanged.
    Unchanged,
    /// Table full: the address was discarded.
    Dropped,
}

/// Records `ip` under `key` as long as the table has not reached `cap` entries.
pub(crate) fn insert_client_ip(
    map: &mut HashMap<(String, String), IpAddr>,
    cap: usize,
    key: (String, String),
    ip: IpAddr,
) -> ClientIpInsert {
    if map.len() >= cap && !map.contains_key(&key) {
        return ClientIpInsert::Dropped;
    }
    let ip = normalize_ip(ip);
    if map.insert(key, ip) == Some(ip) {
        ClientIpInsert::Unchanged
    } else {
        ClientIpInsert::Changed
    }
}

/// Counter of discarded client addresses since the last report.
#[derive(Debug, Default)]
pub(crate) struct ClientIpOverflow {
    dropped: u64,
    last_report: Option<Millis>,
}

impl ClientIpOverflow {
    /// Is a report now due (at least one discard and the throttle interval elapsed)?
    pub(crate) fn report_due(&self, now: Millis) -> bool {
        if self.dropped == 0 {
            return false;
        }
        match self.last_report {
            None => true,
            Some(at) => now.saturating_sub(at) >= CLIENT_IP_OVERFLOW_THROTTLE_MS,
        }
    }
}

/// Splits `host:port` (IPv6 literals in square brackets); `None` for other forms.
pub(crate) fn split_host_port(endpoint: &str) -> Option<(&str, u16)> {
    let (host, port) = endpoint.rsplit_once(':')?;
    let port = port.parse().ok()?;
    let host = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    (!host.is_empty()).then_some((host, port))
}

/// Admin and management networks (`admin_networks` and `admin_source_nets`), deduplicated.
/// A network with prefix length 0 (wildcard) is NOT taken over: otherwise everything would be
/// protected. Networks broader than the absolute admin floor (IPv4 /16, IPv6 /32) are
/// likewise not taken over (otherwise e.g. `0.0.0.0/1` would protect half the world from
/// blocks). The default is empty (no wildcard default); loopback is built in anyway.
/// The list only serves to protect against blocks (never-block).
pub(crate) fn admin_protected_nets(cfg: &MasterConfig) -> Result<Vec<IpNet>, MasterError> {
    let conv = |e: crate::config::ConfigError| MasterError::Invalid(e.to_string());
    let mut nets = cfg.admin_networks().map_err(conv)?;
    nets.extend(cfg.admin_source_nets().map_err(conv)?);
    let mut out = Vec::new();
    for n in nets {
        let n = normalize_net(n);
        if n.prefix_len() == 0 {
            tracing::warn!(net = %n, "wildcard admin network is not treated as protected");
            continue;
        }
        let floor = match n {
            IpNet::V4(_) => PrefixLimits::ABS_FLOOR_V4,
            IpNet::V6(_) => PrefixLimits::ABS_FLOOR_V6,
        };
        if n.prefix_len() < floor {
            tracing::warn!(
                net = %n,
                floor,
                "admin network wider than the absolute admin floor is not treated as protected"
            );
            continue;
        }
        if !out.contains(&n) {
            out.push(n);
        }
    }
    Ok(out)
}

/// Upper limit of resolved addresses per peer endpoint (protection against bloated responses).
pub(crate) const MAX_PEER_ADDRS_PER_ENDPOINT: usize = 16;

/// Time limit per name resolution of a peer endpoint.
pub(crate) const PEER_LOOKUP_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(5);

/// Origin of a hit in the infrastructure set (never-block without allowlist).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InfraKind {
    /// Own address of the master host (interface address or default gateway). Takes precedence
    /// over the other kinds, so that rejections name it as "own address". The peer cannot know
    /// it, so no trust is deducted.
    Own,
    /// Admin/management network or IP literal of a peer endpoint: configured by the master itself.
    Configured,
    /// Address from the name resolution of a peer endpoint: can be influenced by the DNS operator.
    Resolved,
}

/// Assigns a hit to the infrastructure. Configured networks take precedence, so that a
/// hit on an own network never counts as a resolved endpoint.
pub(crate) fn classify_infra_hit(
    net: &IpNet,
    configured: &[IpNet],
    resolved: &[IpNet],
) -> Option<InfraKind> {
    let hits = |list: &[IpNet]| list.iter().any(|n| n.contains(net) || net.contains(n));
    if hits(configured) {
        Some(InfraKind::Configured)
    } else if hits(resolved) {
        Some(InfraKind::Resolved)
    } else {
        None
    }
}

/// Result of [`filter_peer_addrs`].
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct FilteredPeerAddrs {
    /// Remaining addresses (without duplicates, at most [`MAX_PEER_ADDRS_PER_ENDPOINT`]).
    pub ips: Vec<IpAddr>,
    /// Discarded, unsuitable addresses (loopback, unspecified, multicast, link-local, broadcast).
    pub rejected: usize,
    /// Truncated addresses above the limit.
    pub truncated: usize,
}

/// Is the address unsuitable as a protection target for peer endpoints?
fn unsuitable_peer_addr(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_link_local()
                || v4.is_broadcast()
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Link-local fe80::/10 (Rust stable has no method for it).
                || (v6.segments()[0] & 0xffc0) == 0xfe80
        }
    }
}

/// Filters the addresses returned by name resolution of a peer endpoint:
/// unsuitable addresses are discarded, duplicates removed (order remains
/// preserved), and the list limited to [`MAX_PEER_ADDRS_PER_ENDPOINT`].
pub(crate) fn filter_peer_addrs(addrs: impl IntoIterator<Item = IpAddr>) -> FilteredPeerAddrs {
    let mut out = FilteredPeerAddrs::default();
    for raw in addrs {
        let ip = normalize_ip(raw);
        if unsuitable_peer_addr(ip) {
            out.rejected += 1;
        } else if !out.ips.contains(&ip) {
            out.ips.push(ip);
        }
    }
    if out.ips.len() > MAX_PEER_ADDRS_PER_ENDPOINT {
        out.truncated = out.ips.len() - MAX_PEER_ADDRS_PER_ENDPOINT;
        out.ips.truncate(MAX_PEER_ADDRS_PER_ENDPOINT);
    }
    out
}

/// Holds the flag of a running name resolution (or retry run); releases it on drop.
pub(crate) struct PeerRefreshGuard(Arc<AtomicBool>);

/// Sets the flag if no run is active. `None` if a run is already in progress. Used for the name
/// resolution of the peer endpoints and for the retry run of the pending adjustments.
pub(crate) fn begin_peer_refresh(flag: &Arc<AtomicBool>) -> Option<PeerRefreshGuard> {
    flag.compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
        .ok()
        .map(|_| PeerRefreshGuard(Arc::clone(flag)))
}

impl Drop for PeerRefreshGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::Release);
    }
}

/// Shared state (shared behind `Arc`).
pub struct MasterState<S> {
    /// Persistence.
    pub store: Arc<S>,
    /// Cryptographic identity.
    pub identity: Arc<MasterIdentity>,
    /// Master ID.
    pub master_id: String,
    /// Service configuration.
    pub cfg: ServiceConfig,
    allow_lists: RwLock<Allowlists>,
    /// Configured known services (`[[known_services]]`); the adopted state is in the store.
    pub(crate) known_services: Vec<crate::config::KnownServiceConfig>,
    /// Clock.
    pub clock: Arc<dyn Clock>,
    /// Decision bus.
    pub bus: Arc<dyn DecisionBus>,
    /// Running streams/calls.
    pub sessions: SessionRegistry,
    /// Peering (master-to-master): peer image, sessions, counters.
    pub peers: Arc<PeerHub>,
    /// Access master role (accounts, aggregation).
    pub access: crate::access::AccessRuntime,
    /// Validation limits for decisions.
    pub limits: DecisionLimits,
    pub(crate) zones: Mutex<HashMap<String, ZoneRuntime>>,
    pub(crate) decide_lock: AsyncMutex<()>,
    /// Serializes `PUT /allowlist` (save, apply, signal) and the startup adjustment.
    /// Write side: every effective allowlist change (persist, apply, version bump, signal).
    /// Read side: snapshot building and catch-up deltas. This way the version and the
    /// allowlist of a sent message always belong to the same state.
    pub(crate) allowlist_lock: AsyncRwLock<()>,
    pub(crate) client_ips: Mutex<HashMap<(String, String), IpAddr>>,
    /// Admin/management networks (never block).
    admin_nets: Vec<IpNet>,
    /// Resolved addresses of the peer endpoints with host names (key: `host:port`).
    peer_addrs: Mutex<HashMap<String, Vec<IpAddr>>>,
    /// Is a name resolution of the peer endpoints currently running (no overlap)?
    peer_addr_busy: Arc<AtomicBool>,
    /// Addresses of active clients that an administrator confirmed (approval or
    /// `protect-address`). Only these protect existing blocks; see [`Self::adjust_nets_for`].
    confirmed_client_ips: Mutex<HashMap<(String, String), IpAddr>>,
    /// Open address alarms: the current address of a client changed and active blocks
    /// cover it. Cleared by a confirmation or by a change without covering blocks.
    open_address_alarms: Mutex<HashMap<(String, String), IpAddr>>,
    /// Address alarms already written (zone, client, address). Bounded by
    /// [`MAX_ALARMED_ADDRESSES`]; the set is reset when full (in memory only).
    alarmed_addresses: Mutex<HashSet<(String, String, IpAddr)>>,
    /// Rate limits of the address change checks and audit entries per client (in memory).
    address_budgets: Mutex<HashMap<(String, String), AddressChangeBudget>>,
    /// Resolved addresses per peer endpoint at the previous refresh, with the time each was
    /// first seen (DNS rule: adjustment only for addresses seen in two consecutive refreshes and
    /// first seen at least [`DNS_ADMIT_MIN_AGE_MS`] ago).
    peer_addr_prev: Mutex<HashMap<String, Vec<(IpAddr, Millis)>>>,
    /// DNS-resolved peer addresses that were adjusted retroactively, per endpoint, with the
    /// times of the adjustments (hourly cap, see [`DNS_ADJUST_PER_HOUR`]).
    peer_addr_adjusted: Mutex<HashMap<String, DnsAdjustBudget>>,
    /// `admin_wide` keep alarms written: (decision, trigger and cause). At most one each;
    /// bounded by [`MAX_KEPT_ALARMS`] (reset when full, in memory only).
    pub(crate) kept_alarms: Mutex<HashSet<(Vec<u8>, String)>>,
    /// Scopes whose adjustment failed and wait for the retry job.
    pub(crate) pending_adjust: Mutex<PendingAdjust>,
    /// Is a retry run of the pending adjustments currently running (no overlap)?
    pub(crate) retry_busy: Arc<AtomicBool>,
    /// Is a prune run currently running (no overlap)?
    pub(crate) prune_busy: Arc<AtomicBool>,
    /// Clients in status `active` (zone, client).
    active_client_keys: Mutex<HashSet<(String, String)>>,
    /// Latest enforcer report per client, from heartbeats (memory only).
    pub enforcer_reports: crate::enforcer_report::EnforcerReports,
    /// Return-cut tasks running per client (see [`Self::spawn_return_cut`]). The value is the
    /// address a further return was requested for while the task runs (`None`: none). At most
    /// one task per client; in memory only.
    return_cuts: Arc<ReturnCutMap>,
    /// Discarded client addresses (for the throttled report).
    client_ip_overflow: Mutex<ClientIpOverflow>,
    /// Own addresses of the master host (interfaces and default gateways), never blocked in
    /// any zone. See [`crate::own_addresses`].
    pub(crate) own_addresses: Mutex<OwnAddressState>,
    signal_stats: Mutex<SignalStats>,
    pub(crate) push_limiter: KeyedLimiter,
    pub(crate) verify_limiter: KeyedLimiter,
    pub(crate) abuse_limiter: KeyedLimiter,
    /// Validity of newly issued client/bouncer certificates (also on renewal).
    pub client_cert_validity: std::time::Duration,
    /// For reissuing the server certificate (job).
    pub server_cert_issuer: crate::identity::ServerCertIssuer,
    control_tx: watch::Sender<u64>,
    shutdown_tx: watch::Sender<bool>,
}

impl<S> std::fmt::Debug for MasterState<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MasterState")
            .field("master_id", &self.master_id)
            .finish_non_exhaustive()
    }
}

fn per_minute_limiter(per_minute: u32, burst: u32) -> Result<KeyedLimiter, MasterError> {
    let rate = NonZeroU32::new(per_minute)
        .ok_or_else(|| MasterError::Invalid("rate limit is 0".into()))?;
    let burst =
        NonZeroU32::new(burst).ok_or_else(|| MasterError::Invalid("burst limit is 0".into()))?;
    Ok(RateLimiter::keyed(
        Quota::per_minute(rate).allow_burst(burst),
    ))
}

impl<S: MasterStore> MasterState<S> {
    /// Creates the state with its own in-process bus.
    pub fn new(
        store: Arc<S>,
        identity: Arc<MasterIdentity>,
        cfg: &MasterConfig,
        clock: Arc<dyn Clock>,
    ) -> Result<Arc<Self>, MasterError> {
        let bus: Arc<dyn DecisionBus> = Arc::new(BroadcastBus::new(cfg.service.bus_capacity));
        Self::with_bus(store, identity, cfg, clock, bus)
    }

    /// Creates the state with a given bus.
    pub fn with_bus(
        store: Arc<S>,
        identity: Arc<MasterIdentity>,
        cfg: &MasterConfig,
        clock: Arc<dyn Clock>,
        bus: Arc<dyn DecisionBus>,
    ) -> Result<Arc<Self>, MasterError> {
        let svc = cfg.service.clone();
        let admin_nets = admin_protected_nets(cfg)?;
        let allow = Allowlists::from_config(&cfg.allowlist).map_err(MasterError::Invalid)?;
        let limits = DecisionLimits {
            prefix: svc.prefix_limits()?,
            admin_wide_max_ttl_ms: i64::try_from(svc.admin_wide_max_ttl.as_millis())
                .unwrap_or(i64::MAX),
        };
        let push_limiter = per_minute_limiter(svc.push_per_minute, svc.push_burst)?;
        let verify_limiter = per_minute_limiter(svc.verify_per_minute, svc.verify_burst)?;
        let abuse_limiter: KeyedLimiter = RateLimiter::keyed(
            Quota::with_period(svc.abuse_report_interval)
                .ok_or_else(|| MasterError::Invalid("abuse_report_interval is 0".into()))?,
        );
        let hub = PeerHub::new(cfg, identity.signing_key.clone(), clock.clone());
        let file = cfg
            .community
            .allowlist_nets()
            .map_err(|e| MasterError::Invalid(e.to_string()))?;
        hub.reload_community_allow(&file, &[]);
        if cfg.community.enabled && cfg.community.allowlist_unconfigured() {
            tracing::warn!(
                "community is enabled but neither [community] allowlist nor allowlist_file is \
                 set: only the built-in list of reserved/private networks protects against \
                 cutting off search engines, CDNs, root servers and large resolvers"
            );
        }
        Ok(Arc::new(Self {
            store,
            master_id: cfg.master_id.clone(),
            cfg: svc,
            allow_lists: RwLock::new(allow),
            known_services: cfg.known_services.clone(),
            peers: Arc::new(hub),
            access: crate::access::AccessRuntime::new(cfg)?,
            identity,
            clock,
            bus,
            sessions: SessionRegistry::new(),
            limits,
            zones: Mutex::new(HashMap::new()),
            decide_lock: AsyncMutex::new(()),
            allowlist_lock: AsyncRwLock::new(()),
            client_ips: Mutex::new(HashMap::new()),
            admin_nets,
            peer_addrs: Mutex::new(HashMap::new()),
            peer_addr_busy: Arc::new(AtomicBool::new(false)),
            confirmed_client_ips: Mutex::new(HashMap::new()),
            open_address_alarms: Mutex::new(HashMap::new()),
            alarmed_addresses: Mutex::new(HashSet::new()),
            address_budgets: Mutex::new(HashMap::new()),
            peer_addr_prev: Mutex::new(HashMap::new()),
            peer_addr_adjusted: Mutex::new(HashMap::new()),
            kept_alarms: Mutex::new(HashSet::new()),
            pending_adjust: Mutex::new(PendingAdjust::default()),
            retry_busy: Arc::new(AtomicBool::new(false)),
            prune_busy: Arc::new(AtomicBool::new(false)),
            active_client_keys: Mutex::new(HashSet::new()),
            enforcer_reports: crate::enforcer_report::EnforcerReports::new(),
            return_cuts: Arc::new(Mutex::new(HashMap::new())),
            client_ip_overflow: Mutex::new(ClientIpOverflow::default()),
            own_addresses: Mutex::new(OwnAddressState::new(Arc::new(SystemOwnAddresses))),
            signal_stats: Mutex::new(HashMap::new()),
            push_limiter,
            verify_limiter,
            abuse_limiter,
            client_cert_validity: cfg.cert_validity_client,
            server_cert_issuer: crate::identity::ServerCertIssuer::from_config(cfg),
            control_tx: watch::channel(0).0,
            shutdown_tx: watch::channel(false).0,
        }))
    }

    /// Current time of the master clock.
    #[must_use]
    pub fn now(&self) -> Millis {
        self.clock.now_millis()
    }

    /// `valid_until` for messages that are issued now.
    #[must_use]
    pub fn valid_until(&self, now: Millis) -> Millis {
        now.saturating_add(i64::try_from(self.cfg.blocklist_valid_for.as_millis()).unwrap_or(0))
    }

    pub(crate) fn zones(&self) -> MutexGuard<'_, HashMap<String, ZoneRuntime>> {
        self.zones
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    fn client_ips(&self) -> MutexGuard<'_, HashMap<(String, String), IpAddr>> {
        self.client_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Appends an audit event (errors are only logged). Only for
    /// system events; security-relevant write operations use
    /// [`Self::audit_checked`].
    pub async fn audit(
        &self,
        actor: &str,
        action: &str,
        target: Option<String>,
        details: serde_json::Value,
    ) -> Option<i64> {
        self.audit_checked(actor, action, target, details)
            .await
            .ok()
    }

    /// Appends an audit event; an error is returned (fail-closed:
    /// the action requiring audit may then not be executed).
    pub async fn audit_checked(
        &self,
        actor: &str,
        action: &str,
        target: Option<String>,
        details: serde_json::Value,
    ) -> Result<i64, crate::error::MasterError> {
        let ev = NewAuditEvent {
            at: self.now(),
            actor: actor.to_owned(),
            action: action.to_owned(),
            target,
            details,
        };
        self.store.append(&ev).await.map_err(|e| {
            tracing::error!(error = %e, action, "audit write failed");
            crate::error::MasterError::from(e)
        })
    }

    /// Publishes a new or changed decision on the bus.
    pub async fn publish_upsert(&self, zone_id: &str, body: DecisionBody) {
        let ev = DeltaEvent {
            zone_id: zone_id.to_owned(),
            change: Change::Upsert(body),
        };
        if let Err(e) = self.bus.publish(zone_id, ev).await {
            tracing::error!(error = %e, "bus publish failed");
        }
    }

    /// Publishes the removal of a decision on the bus.
    pub async fn publish_remove(&self, zone_id: &str, decision_id: Vec<u8>, version: u64) {
        let ev = DeltaEvent {
            zone_id: zone_id.to_owned(),
            change: Change::Remove {
                decision_id,
                version,
            },
        };
        if let Err(e) = self.bus.publish(zone_id, ev).await {
            tracing::error!(error = %e, "bus publish failed");
        }
    }

    /// Signals all streams to re-check the control information.
    pub fn bump_control(&self) {
        self.control_tx.send_modify(|v| *v = v.wrapping_add(1));
    }

    /// Observer for changes of the control information.
    #[must_use]
    pub fn control_watch(&self) -> watch::Receiver<u64> {
        self.control_tx.subscribe()
    }

    /// Starts the shutdown: ends all streams.
    pub fn begin_shutdown(&self) {
        self.shutdown_tx.send_replace(true);
    }

    /// Observer for the shutdown.
    #[must_use]
    pub fn shutdown_watch(&self) -> watch::Receiver<bool> {
        self.shutdown_tx.subscribe()
    }

    /// Remembers the last seen address of a client (protection of own IPs).
    /// Returns `true` if the remembered address has changed (the caller
    /// then persists it).
    ///
    /// If the table is full (`MAX_CLIENT_IPS`), the address is discarded. Then
    /// this client is NOT protected against blocks (own-client protection is missing)
    /// until there is room again. The caller then calls [`Self::report_client_ip_overflow`].
    pub fn note_client_ip(&self, zone_id: &str, client_id: &str, ip: IpAddr) -> bool {
        let key = (zone_id.to_owned(), client_id.to_owned());
        let outcome = insert_client_ip(&mut self.client_ips(), MAX_CLIENT_IPS, key, ip);
        match outcome {
            ClientIpInsert::Changed => true,
            ClientIpInsert::Unchanged => false,
            ClientIpInsert::Dropped => {
                self.client_ip_overflow
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .dropped += 1;
                false
            }
        }
    }

    /// Records the address of an authenticated client (see [`Self::note_client_ip`]).
    /// Returns whether the address changed.
    ///
    /// A changed address protects only NEW blocks. Existing blocks covering it are not changed:
    /// if active blocks of the zone cover the new address, an alarm is written (audit and
    /// warning, at most once per client and address) and the address stays open until an
    /// administrator confirms it ([`Self::set_confirmed_address`], `protect-address`). The
    /// session path takes no allowlist lock; the database is only read on a check.
    ///
    /// A check is also run for an address that differs from the last checked one, so a change
    /// skipped by the rate limit is still checked by the next session once the interval has
    /// passed (see [`Self::check_address_change`]).
    pub async fn client_ip_seen(
        self: &Arc<Self>,
        zone_id: &str,
        client_id: &str,
        ip: IpAddr,
    ) -> bool {
        let changed = self.note_client_ip(zone_id, client_id, ip);
        if changed || self.address_check_pending(zone_id, client_id, ip) {
            self.check_address_change(zone_id, client_id, ip, changed)
                .await;
        }
        changed
    }

    /// Is a covering check still owed for this client: its last checked address is another one,
    /// or changed addresses were skipped by the interval and not checked yet?
    fn address_check_pending(&self, zone_id: &str, client_id: &str, ip: IpAddr) -> bool {
        self.address_budgets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .is_some_and(|b| b.checked_addr != Some(ip) || !b.skipped_addrs.is_empty())
    }

    /// Current address of an active or pending client, as seen at its last session.
    pub(crate) fn client_ip(&self, zone_id: &str, client_id: &str) -> Option<IpAddr> {
        self.client_ips()
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .copied()
    }

    /// Confirmed address of a client (see [`Self::adjust_nets_for`]).
    pub(crate) fn confirmed_address(&self, zone_id: &str, client_id: &str) -> Option<IpAddr> {
        self.confirmed_client_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .copied()
    }

    /// Open address alarm of a client: the address for which active blocks cover a changed
    /// client address and no administrator has confirmed it yet.
    #[must_use]
    pub fn open_address_alarm(&self, zone_id: &str, client_id: &str) -> Option<IpAddr> {
        self.open_address_alarms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&(zone_id.to_owned(), client_id.to_owned()))
            .copied()
    }

    /// Alarm and bookkeeping for a client address that is not checked yet (`changed`: the
    /// address was just recorded as new). Blocks are not changed here, except that blocks
    /// covering the confirmed address are cut (see below).
    ///
    /// Rate limits (per client, in memory): a covering check runs at most once per
    /// [`ADDRESS_CHECK_INTERVAL_MS`]. A changed address seen inside the interval is counted and
    /// remembered (at most [`MAX_SKIPPED_ADDRESSES`], the most recent kept). The first session
    /// after the interval checks the remembered addresses and the current one, also when the
    /// client is back at the last checked address.
    ///
    /// - A covering address that is the confirmed address of the client is not alarmed: the
    ///   blocks covering it are cut in a spawned task (trigger `client_address_returned`), since
    ///   the administrator confirmed it.
    /// - Any other covering address raises an alarm (warning, and audit entry at most once per
    ///   client and hour, see below). Only the current address sets the open alarm; a
    ///   remembered address is named in its alarm entry only.
    ///
    /// At most one `alarm.client_address_changed` audit entry is written per client and hour
    /// ([`ADDRESS_AUDIT_INTERVAL_MS`]); the alarms of the other addresses in that hour are
    /// counted and reported in the next entry. More than [`SKIPPED_CHECKS_AUDIT_THRESHOLD`]
    /// skipped checks within one hour write one `alarm.client_address_checks_skipped` entry.
    async fn check_address_change(
        self: &Arc<Self>,
        zone_id: &str,
        client_id: &str,
        ip: IpAddr,
        changed: bool,
    ) {
        if self.confirmed_address(zone_id, client_id) == Some(ip) {
            // Confirmed address: an alarm for it is closed.
            self.set_open_alarm(zone_id, client_id, None).await;
        }
        let now = self.now();
        let key = (zone_id.to_owned(), client_id.to_owned());
        let (old, targets) = match self.take_address_slot(&key, ip, changed, now) {
            AddressSlot::Nothing => return,
            AddressSlot::Skipped(audit) => {
                if let Some((skipped_in_hour, dropped)) = audit {
                    self.audit_skipped_checks(zone_id, client_id, skipped_in_hour, dropped)
                        .await;
                }
                return;
            }
            AddressSlot::Check { old, targets } => (old, targets),
        };
        let mut counts = Vec::with_capacity(targets.len());
        for target in &targets {
            match self.covering_block_count(zone_id, *target).await {
                Ok(n) => counts.push((*target, n)),
                Err(e) => {
                    tracing::error!(zone = zone_id, client = client_id, error = %e, "cannot check the blocks covering a changed client address");
                    // Not checked: the addresses stay owed for the next free slot.
                    self.requeue_address_checks(&key, &targets);
                    return;
                }
            }
        }
        self.address_budgets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .entry(key)
            .or_default()
            .checked_addr = Some(ip);
        for (target, covering) in counts {
            // Checked after the counts were read, right before any alarm is set: a concurrent
            // confirmation of the address must not leave an alarm behind.
            if self.confirmed_address(zone_id, client_id) == Some(target) {
                // Only the address the client is at now is returned to. A confirmed address that
                // is merely remembered from a skipped check protects nothing (ADR-0016).
                if covering > 0 && target == ip {
                    self.spawn_return_cut(zone_id, client_id, target);
                }
                continue;
            }
            if target == ip {
                self.set_open_alarm(zone_id, client_id, (covering > 0).then_some(ip))
                    .await;
            }
            if covering > 0 {
                self.raise_address_alarm(zone_id, client_id, target, covering, old, target != ip)
                    .await;
            }
        }
    }

    /// Decides under the budget lock what an address check does (see `check_address_change`).
    fn take_address_slot(
        &self,
        key: &(String, String),
        ip: IpAddr,
        changed: bool,
        now: Millis,
    ) -> AddressSlot {
        let mut budgets = self
            .address_budgets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let budget = budgets.entry(key.clone()).or_default();
        let at_checked = budget.checked_addr == Some(ip);
        if at_checked && budget.skipped_addrs.is_empty() {
            return AddressSlot::Nothing;
        }
        let too_soon = budget
            .last_check
            .is_some_and(|at| now >= at && now - at < ADDRESS_CHECK_INTERVAL_MS);
        if too_soon {
            if !changed || at_checked {
                return AddressSlot::Nothing;
            }
            budget.skipped_checks += 1;
            budget.dropped_skipped += remember_skipped(&mut budget.skipped_addrs, ip);
            let skipped_in_hour = budget.count_skip(now);
            let audit = skipped_in_hour.map(|n| (n, std::mem::take(&mut budget.dropped_skipped)));
            return AddressSlot::Skipped(audit);
        }
        budget.last_check = Some(now);
        let mut targets: Vec<IpAddr> = budget.skipped_addrs.drain(..).collect();
        if !at_checked && !targets.contains(&ip) {
            targets.push(ip);
        }
        AddressSlot::Check {
            old: budget.checked_addr,
            targets,
        }
    }

    /// Puts addresses whose check failed back as remembered addresses.
    fn requeue_address_checks(&self, key: &(String, String), targets: &[IpAddr]) {
        let mut budgets = self
            .address_budgets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let budget = budgets.entry(key.clone()).or_default();
        for ip in targets {
            budget.dropped_skipped += remember_skipped(&mut budget.skipped_addrs, *ip);
        }
    }

    /// Alarm for a changed client address that active blocks cover. At most once per client and
    /// address (`alarmed_addresses`), and at most one audit entry per client and hour. `skipped`:
    /// the address was remembered from a skipped check, not the current one.
    async fn raise_address_alarm(
        &self,
        zone_id: &str,
        client_id: &str,
        ip: IpAddr,
        covering: usize,
        old: Option<IpAddr>,
        skipped: bool,
    ) {
        let first_time = {
            let mut seen = self
                .alarmed_addresses
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if seen.len() >= MAX_ALARMED_ADDRESSES {
                seen.clear();
            }
            seen.insert((zone_id.to_owned(), client_id.to_owned(), ip))
        };
        if !first_time {
            return;
        }
        let now = self.now();
        let old = old.map(|p| normalize_ip(p).to_string());
        tracing::warn!(
            zone = zone_id,
            client = client_id,
            new_address = %normalize_ip(ip),
            affected = covering,
            skipped_check = skipped,
            "ALARM: client address changed and active blocks cover the new address; existing blocks are kept until an administrator confirms the address"
        );
        let hour = now - now.rem_euclid(ADDRESS_AUDIT_INTERVAL_MS);
        let (skipped_checks, suppressed_addresses) = {
            let mut budgets = self
                .address_budgets
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let budget = budgets
                .entry((zone_id.to_owned(), client_id.to_owned()))
                .or_default();
            if budget.audited_hour == Some(hour) {
                budget.suppressed_addresses += 1;
                return;
            }
            budget.audited_hour = Some(hour);
            (
                std::mem::take(&mut budget.skipped_checks),
                std::mem::take(&mut budget.suppressed_addresses),
            )
        };
        self.audit(
            "system",
            "alarm.client_address_changed",
            Some(format!("{zone_id}/{client_id}")),
            serde_json::json!({
                "zone": zone_id,
                "client_id": client_id,
                "old_address": old,
                "new_address": normalize_ip(ip).to_string(),
                "skipped_check": skipped,
                "affected_decisions": covering,
                "checks_skipped_since_last_entry": skipped_checks,
                "addresses_not_audited_since_last_entry": suppressed_addresses,
            }),
        )
        .await;
    }

    /// Aggregated audit entry: the skipped covering checks of a client exceeded the threshold
    /// within one hour (written once per client and hour, also without an alarm).
    /// `dropped`: the skipped addresses that fell out of the memory since the previous entry of
    /// this kind (`addresses_dropped_since_last_entry`); they are not checked.
    async fn audit_skipped_checks(
        &self,
        zone_id: &str,
        client_id: &str,
        skipped_in_hour: u64,
        dropped: u64,
    ) {
        tracing::warn!(
            zone = zone_id,
            client = client_id,
            skipped_in_hour,
            dropped,
            "client address checks were skipped by the rate limit more than the threshold within one hour"
        );
        self.audit(
            "system",
            "alarm.client_address_checks_skipped",
            Some(format!("{zone_id}/{client_id}")),
            serde_json::json!({
                "zone": zone_id,
                "client_id": client_id,
                "skipped_checks_in_hour": skipped_in_hour,
                "addresses_dropped_since_last_entry": dropped,
                "threshold": SKIPPED_CHECKS_AUDIT_THRESHOLD,
            }),
        )
        .await;
    }

    /// Cuts the blocks that cover the confirmed address `ip` of a client, in its own task, so
    /// that the session does not wait for the write lock of the adjustment. Audited with the
    /// trigger `client_address_returned`. A failure is reported; the adjustment marks the zone
    /// for the retry job.
    ///
    /// At most one such task per client: a return requested while a task runs is recorded and
    /// the task runs one more pass for it when its pass is done, so no return is lost.
    fn spawn_return_cut(self: &Arc<Self>, zone_id: &str, client_id: &str, ip: IpAddr) {
        let ip = normalize_ip(ip);
        let key = (zone_id.to_owned(), client_id.to_owned());
        {
            let mut cuts = self
                .return_cuts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(pending) = cuts.get_mut(&key) {
                *pending = Some(ip);
                tracing::debug!(
                    zone = zone_id,
                    client = client_id,
                    "return cut already running; the return is checked after its pass"
                );
                return;
            }
            cuts.insert(key.clone(), None);
        }
        // The guard is created before the task: its entry is removed even if the task is
        // dropped before it has run.
        let guard = ReturnCutGuard::new(Arc::clone(&self.return_cuts), key.clone());
        let st = Arc::clone(self);
        tokio::spawn(drive_return_cuts(guard, ip, move |target| {
            let st = Arc::clone(&st);
            let (zone, client) = (key.0.clone(), key.1.clone());
            async move { st.return_cut_pass(&zone, &client, target).await }
        }));
    }

    /// One return cut for the confirmed address `ip` of a client (see [`Self::spawn_return_cut`]).
    /// Runs under `allowlist_lock` (write side) and checks again, under the lock, that the client
    /// is active and still at `ip` as its confirmed address. Otherwise nothing is changed: the
    /// removal, suspension or confirmation of another address may have happened after the spawn.
    async fn return_cut_pass(self: &Arc<Self>, zone_id: &str, client_id: &str, ip: IpAddr) {
        let _allow_guard = self.allowlist_lock.write().await;
        let at_confirmed = self.confirmed_address(zone_id, client_id).map(normalize_ip) == Some(ip);
        let at_current = self.client_ip(zone_id, client_id).map(normalize_ip) == Some(ip);
        if !self.client_is_active(zone_id, client_id) || !at_confirmed || !at_current {
            tracing::debug!(
                zone = zone_id,
                client = client_id,
                "return cut skipped: the client is not active or not at its confirmed address"
            );
            return;
        }
        let net = IpNet::from(ip);
        let cause = serde_json::json!({
            "client_id": client_id,
            "address": ip.to_string(),
        });
        if let Err(e) = self
            .apply_never_block_added_locked(
                Some(zone_id),
                &[net],
                "client_address_returned",
                &cause,
                "system",
            )
            .await
        {
            self.report_never_block_failure("system", "client_address_returned", &e.to_string())
                .await;
        }
    }

    /// Is the client in status `active` (see [`Self::set_client_active`])?
    pub(crate) fn client_is_active(&self, zone_id: &str, client_id: &str) -> bool {
        self.active_client_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .contains(&(zone_id.to_owned(), client_id.to_owned()))
    }

    /// Number of active block decisions of `zone_id` that cover `ip` (indexed prefilter in the
    /// store, then the decisions are counted).
    ///
    /// # Errors
    /// Reading the decisions failed.
    pub async fn covering_block_count(
        &self,
        zone_id: &str,
        ip: IpAddr,
    ) -> Result<usize, MasterError> {
        let net = IpNet::from(normalize_ip(ip));
        let rows = self
            .store
            .active_decisions_overlapping(zone_id, self.now(), &net)
            .await?;
        Ok(rows
            .iter()
            .filter(|d| d.action == i32::from(Action::Block))
            .count())
    }

    /// Sets (or clears) the open address alarm of a client and persists it. A failed write is
    /// logged; the alarm stays in memory.
    async fn set_open_alarm(&self, zone_id: &str, client_id: &str, ip: Option<IpAddr>) {
        let key = (zone_id.to_owned(), client_id.to_owned());
        {
            let mut alarms = self
                .open_address_alarms
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let current = alarms.get(&key).copied();
            if current == ip {
                return;
            }
            match ip {
                Some(ip) => alarms.insert(key, ip),
                None => alarms.remove(&key),
            };
        }
        let value = ip.map(|i| normalize_ip(i).to_string()).unwrap_or_default();
        if let Err(e) = self
            .store
            .set_state(&open_alarm_key(zone_id, client_id), &value)
            .await
        {
            tracing::error!(zone = zone_id, client = client_id, error = %e, "cannot persist the client address alarm");
        }
    }

    /// Sets the confirmed address of a client (`None`: none) and persists it. A confirmed
    /// address protects existing blocks while the client is at it (see
    /// [`Self::confirmed_client_nets`]). The open alarm is closed only if it is for the
    /// confirmed address; an alarm for another address stays open.
    ///
    /// # Errors
    /// Writing the state failed (the value is in memory anyway; after a restart it is missing,
    /// which protects fewer addresses).
    pub(crate) async fn set_confirmed_address(
        &self,
        zone_id: &str,
        client_id: &str,
        ip: Option<IpAddr>,
    ) -> Result<(), MasterError> {
        let key = (zone_id.to_owned(), client_id.to_owned());
        let ip = ip.map(normalize_ip);
        {
            let mut confirmed = self
                .confirmed_client_ips
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match ip {
                Some(ip) => confirmed.insert(key.clone(), ip),
                None => confirmed.remove(&key),
            };
        }
        let value = ip.map(|i| i.to_string()).unwrap_or_default();
        self.store
            .set_state(&confirmed_addr_key(zone_id, client_id), &value)
            .await?;
        let Some(confirmed_ip) = ip else {
            return Ok(());
        };
        let closed = {
            let mut alarms = self
                .open_address_alarms
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if alarms.get(&key) == Some(&confirmed_ip) {
                alarms.remove(&key);
                true
            } else {
                false
            }
        };
        if closed {
            self.store
                .set_state(&open_alarm_key(zone_id, client_id), "")
                .await?;
        }
        Ok(())
    }

    /// Drops the in-memory and persisted address state of a removed client: the confirmed
    /// address, the open alarm, the rate limits and the written alarms. The address itself is
    /// dropped by [`Self::forget_client_ip`].
    ///
    /// # Errors
    /// Deleting the persisted keys failed (the in-memory state is dropped anyway).
    pub(crate) async fn forget_client_address_state(
        &self,
        zone_id: &str,
        client_id: &str,
    ) -> Result<(), MasterError> {
        let key = (zone_id.to_owned(), client_id.to_owned());
        self.confirmed_client_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        self.open_address_alarms
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        self.address_budgets
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(&key);
        self.alarmed_addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|(z, c, _)| !(z == zone_id && c == client_id));
        self.store
            .delete_state(&confirmed_addr_key(zone_id, client_id))
            .await?;
        self.store
            .delete_state(&open_alarm_key(zone_id, client_id))
            .await?;
        Ok(())
    }

    /// Reports discarded client addresses: alarm, audit and metric, at most once per
    /// minute. Without a new discard nothing happens.
    pub async fn report_client_ip_overflow(&self) {
        let now = self.now();
        let dropped = {
            let mut st = self
                .client_ip_overflow
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !st.report_due(now) {
                return;
            }
            let n = st.dropped;
            st.dropped = 0;
            st.last_report = Some(now);
            n
        };
        tracing::error!(
            dropped,
            cap = MAX_CLIENT_IPS,
            "ALARM: client address table is full; addresses of further clients are not protected"
        );
        crate::metrics::client_ip_overflow(dropped);
        self.audit(
            "system",
            "alarm.client_ip_overflow",
            None,
            serde_json::json!({ "dropped": dropped, "cap": MAX_CLIENT_IPS }),
        )
        .await;
    }

    /// Records that a client is in status `active` (or no longer is).
    pub(crate) fn set_client_active(&self, zone_id: &str, client_id: &str, active: bool) {
        let mut keys = self
            .active_client_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let key = (zone_id.to_owned(), client_id.to_owned());
        if active {
            keys.insert(key);
        } else {
            keys.remove(&key);
        }
    }

    /// Networks that the master never blocks, besides the allowlists: admin/management networks
    /// and the addresses of the peer endpoints (IP literals directly, host names from the
    /// cache of the name resolution).
    pub(crate) fn infra_nets(&self) -> Vec<IpNet> {
        let (mut out, resolved) = self.infra_parts();
        out.extend(resolved);
        out.extend(self.own_protected_nets());
        out
    }

    /// Infrastructure networks split: (configured by the master = admin networks and
    /// IP literals of the peer endpoints, from name resolution).
    fn infra_parts(&self) -> (Vec<IpNet>, Vec<IpNet>) {
        let mut configured = self.admin_nets.clone();
        let mut resolved_nets = Vec::new();
        let resolved = self
            .peer_addrs
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for p in self.peers.registry.all() {
            let Some((host, _)) = split_host_port(&p.endpoint) else {
                continue;
            };
            match host.parse::<IpAddr>() {
                Ok(ip) => configured.push(IpNet::from(normalize_ip(ip))),
                Err(_) => {
                    if let Some(ips) = resolved.get(&p.endpoint) {
                        resolved_nets.extend(ips.iter().map(|ip| IpNet::from(*ip)));
                    }
                }
            }
        }
        (configured, resolved_nets)
    }

    /// Where does a hit of the infrastructure set come from? `None`: no hit.
    pub(crate) fn infra_hit_kind(&self, net: &IpNet) -> Option<InfraKind> {
        if self.own_overlaps(net) {
            return Some(InfraKind::Own);
        }
        let (configured, resolved) = self.infra_parts();
        classify_infra_hit(net, &configured, &resolved)
    }

    /// Reason why the master never blocks `net` in `zone` (allowlists, admin/peer networks,
    /// active clients of the zone); `None` if none applies. The labels correspond to the
    /// rejection reasons on input.
    pub(crate) fn never_block_reason(&self, zone_id: &str, net: &IpNet) -> Option<&'static str> {
        if self.allow().overlaps(zone_id, net) {
            return Some("allowlisted");
        }
        if self.own_overlaps(net) {
            return Some("own_address");
        }
        if self.infra_overlaps(net) {
            return Some("never_block");
        }
        let own = self
            .active_client_nets_where(|z| z == zone_id)
            .iter()
            .any(|n| n.contains(net) || net.contains(n));
        own.then_some("own_client")
    }

    /// Addresses of active clients whose zone allows `keep`.
    fn active_client_nets_where(&self, keep: impl Fn(&str) -> bool) -> Vec<IpNet> {
        let keys = self
            .active_client_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let ips = self.client_ips();
        keys.iter()
            .filter(|(z, _)| keep(z))
            .filter_map(|k| ips.get(k))
            .map(|ip| IpNet::from(*ip))
            .collect()
    }

    /// Does the network overlap an admin network or peer endpoint?
    pub(crate) fn infra_overlaps(&self, net: &IpNet) -> bool {
        self.infra_nets()
            .iter()
            .any(|n| n.contains(net) || net.contains(n))
    }

    /// Does the network overlap the address of an active client (of any zone)?
    pub(crate) fn active_client_overlaps_any_zone(&self, net: &IpNet) -> bool {
        self.active_client_nets_where(|_| true)
            .iter()
            .any(|n| n.contains(net) || net.contains(n))
    }

    /// Networks that protect EXISTING blocks in `zone` (adjustments and allowlist planning):
    /// allowlists, admin networks and literal peer endpoints, the resolved peer addresses that
    /// passed the DNS rule, and the confirmed addresses of active clients of the zone. Not part
    /// of it: unconfirmed client addresses and resolved peer addresses that are still new. The
    /// set for NEW blocks is [`Self::never_block_nets_for`].
    pub(crate) fn adjust_nets_for(&self, allow: &Allowlists, zone_id: &str) -> Vec<IpNet> {
        let mut out = allow.protected_nets(zone_id);
        out.extend(self.infra_parts().0);
        out.extend(self.own_adjust_nets());
        out.extend(self.dns_adjusted_nets());
        out.extend(self.confirmed_client_nets(zone_id));
        out
    }

    /// Resolved peer addresses that the DNS rule admitted to adjustments.
    fn dns_adjusted_nets(&self) -> Vec<IpNet> {
        self.peer_addr_adjusted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .values()
            .flat_map(|b| b.adjusted.iter().map(|ip| IpNet::from(*ip)))
            .collect()
    }

    /// Confirmed addresses of the active clients of `zone_id`, while the client is at them.
    /// A confirmation of an address the client has moved away from stays stored (a return needs
    /// no new confirmation), but protects nothing meanwhile.
    fn confirmed_client_nets(&self, zone_id: &str) -> Vec<IpNet> {
        let keys = self
            .active_client_keys
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let current = self.client_ips();
        let confirmed = self
            .confirmed_client_ips
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        keys.iter()
            .filter(|(z, _)| z == zone_id)
            .filter_map(|k| {
                let ip = confirmed.get(k)?;
                (current.get(k) == Some(ip)).then(|| IpNet::from(*ip))
            })
            .collect()
    }

    /// Everything the master additionally never blocks besides the allowlists, for a zone:
    /// admin/management networks, peer endpoints and addresses of active clients of the zone.
    pub(crate) fn never_block_extra(&self, zone_id: &str) -> Vec<IpNet> {
        let mut out = self.infra_nets();
        out.extend(self.active_client_nets_where(|z| z == zone_id));
        out
    }

    /// Set that the master never blocks (allowlists of the zone plus [`Self::never_block_extra`]).
    /// Basis for carving out manual blocks.
    #[must_use]
    pub fn never_block_set(&self, zone_id: &str) -> ProtectedSet {
        self.never_block_set_for(&self.allow(), zone_id)
    }

    /// As [`Self::never_block_set`], with the allowlists `allow` instead of the installed ones
    /// (for planning a change before it is installed).
    pub(crate) fn never_block_set_for(&self, allow: &Allowlists, zone_id: &str) -> ProtectedSet {
        let mut set = ProtectedSet::default();
        for n in self.never_block_nets_for(allow, zone_id) {
            set.insert(n);
        }
        set
    }

    /// The networks of [`Self::never_block_set_for`] as a list.
    pub(crate) fn never_block_nets_for(&self, allow: &Allowlists, zone_id: &str) -> Vec<IpNet> {
        let mut out = allow.protected_nets(zone_id);
        out.extend(self.never_block_extra(zone_id));
        out
    }

    /// The entered networks from [`Self::never_block_set`] that cut `net`
    /// (for reporting carved-out ranges).
    #[must_use]
    pub fn never_block_overlapping(&self, zone_id: &str, net: &IpNet) -> Vec<IpNet> {
        let mut all = self.allow().protected_nets(zone_id);
        all.extend(self.never_block_extra(zone_id));
        overlapping_nets(&all, net)
    }

    /// Starts the name resolution of the peer endpoints, if no run is active.
    /// The guard releases the flag on drop (also on panic).
    pub(crate) fn try_begin_peer_refresh(&self) -> Option<PeerRefreshGuard> {
        begin_peer_refresh(&self.peer_addr_busy)
    }

    /// Starts a retry run of the pending adjustments, if none is running.
    pub(crate) fn try_begin_retry(&self) -> Option<PeerRefreshGuard> {
        begin_peer_refresh(&self.retry_busy)
    }

    /// Starts a prune run, if none is running.
    pub(crate) fn try_begin_prune(&self) -> Option<PeerRefreshGuard> {
        begin_peer_refresh(&self.prune_busy)
    }

    /// Renews the cache of the resolved peer host names. A failed resolution
    /// attempt (also a timeout) keeps the last known addresses (warning in the log).
    /// Per endpoint [`PEER_LOOKUP_TIMEOUT`] applies; the addresses are filtered by
    /// [`filter_peer_addrs`] and limited.
    /// Returns the number of host names that were resolved.
    pub async fn refresh_peer_addresses(&self) -> Result<usize, MasterError> {
        let endpoints: Vec<String> = self
            .peers
            .registry
            .all()
            .iter()
            .map(|p| p.endpoint.clone())
            .collect();
        let mut resolved: Vec<(String, Vec<IpAddr>)> = Vec::new();
        let mut seen = HashSet::new();
        for ep in &endpoints {
            let Some((host, port)) = split_host_port(ep) else {
                continue;
            };
            if host.parse::<IpAddr>().is_ok() || !seen.insert(ep.clone()) {
                continue;
            }
            let lookup =
                tokio::time::timeout(PEER_LOOKUP_TIMEOUT, tokio::net::lookup_host((host, port)))
                    .await;
            match lookup {
                Ok(Ok(addrs)) => {
                    let filtered = filter_peer_addrs(addrs.map(|a| a.ip()));
                    if filtered.rejected > 0 {
                        tracing::warn!(endpoint = %ep, rejected = filtered.rejected, "ignored unsuitable peer addresses (loopback, unspecified, multicast, link-local, broadcast)");
                    }
                    if filtered.truncated > 0 {
                        tracing::warn!(endpoint = %ep, max = MAX_PEER_ADDRS_PER_ENDPOINT, truncated = filtered.truncated, "peer endpoint resolved to too many addresses; cache truncated");
                    }
                    if filtered.ips.is_empty() {
                        tracing::warn!(endpoint = %ep, "peer endpoint resolved to no usable address; keeping last known");
                    } else {
                        resolved.push((ep.clone(), filtered.ips));
                    }
                }
                Ok(Err(e)) => {
                    tracing::warn!(endpoint = %ep, error = %e, "cannot resolve peer endpoint; keeping last known addresses");
                }
                Err(_) => {
                    tracing::warn!(endpoint = %ep, timeout_secs = PEER_LOOKUP_TIMEOUT.as_secs(), "peer endpoint resolution timed out; keeping last known addresses");
                }
            }
        }
        let count = resolved.len();
        self.apply_resolved_peer_addrs(&endpoints, resolved).await?;
        Ok(count)
    }

    /// Replaces the cache of resolved peer addresses by `resolved` (endpoints not in
    /// `endpoints` are dropped; endpoints missing from `resolved` keep their last cache).
    ///
    /// The cache protects NEW blocks at once. Existing blocks are adjusted only for addresses
    /// that the DNS rule admits: an address must be seen in two consecutive refreshes and must
    /// have been first seen at least [`DNS_ADMIT_MIN_AGE_MS`] ago, and at most
    /// [`DNS_ADJUST_PER_HOUR`] addresses per endpoint and hour are adjusted. Addresses beyond
    /// that cap are not adjusted and raise an alarm, at most one per endpoint and hour. Literal
    /// IP endpoints are not affected by this rule (see `on_peer_change`).
    /// Returns whether the set of cached addresses changed (the order of the DNS answer does
    /// not count).
    ///
    /// # Errors
    /// An adjustment failed (the cache is updated anyway; the retry job runs it again).
    pub async fn apply_resolved_peer_addrs(
        &self,
        endpoints: &[String],
        resolved: Vec<(String, Vec<IpAddr>)>,
    ) -> Result<bool, MasterError> {
        let now = self.now();
        let plan = self.plan_dns_adjustments(endpoints, &resolved, now);
        let changed = {
            let mut cache = self
                .peer_addrs
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let before = cache.clone();
            cache.retain(|ep, _| endpoints.contains(ep));
            for (ep, mut ips) in resolved {
                ips.sort();
                ips.dedup();
                cache.insert(ep, ips);
            }
            *cache != before
        };
        let mut first_err = None;
        for DnsPlan {
            endpoint: ep,
            chosen,
            capped,
            capped_alarm,
        } in plan
        {
            if capped_alarm {
                tracing::warn!(endpoint = %ep, capped, max = DNS_ADJUST_PER_HOUR, "ALARM: resolved peer addresses beyond the hourly adjustment cap; new blocks are protected, existing blocks are not adjusted");
                self.audit(
                    "system",
                    "alarm.peer_address_adjust_capped",
                    None,
                    serde_json::json!({
                        "endpoint": ep,
                        "peer_id": self.peer_id_of_endpoint(&ep),
                        "held_back": capped,
                        "max_per_hour": DNS_ADJUST_PER_HOUR,
                    }),
                )
                .await;
            }
            if chosen.is_empty() {
                continue;
            }
            let nets: Vec<IpNet> = chosen.iter().map(|ip| IpNet::from(*ip)).collect();
            let cause = serde_json::json!({
                "peer_id": self.peer_id_of_endpoint(&ep),
                "added_networks": nets.iter().map(ToString::to_string).collect::<Vec<_>>(),
            });
            if let Err(e) = self
                .apply_never_block_added(None, &nets, "peer_address_resolved", &cause, "system")
                .await
            {
                self.report_never_block_failure("system", "peer_address_resolved", &e.to_string())
                    .await;
                first_err.get_or_insert(e);
            }
        }
        match first_err {
            Some(e) => Err(e),
            None => Ok(changed),
        }
    }

    /// Peer ID of the configured peer with this endpoint (for audit causes).
    fn peer_id_of_endpoint(&self, endpoint: &str) -> Option<String> {
        self.peers
            .registry
            .all()
            .iter()
            .find(|p| p.endpoint == endpoint)
            .map(|p| p.peer_id.clone())
    }

    /// DNS rule (see [`Self::apply_resolved_peer_addrs`]). Returns, per endpoint with a
    /// successful resolution, the addresses admitted to retroactive adjustment now, the number
    /// held back by the hourly cap, and whether the cap alarm is due (at most one per endpoint
    /// and hour). Records the addresses and their first-seen times for the next refresh; an
    /// address that is missing from a successful answer loses its first-seen time.
    fn plan_dns_adjustments(
        &self,
        endpoints: &[String],
        resolved: &[(String, Vec<IpAddr>)],
        now: Millis,
    ) -> Vec<DnsPlan> {
        let mut prev = self
            .peer_addr_prev
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut budgets = self
            .peer_addr_adjusted
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let before = std::mem::take(&mut *prev);
        budgets.retain(|ep, _| endpoints.contains(ep));
        let mut out = Vec::new();
        for (ep, ips) in resolved {
            let mut ips = ips.clone();
            ips.sort();
            ips.dedup();
            // Consecutive: the address was in the previous successful answer of this endpoint.
            // A failed resolution in between leaves no record, so it does not count.
            let seen_before = before.get(ep).cloned().unwrap_or_default();
            let first_seen =
                |ip: &IpAddr| seen_before.iter().find(|(p, _)| p == ip).map(|(_, at)| *at);
            prev.insert(
                ep.clone(),
                ips.iter()
                    .map(|ip| (*ip, first_seen(ip).unwrap_or(now)))
                    .collect(),
            );
            let budget = budgets.entry(ep.clone()).or_default();
            budget.adjusted.retain(|ip| ips.contains(ip));
            budget.stamps.retain(|t| now.saturating_sub(*t) < HOUR_MS);
            let mut chosen = Vec::new();
            let mut capped = 0;
            for ip in &ips {
                let Some(first) = first_seen(ip) else {
                    continue;
                };
                if now.saturating_sub(first) < DNS_ADMIT_MIN_AGE_MS || budget.adjusted.contains(ip)
                {
                    continue;
                }
                if budget.stamps.len() >= DNS_ADJUST_PER_HOUR {
                    capped += 1;
                    continue;
                }
                budget.stamps.push_back(now);
                budget.adjusted.push(*ip);
                chosen.push(*ip);
            }
            let mut capped_alarm = false;
            if capped > 0 {
                capped_alarm = budget
                    .capped_alarm_at
                    .is_none_or(|at| now.saturating_sub(at) >= HOUR_MS);
                if capped_alarm {
                    budget.capped_alarm_at = Some(now);
                }
            }
            if !chosen.is_empty() || capped_alarm {
                out.push(DnsPlan {
                    endpoint: ep.clone(),
                    chosen,
                    capped,
                    capped_alarm,
                });
            }
        }
        out
    }

    /// Read access to the allowlists (do not hold across an `await`).
    pub fn allow(&self) -> RwLockReadGuard<'_, Allowlists> {
        self.allow_lists
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Replaces the global (`zone_id = None`) or zonal allowlist at runtime.
    pub fn replace_allowlist(&self, zone_id: Option<&str>, nets: Vec<IpNet>) {
        let mut guard = self
            .allow_lists
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match zone_id {
            None => guard.set_global(nets),
            Some(z) => guard.set_zone(z, nets),
        }
    }

    /// Replaces the entries of the known services with `scope = "global"`.
    pub(crate) fn replace_services(&self, nets: Vec<IpNet>) {
        let mut guard = self
            .allow_lists
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.set_services(nets);
    }

    /// Loads persisted runtime state: allowlists maintained via the API (replacing the
    /// configuration of their scope) and the last seen client addresses.
    pub async fn restore_runtime(&self) -> Result<(), MasterError> {
        for (scope, entries) in self.store.list_allowlists().await? {
            // Known-service lists are loaded by `restore_known_services`.
            if scope.starts_with("known:") {
                continue;
            }
            if entries.len() > swarmblock_core::blocklist::MAX_SIGNED_ALLOWLIST_ENTRIES {
                // Alarm, not just a warning: state is loaded unchanged; only the first
                // entries up to the signed limit are distributed.
                crate::service::alarm_allowlist_over_cap(&scope, entries.len());
            } else if entries.len() > crate::allowlist::MAX_ALLOWLIST_ENTRIES {
                tracing::warn!(
                    scope = %scope,
                    entries = entries.len(),
                    max = crate::allowlist::MAX_ALLOWLIST_ENTRIES,
                    "stored allowlist exceeds the API cap; loaded unchanged"
                );
            }
            let nets =
                crate::allowlist::parse_entries_uncapped(&entries).map_err(MasterError::Invalid)?;
            match scope.strip_prefix("zone:") {
                Some(zone) => self.replace_allowlist(Some(zone), nets),
                None if scope == "global" => self.replace_allowlist(None, nets),
                None => {
                    return Err(MasterError::Invalid(format!(
                        "stored allowlist scope '{scope}' is unknown"
                    )))
                }
            }
        }
        let mut loaded = Vec::new();
        for zone in self.store.list_zones().await? {
            for c in self.store.list_clients(&zone.zone_id).await? {
                if c.status == ClientStatus::Active {
                    self.set_client_active(&c.zone_id, &c.client_id, true);
                    self.restore_address_state(&c.zone_id, &c.client_id).await?;
                }
                if let Some(ip) = c
                    .last_addr
                    .as_deref()
                    .and_then(|a| a.parse::<IpAddr>().ok())
                {
                    loaded.push((c.zone_id, c.client_id, ip));
                }
            }
        }
        for (z, c, ip) in loaded {
            self.note_client_ip(&z, &c, ip);
        }
        self.report_client_ip_overflow().await;
        // The peer table is needed for the never-block set (endpoints of the peers); the
        // startup pass below runs before the caller loads it.
        self.reload_peers().await?;
        // Own addresses (interfaces, default gateways) are read before the startup passes. A
        // failed read keeps the empty set and logs a warning; the start does not fail.
        self.read_own_addresses();
        // Known services: the adopted state of the configured services (a removed service is
        // not in the configuration and leaves here). Before the startup passes below.
        self.restore_known_services().await?;
        // A crash between saving and applying an allowlist change is repaired here:
        // check the existing decisions once, globally and per zone, against the loaded lists.
        let _allow_guard = self.allowlist_lock.write().await;
        self.apply_allowlist_change(None, "system").await?;
        for zone in self.store.list_zones().await? {
            self.apply_allowlist_change(Some(&zone.zone_id), "system")
                .await?;
        }
        // Then the full never-block set (admin networks, peer endpoints, active clients) of all
        // zones, under the same lock.
        self.apply_never_block_locked(None, "startup", &serde_json::json!({}), "system")
            .await?;
        // Allowlist changed since the last start: bump each zone's version (under the same lock).
        self.bump_allowlists_changed_since_start().await?;
        Ok(())
    }

    /// Loads the confirmed address and the open address alarm of an active client.
    async fn restore_address_state(
        &self,
        zone_id: &str,
        client_id: &str,
    ) -> Result<(), MasterError> {
        let key = (zone_id.to_owned(), client_id.to_owned());
        if let Some(ip) = self
            .store
            .get_state(&confirmed_addr_key(zone_id, client_id))
            .await?
            .and_then(|v| v.parse::<IpAddr>().ok())
        {
            self.confirmed_client_ips
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key.clone(), ip);
        }
        if let Some(ip) = self
            .store
            .get_state(&open_alarm_key(zone_id, client_id))
            .await?
            .and_then(|v| v.parse::<IpAddr>().ok())
        {
            self.open_address_alarms
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(key, ip);
        }
        Ok(())
    }

    /// Counts accepted signals per zone, client and scenario (in memory,
    /// resolution 10 minutes, retention 24 hours; lost on restart).
    pub(crate) fn record_signals<'a>(
        &self,
        zone_id: &str,
        client_id: &str,
        scenarios: impl Iterator<Item = &'a str>,
        now: Millis,
    ) {
        let bucket = now - now.rem_euclid(STATS_BUCKET_MS);
        let mut stats = self
            .signal_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for sc in scenarios {
            let key = (zone_id.to_owned(), client_id.to_owned(), sc.to_owned());
            if stats.len() >= MAX_STATS_KEYS && !stats.contains_key(&key) {
                continue;
            }
            let q = stats.entry(key).or_default();
            match q.back_mut() {
                Some((b, n)) if *b == bucket => *n = n.saturating_add(1),
                _ => q.push_back((bucket, 1)),
            }
        }
    }

    /// Signal counters of the zone since `since` (exact to the bucket: a bucket counts if
    /// it does not start before the bucket of `since`): `(client, scenario, count)`.
    #[must_use]
    pub fn signal_counts(&self, zone_id: &str, since: Millis) -> Vec<(String, String, u64)> {
        let from = since - since.rem_euclid(STATS_BUCKET_MS);
        let stats = self
            .signal_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let mut out: Vec<(String, String, u64)> = stats
            .iter()
            .filter(|((z, _, _), _)| z == zone_id)
            .filter_map(|((_, c, s), q)| {
                let n: u64 = q
                    .iter()
                    .filter(|(b, _)| *b >= from)
                    .map(|(_, n)| u64::from(*n))
                    .sum();
                (n > 0).then(|| (c.clone(), s.clone(), n))
            })
            .collect();
        out.sort();
        out
    }

    /// Discards signal counters that are older than the retention.
    pub(crate) fn prune_signal_stats(&self, now: Millis) {
        let oldest = now.saturating_sub(STATS_RETENTION_MS);
        let mut stats = self
            .signal_stats
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        stats.retain(|_, q| {
            while q.front().is_some_and(|(b, _)| *b < oldest) {
                q.pop_front();
            }
            !q.is_empty()
        });
    }

    /// Sets the policy of a zone: validates, persists and swaps it at runtime.
    /// The evaluation state of the zone (ScoreBoard, trust account) is rebuilt; open
    /// trust changes are written to the database beforehand and reloaded from it at the next
    /// signal of the client. Observations in the window, block periods and confirmation
    /// counters are lost in the process.
    pub async fn set_zone_policy(
        &self,
        zone_id: &str,
        policy: ZonePolicy,
    ) -> Result<(), MasterError> {
        policy
            .validate()
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let board = ScoreBoard::new(policy.clone())
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let ledger = TrustLedger::new(&policy)
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let json = serde_json::to_string(&policy)
            .map_err(|e| MasterError::Invalid(format!("policy invalid: {e}")))?;
        let _guard = self.decide_lock.lock().await;
        self.store.set_zone_policy(zone_id, &json).await?;
        self.run_trust_flush().await?;
        if let Some(z) = self.zones().get_mut(zone_id) {
            z.policy = policy;
            z.board = board;
            z.ledger = ledger;
            z.seeded.clear();
            z.dirty.clear();
            z.reporters.clear();
        }
        Ok(())
    }

    /// Known addresses of clients (zone, client, address).
    pub(crate) fn known_client_ips(&self) -> Vec<(String, String, IpAddr)> {
        self.client_ips()
            .iter()
            .map(|((z, c), ip)| (z.clone(), c.clone(), *ip))
            .collect()
    }

    /// Removes the address of a client (after removal).
    pub(crate) fn forget_client_ip(&self, zone_id: &str, client_id: &str) {
        self.client_ips()
            .remove(&(zone_id.to_owned(), client_id.to_owned()));
    }

    /// Cleans up the limiters.
    pub(crate) fn cleanup_limiters(&self) {
        for l in [
            &self.push_limiter,
            &self.verify_limiter,
            &self.abuse_limiter,
        ] {
            if l.len() > LIMITER_CLEANUP_THRESHOLD / 10 {
                l.retain_recent();
                l.shrink_to_fit();
            }
        }
    }

    /// Loads the runtime data of a zone, if not done yet.
    pub(crate) async fn ensure_zone(&self, zone_id: &str) -> Result<(), MasterError> {
        if self.zones().contains_key(zone_id) {
            return Ok(());
        }
        let zone = self
            .store
            .get_zone(zone_id)
            .await?
            .ok_or_else(|| MasterError::Invalid(format!("zone '{zone_id}' does not exist")))?;
        let policy: ZonePolicy = serde_json::from_str(&zone.policy_json)
            .map_err(|e| MasterError::Invalid(format!("zone '{zone_id}' policy invalid: {e}")))?;
        if policy.trust.require_both {
            tracing::warn!(
                zone = zone_id,
                "stored policy sets trust.require_both, which no client can meet; it is loaded as stored, set a new policy to fix it"
            );
        }
        let board = ScoreBoard::new(policy.clone())
            .map_err(|e| MasterError::Invalid(format!("zone '{zone_id}' policy invalid: {e}")))?;
        let ledger = TrustLedger::new(&policy)
            .map_err(|e| MasterError::Invalid(format!("zone '{zone_id}' policy invalid: {e}")))?;
        self.zones()
            .entry(zone_id.to_owned())
            .or_insert(ZoneRuntime {
                policy,
                board,
                ledger,
                seeded: HashSet::new(),
                dirty: HashSet::new(),
                reporters: HashMap::new(),
                seen_signals: HashMap::new(),
                active_clients: None,
            });
        Ok(())
    }

    /// Executes `f` with the runtime state of the zone (zone is loaded if needed).
    pub(crate) async fn with_zone<R>(
        &self,
        zone_id: &str,
        f: impl FnOnce(&mut ZoneRuntime) -> R,
    ) -> Result<R, MasterError> {
        self.ensure_zone(zone_id).await?;
        let mut zones = self.zones();
        let rt = zones
            .get_mut(zone_id)
            .ok_or_else(|| MasterError::Invalid("zone runtime missing".into()))?;
        Ok(f(rt))
    }

    /// Policy of the zone.
    pub async fn zone_policy(&self, zone_id: &str) -> Result<ZonePolicy, MasterError> {
        self.with_zone(zone_id, |z| z.policy.clone()).await
    }

    /// Number of clients (kind `client`) in status `active` (briefly cached).
    pub(crate) async fn active_clients(&self, zone_id: &str) -> Result<u32, MasterError> {
        let now = self.now();
        let cached = self
            .with_zone(zone_id, |z| z.active_clients)
            .await?
            .filter(|(_, at)| now >= *at && now - *at < ACTIVE_CLIENTS_TTL_MS);
        if let Some((n, _)) = cached {
            return Ok(n);
        }
        let n = self
            .store
            .list_clients(zone_id)
            .await?
            .iter()
            .filter(|c| c.kind == ClientKind::Client && c.status == ClientStatus::Active)
            .count();
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        self.with_zone(zone_id, |z| z.active_clients = Some((n, now)))
            .await?;
        Ok(n)
    }

    /// Discards the cache of active clients (after status changes).
    pub fn invalidate_active_clients(&self, zone_id: &str) {
        if let Some(z) = self.zones().get_mut(zone_id) {
            z.active_clients = None;
        }
    }

    /// Master-wide dry run.
    pub async fn master_dry_run(&self) -> Result<DryRunState, MasterError> {
        Ok(match self.store.get_state(STATE_DRY_RUN_MASTER).await? {
            Some(text) => serde_json::from_str(&text)
                .map_err(|_| MasterError::Invalid("stored master dry-run corrupt".into()))?,
            None => DryRunState::default(),
        })
    }

    /// Builds the (unsigned) control information for a participant.
    pub async fn build_control(
        &self,
        zone_id: &str,
        kind: ClientKind,
        client_id: &str,
    ) -> Result<ControlInfo, MasterError> {
        let now = self.now();
        let zone = self
            .store
            .get_zone(zone_id)
            .await?
            .ok_or_else(|| MasterError::Invalid("zone missing".into()))?;
        let client = self
            .store
            .get_client(zone_id, client_id)
            .await?
            .ok_or_else(|| MasterError::Invalid("client missing".into()))?;
        let master = self.master_dry_run().await?;
        let setting = |enabled: bool, until: Option<Millis>| DryRunSetting {
            enabled,
            until_ms: if enabled { until } else { None },
        };
        let target = match kind {
            ClientKind::Client => target_dry_run::Target::ClientId(client_id.to_owned()),
            ClientKind::Bouncer => target_dry_run::Target::BouncerId(client_id.to_owned()),
        };
        Ok(ControlInfo {
            zone_id: zone_id.to_owned(),
            // Monotonic, as long as the clock does not jump backwards.
            version: u64::try_from(now).unwrap_or(0),
            valid_until_ms: self.valid_until(now),
            master_time_ms: now,
            master_dry_run: Some(master.into()),
            zone_dry_run: Some(setting(zone.dry_run, zone.dry_run_until)),
            target_dry_run: Some(TargetDryRun {
                target: Some(target),
                setting: Some(setting(client.dry_run, client.dry_run_until)),
            }),
        })
    }

    /// Builds the snapshot of the zone. Additionally returns the number of omitted entries.
    pub async fn build_snapshot(
        &self,
        zone_id: &str,
    ) -> Result<(BlocklistSnapshot, usize), MasterError> {
        let now = self.now();
        // Read version and allowlist under the same read lock: a change completes entirely
        // before or after this read, never in between.
        let _allow_guard = self.allowlist_lock.read().await;
        let snap = self.store.snapshot(zone_id, now).await?;
        let allowlist = crate::service::zone_allowlist(&self.allow(), zone_id);
        let mut decisions = snap.decisions;
        let total = decisions.len();
        let max_len = DEFAULT_MAX_PAYLOAD_BYTES - 1024;
        // Upper estimate of the encoded size (field header + length per entry).
        let oversized = |d: &[DecisionBody]| {
            d.iter()
                .map(|x| prost::Message::encoded_len(x) + 6)
                .sum::<usize>()
                + 256
                > max_len
        };
        if decisions.len() > self.cfg.snapshot_max_entries || oversized(&decisions) {
            // Allow entries first (they protect), then highest scores.
            let allow = i32::from(swarmblock_proto::v1::Action::Allow);
            decisions.sort_by(|a, b| {
                (b.action == allow)
                    .cmp(&(a.action == allow))
                    .then(b.score.total_cmp(&a.score))
                    .then(b.expires_at_ms.cmp(&a.expires_at_ms))
                    .then_with(|| a.decision_id.cmp(&b.decision_id))
            });
            decisions.truncate(self.cfg.snapshot_max_entries);
            while !decisions.is_empty() && oversized(&decisions) {
                decisions.truncate(decisions.len() - decisions.len() / 10 - 1);
            }
            decisions.sort_by_key(|d| d.version);
        }
        let omitted = total - decisions.len();
        Ok((
            BlocklistSnapshot {
                zone_id: zone_id.to_owned(),
                version: snap.version,
                valid_until_ms: self.valid_until(now),
                master_time_ms: now,
                decisions,
                allowlist,
            },
            omitted,
        ))
    }

    /// Default limit for incoming messages (payload) in bytes.
    #[must_use]
    pub fn max_message_len(&self) -> usize {
        self.cfg.max_push_bytes.saturating_add(16 * 1024)
    }
}

#[cfg(test)]
mod infra_hit_tests {
    use super::*;

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn configured_and_resolved_hits_are_told_apart() {
        let configured = [net("46.44.0.0/16"), net("203.0.113.7/32")];
        let resolved = [net("198.51.100.4/32")];
        let kind = |n: &str| classify_infra_hit(&net(n), &configured, &resolved);
        // Address of a DNS-resolved peer endpoint: discard, but no trust deduction.
        assert_eq!(kind("198.51.100.4/32"), Some(InfraKind::Resolved));
        // Admin network and IP literal: penalize as before.
        assert_eq!(kind("46.44.1.1/32"), Some(InfraKind::Configured));
        assert_eq!(kind("203.0.113.0/24"), Some(InfraKind::Configured));
        assert_eq!(kind("192.0.2.1/32"), None);
    }

    #[test]
    fn configured_wins_when_both_sets_overlap() {
        let configured = [net("198.51.100.0/24")];
        let resolved = [net("198.51.100.4/32")];
        assert_eq!(
            classify_infra_hit(&net("198.51.100.4/32"), &configured, &resolved),
            Some(InfraKind::Configured)
        );
    }
}

#[cfg(test)]
mod never_block_tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn default_config_adds_no_wildcard_admin_network() {
        let cfg = MasterConfig::for_tests("m1", std::env::temp_dir().join("swb-unit-default"));
        let nets = admin_protected_nets(&cfg).unwrap();
        assert!(!nets.is_empty(), "loopback is kept");
        assert!(nets.iter().all(|n| n.prefix_len() > 0));
        let public = ip("8.8.8.8");
        assert!(!nets.iter().any(|n| n.contains(&public)));
    }

    #[test]
    fn explicit_wildcard_is_skipped_but_explicit_network_counts() {
        let mut cfg = MasterConfig::for_tests("m1", std::env::temp_dir().join("swb-unit-wild"));
        cfg.admin_allowed_networks = vec!["0.0.0.0/0".into(), "::/0".into(), "46.44.0.0/16".into()];
        let nets = admin_protected_nets(&cfg).unwrap();
        assert!(nets.iter().all(|n| n.prefix_len() > 0));
        assert!(nets.contains(&"46.44.0.0/16".parse().unwrap()));
        assert!(!nets.iter().any(|n| n.contains(&ip("8.8.8.8"))));
    }

    #[test]
    fn admin_network_wider_than_floor_is_skipped() {
        let mut cfg = MasterConfig::for_tests("m1", std::env::temp_dir().join("swb-unit-floor"));
        cfg.admin_allowed_networks = vec![
            "10.0.0.0/8".into(),
            "0.0.0.0/1".into(),
            "46.44.0.0/16".into(),
            "2001:db8::/16".into(),
            "2001:db8:1::/48".into(),
        ];
        let nets = admin_protected_nets(&cfg).unwrap();
        assert!(!nets.contains(&"10.0.0.0/8".parse().unwrap()));
        assert!(!nets.iter().any(|n| n.contains(&ip("8.8.8.8"))));
        assert!(!nets.iter().any(|n| n.contains(&ip("10.1.2.3"))));
        assert!(nets.contains(&"46.44.0.0/16".parse().unwrap()));
        // IPv6: everything broader than /32 is discarded, /48 remains.
        assert!(!nets
            .iter()
            .any(|n| matches!(n, IpNet::V6(_)) && n.prefix_len() < 32));
        assert!(nets.contains(&"2001:db8:1::/48".parse().unwrap()));
    }

    #[test]
    fn peer_addr_filter_drops_unsuitable_and_dedups() {
        let input = [
            "46.1.1.1",
            "127.0.0.1",
            "0.0.0.0",
            "224.0.0.1",
            "169.254.1.1",
            "255.255.255.255",
            "::1",
            "::",
            "ff02::1",
            "fe80::1",
            "::ffff:46.1.1.1",
            "2001:db8::1",
        ]
        .map(ip);
        let f = filter_peer_addrs(input);
        assert_eq!(f.ips, vec![ip("46.1.1.1"), ip("2001:db8::1")]);
        assert_eq!(f.rejected, 9);
        assert_eq!(f.truncated, 0);
    }

    #[test]
    fn peer_addr_filter_caps_the_list() {
        let input = (1..=20u8).map(|i| IpAddr::from([46, 1, 1, i]));
        let f = filter_peer_addrs(input);
        assert_eq!(f.ips.len(), MAX_PEER_ADDRS_PER_ENDPOINT);
        assert_eq!(f.truncated, 20 - MAX_PEER_ADDRS_PER_ENDPOINT);
        assert_eq!(f.ips[0], ip("46.1.1.1"));
        assert_eq!(f.rejected, 0);
    }

    #[test]
    fn peer_refresh_runs_do_not_overlap() {
        let flag = Arc::new(AtomicBool::new(false));
        let first = begin_peer_refresh(&flag);
        assert!(first.is_some());
        assert!(begin_peer_refresh(&flag).is_none());
        drop(first);
        assert!(begin_peer_refresh(&flag).is_some());
    }

    #[test]
    fn overflow_drops_new_keys_but_keeps_known_ones() {
        let mut map = HashMap::new();
        let key = |c: &str| ("z".to_owned(), c.to_owned());
        assert_eq!(
            insert_client_ip(&mut map, 2, key("a"), ip("46.1.1.1")),
            ClientIpInsert::Changed
        );
        assert_eq!(
            insert_client_ip(&mut map, 2, key("b"), ip("46.1.1.2")),
            ClientIpInsert::Changed
        );
        assert_eq!(
            insert_client_ip(&mut map, 2, key("c"), ip("46.1.1.3")),
            ClientIpInsert::Dropped
        );
        assert!(!map.contains_key(&key("c")));
        // Known client remains updatable.
        assert_eq!(
            insert_client_ip(&mut map, 2, key("a"), ip("46.1.1.1")),
            ClientIpInsert::Unchanged
        );
        assert_eq!(
            insert_client_ip(&mut map, 2, key("a"), ip("46.1.1.9")),
            ClientIpInsert::Changed
        );
    }

    #[test]
    fn overflow_report_is_due_once_per_minute_and_only_with_drops() {
        let mut st = ClientIpOverflow::default();
        assert!(!st.report_due(0), "nothing dropped");
        st.dropped = 1;
        assert!(st.report_due(0), "first report is due");
        st.dropped = 0;
        st.last_report = Some(0);
        st.dropped = 1;
        assert!(!st.report_due(30_000), "throttled within a minute");
        assert!(st.report_due(60_000), "due after a minute");
    }

    #[test]
    fn endpoints_split_into_host_and_port() {
        assert_eq!(
            split_host_port("peer.example.com:7445"),
            Some(("peer.example.com", 7445))
        );
        assert_eq!(
            split_host_port("[2001:db8::1]:7445"),
            Some(("2001:db8::1", 7445))
        );
        assert_eq!(split_host_port("192.0.2.1:7445"), Some(("192.0.2.1", 7445)));
        assert_eq!(split_host_port("nohostport"), None);
        assert_eq!(split_host_port(":7445"), None);
    }
}

#[cfg(test)]
mod retry_backoff_tests {
    use super::*;

    #[test]
    fn retry_backoff_doubles_and_caps_at_six_hours() {
        assert_eq!(retry_backoff_ms(0), 10 * 60_000);
        assert_eq!(retry_backoff_ms(1), 10 * 60_000);
        assert_eq!(retry_backoff_ms(2), 20 * 60_000);
        assert_eq!(retry_backoff_ms(6), 320 * 60_000);
        assert_eq!(retry_backoff_ms(7), 6 * 3_600_000);
        assert_eq!(retry_backoff_ms(40), 6 * 3_600_000);
    }

    #[test]
    fn dirty_scope_retries_only_due_targets() {
        let mut scope = DirtyScope::default();
        scope.mark(None, 0);
        scope.mark(Some("a"), 0);
        assert!(scope.take_due(RETRY_BACKOFF_BASE_MS - 1, false).is_empty());
        assert_eq!(
            scope.take_due(RETRY_BACKOFF_BASE_MS, false),
            vec![(None, 1), (Some("a".to_owned()), 1)]
        );
        assert!(scope.take_due(i64::MAX, false).is_empty());
    }

    #[test]
    fn allowlist_retry_keeps_zone_targets_next_to_global_one() {
        // Allowlist runs: the global target covers only the global allowlist, so a pending zone
        // adjustment is retried as well.
        let mut scope = DirtyScope::default();
        scope.mark(None, 0);
        scope.mark(Some("a"), 0);
        let due = scope.take_due(RETRY_BACKOFF_BASE_MS, false);
        assert_eq!(due.len(), 2);
        assert!(due.contains(&(Some("a".to_owned()), 1)));
    }

    #[test]
    fn never_block_global_retry_covers_all_zones() {
        // Never-block runs: a due global target is a full pass; zone entries are dropped with it.
        let mut scope = DirtyScope::default();
        scope.mark(None, 0);
        scope.mark(Some("a"), 0);
        assert_eq!(scope.take_due(RETRY_BACKOFF_BASE_MS, true), vec![(None, 1)]);
        assert!(scope.take_due(i64::MAX, true).is_empty());
    }

    #[test]
    fn failed_retry_waits_for_its_backoff_and_keeps_the_count() {
        let mut scope = DirtyScope::default();
        scope.record_failure(Some("a"), 3, 1_000);
        assert!(scope
            .take_due(1_000 + retry_backoff_ms(3) - 1, false)
            .is_empty());
        assert_eq!(
            scope.take_due(1_000 + retry_backoff_ms(3), false),
            vec![(Some("a".to_owned()), 3)]
        );
    }

    #[test]
    fn new_failure_is_not_held_back_by_an_old_backoff() {
        let mut scope = DirtyScope::default();
        scope.record_failure(None, 4, 0);
        // A failure of a non-retry run while the scope waits for its retry (80 minutes away).
        scope.mark(None, 1_000_000);
        assert!(scope
            .take_due(1_000_000 + RETRY_BACKOFF_BASE_MS - 1, false)
            .is_empty());
        // The count of the earlier failures is kept.
        assert_eq!(
            scope.take_due(1_000_000 + RETRY_BACKOFF_BASE_MS, false),
            vec![(None, 4)]
        );
    }

    #[test]
    fn retry_failure_alarms_first_then_once_a_day() {
        let day = 24 * 3_600_000;
        let mut scope = DirtyScope::default();
        assert!(
            scope.record_failure(Some("a"), 2, 0),
            "first retry failure alarms"
        );
        assert!(
            !scope.record_failure(Some("a"), 3, day - 1),
            "not again within a day"
        );
        assert!(
            scope.record_failure(Some("a"), 4, day),
            "once a day while failing"
        );
        assert!(
            scope.record_failure(None, 2, day),
            "the global scope has its own alarm state"
        );
        assert!(
            !scope.record_failure(None, 3, day + 1),
            "and alarms once a day too"
        );
        scope.forget_alarm(Some("a"));
        assert!(
            scope.record_failure(Some("a"), 1, day + 2),
            "after a successful retry the next failure alarms at once"
        );
    }

    #[test]
    fn taken_retries_are_put_back_when_the_pass_panics() {
        let pending = Mutex::new(PendingAdjust::default());
        {
            let mut p = pending.lock().unwrap();
            p.never_block.record_failure(None, 3, 0);
            p.allowlist.record_failure(Some("a"), 2, 0);
        }
        let due_nb = pending
            .lock()
            .unwrap()
            .never_block
            .take_due(i64::MAX, false);
        let due_al = pending.lock().unwrap().allowlist.take_due(i64::MAX, false);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let mut taken = TakenRetries::new(&pending, 500, &due_al, &due_nb);
            taken.finish(false, Some("a"));
            panic!("injected panic in the retry pass");
        }));
        assert!(result.is_err());
        let mut p = pending.lock().unwrap();
        // The allowlist target finished before the panic: it is not put back.
        assert!(p.allowlist.take_due(i64::MAX, false).is_empty());
        // The never-block target did not finish: it is due again with its count.
        assert_eq!(p.never_block.take_due(500, false), vec![(None, 3)]);
    }

    #[test]
    fn taken_retries_are_put_back_when_the_pass_is_dropped() {
        let pending = Mutex::new(PendingAdjust::default());
        let due = vec![(Some("z".to_owned()), 5)];
        {
            let _taken = TakenRetries::new(&pending, 77, &[], &due);
        }
        assert_eq!(
            pending.lock().unwrap().never_block.take_due(77, false),
            vec![(Some("z".to_owned()), 5)]
        );
    }

    #[test]
    fn remembered_skipped_addresses_are_bounded_and_most_recent() {
        let mut list = VecDeque::new();
        let ip = |n: u8| IpAddr::from([198, 51, 100, n]);
        let mut dropped = 0;
        for n in 1..=20 {
            dropped += remember_skipped(&mut list, ip(n));
        }
        assert_eq!(list.len(), MAX_SKIPPED_ADDRESSES);
        assert_eq!(list.front(), Some(&ip(5)));
        assert_eq!(list.back(), Some(&ip(20)));
        assert_eq!(
            dropped, 4,
            "the four oldest addresses were dropped and counted"
        );
        // A repeated address moves to the most recent place without growing the list.
        assert_eq!(remember_skipped(&mut list, ip(10)), 0);
        assert_eq!(list.len(), MAX_SKIPPED_ADDRESSES);
        assert_eq!(list.back(), Some(&ip(10)));
    }

    #[test]
    fn skipped_checks_audit_once_per_hour_above_the_threshold() {
        let mut budget = AddressChangeBudget::default();
        let start = 3 * ADDRESS_AUDIT_INTERVAL_MS;
        for _ in 0..SKIPPED_CHECKS_AUDIT_THRESHOLD {
            assert_eq!(budget.count_skip(start), None);
        }
        assert_eq!(budget.count_skip(start + 1), Some(11));
        assert_eq!(budget.count_skip(start + 2), None, "one entry per hour");
        // The next hour counts from zero again and is audited once more.
        let next = start + ADDRESS_AUDIT_INTERVAL_MS;
        for _ in 0..SKIPPED_CHECKS_AUDIT_THRESHOLD {
            assert_eq!(budget.count_skip(next), None);
        }
        assert_eq!(budget.count_skip(next), Some(11));
    }
}

/// Map of the running return-cut tasks (see [`MasterState::spawn_return_cut`]). The value is the
/// address a further return was requested for while the task runs (`None`: none).
type ReturnCutMap = Mutex<HashMap<(String, String), Option<IpAddr>>>;

/// Owns the map entry of one return-cut task. Dropping it removes the entry, so the client does
/// not stay marked as running when the task panics, is aborted or is dropped before it ran.
struct ReturnCutGuard {
    cuts: Arc<ReturnCutMap>,
    key: (String, String),
    /// Cleared once the task has removed the entry itself (normal end).
    armed: bool,
}

impl ReturnCutGuard {
    fn new(cuts: Arc<ReturnCutMap>, key: (String, String)) -> Self {
        Self {
            cuts,
            key,
            armed: true,
        }
    }
}

impl Drop for ReturnCutGuard {
    fn drop(&mut self) {
        if self.armed {
            let mut cuts = self
                .cuts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            cuts.remove(&self.key);
        }
    }
}

/// Runs `pass` for `first`, then again for each address that was requested while it ran, until
/// none is pending. `pass` runs without the map lock.
async fn drive_return_cuts<F, Fut>(mut guard: ReturnCutGuard, first: IpAddr, mut pass: F)
where
    F: FnMut(IpAddr) -> Fut,
    Fut: std::future::Future<Output = ()>,
{
    let mut next = Some(first);
    while let Some(target) = next {
        pass(target).await;
        next = {
            let mut cuts = guard
                .cuts
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            match cuts.get_mut(&guard.key).and_then(Option::take) {
                Some(again) => Some(again),
                None => {
                    cuts.remove(&guard.key);
                    // Removed under the lock: the guard has nothing left to clean up.
                    guard.armed = false;
                    None
                }
            }
        };
    }
}

#[cfg(test)]
mod return_cut_tests {
    use super::*;

    fn key() -> (String, String) {
        ("z1".to_owned(), "c1".to_owned())
    }

    fn ip() -> IpAddr {
        IpAddr::from([192, 0, 2, 1])
    }

    /// Map with the entry a spawn would have inserted.
    fn map_with_entry() -> Arc<ReturnCutMap> {
        let cuts = Arc::new(Mutex::new(HashMap::new()));
        cuts.lock().unwrap().insert(key(), None);
        cuts
    }

    #[tokio::test]
    async fn entry_is_removed_when_the_pass_ends_normally() {
        let cuts = map_with_entry();
        let guard = ReturnCutGuard::new(Arc::clone(&cuts), key());
        drive_return_cuts(guard, ip(), |_| async {}).await;
        assert!(cuts.lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn entry_is_removed_when_the_pass_panics() {
        let cuts = map_with_entry();
        let guard = ReturnCutGuard::new(Arc::clone(&cuts), key());
        let handle = tokio::spawn(drive_return_cuts(guard, ip(), |_| async {
            panic!("forced panic in return cut")
        }));
        let err = handle.await.expect_err("the task must panic");
        assert!(err.is_panic());
        assert!(!cuts.lock().unwrap().contains_key(&key()));
    }

    #[tokio::test]
    async fn entry_is_removed_when_the_running_task_is_aborted() {
        let cuts = map_with_entry();
        let guard = ReturnCutGuard::new(Arc::clone(&cuts), key());
        let handle = tokio::spawn(drive_return_cuts(guard, ip(), |_| {
            std::future::pending::<()>()
        }));
        // Abort whether or not the task has been polled yet; both paths must clean up.
        handle.abort();
        let err = handle.await.expect_err("the task must be cancelled");
        assert!(err.is_cancelled());
        assert!(!cuts.lock().unwrap().contains_key(&key()));
    }

    #[tokio::test]
    async fn entry_is_removed_when_the_task_is_dropped_before_it_runs() {
        let cuts = map_with_entry();
        let guard = ReturnCutGuard::new(Arc::clone(&cuts), key());
        let fut = drive_return_cuts(guard, ip(), |_| std::future::pending::<()>());
        drop(fut);
        assert!(!cuts.lock().unwrap().contains_key(&key()));
    }
}
