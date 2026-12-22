//! Lists of known services (CDNs, search-engine crawlers, root servers; TECH_STACK 5.5,
//! ADR-0016). Each `[[known_services]]` entry is downloaded over HTTPS from its vendor, parsed,
//! checked and adopted: `scope = "global"` into the allowlist of all zones, `scope = "community"`
//! into the community allowlist. A first download and a large change are stored as pending and
//! need an operator's confirmation; a small change is adopted and audited.
//!
//! The downloads run without any lock. Deciding and adopting run under `allowlist_lock` (write
//! side), so the state of a service and the allowlist change are never out of step.

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use rustls::pki_types::CertificateDer;
use serde::{Deserialize, Serialize};
use swarmblock_core::blocklist::MAX_SIGNED_ALLOWLIST_ENTRIES;
use swarmblock_core::net::normalize_net;

use crate::access::portal::oidc::{check_literal, http_client, HostPolicy};
use crate::allowlist::{builtin, parse_entries_uncapped, refuses_signed_growth, AllowSet};
use crate::config::{KnownServiceConfig, KnownServiceScope};
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};

/// Largest body read from one URL.
const MAX_BODY_BYTES: usize = 1024 * 1024;
/// Interval of the downloads (the first one runs at startup).
pub(crate) const REFRESH_INTERVAL: Duration = Duration::from_secs(24 * 3600);
/// A change is large if more than this percent of the entries or of the covered space of one
/// address family moves.
// shortcut: fixed 20 % threshold, make it configurable when an operator needs another value.
const LARGE_CHANGE_PERCENT: u128 = 20;
/// Narrowest accepted networks: /8 (IPv4) and /19 (IPv6).
const MIN_PREFIX_V4: u8 = 8;
const MIN_PREFIX_V6: u8 = 19;
/// Narrowest accepted prefix length of the family of `net`.
fn min_prefix(net: &IpNet) -> u8 {
    match net {
        IpNet::V4(_) => MIN_PREFIX_V4,
        IpNet::V6(_) => MIN_PREFIX_V6,
    }
}

/// At most one failure alarm per service and day while the failure lasts.
const ALARM_INTERVAL_MS: i64 = 24 * 3600 * 1000;
/// Entries listed per change in the audit and in the API.
pub const MAX_LISTED: usize = 50;

/// State of one known service. The metadata is stored as JSON under the state key
/// `known_service:<name>`; the entry lists are stored as allowlist rows (`known:<name>` and
/// `known:<name>:pending`), because a state value is limited to 4 KiB.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub(crate) struct Record {
    /// Adopted entries (canonical networks, sorted); `None` before the first adoption.
    #[serde(skip)]
    pub adopted: Option<Vec<String>>,
    /// Entries an operator confirmed last. The 20 % rule compares with this list, so small
    /// automatic changes cannot add up unnoticed; `None` before the first confirmation.
    #[serde(skip)]
    pub confirmed: Option<Vec<String>>,
    /// Time of the adoption.
    pub adopted_at: Option<i64>,
    /// Downloaded state that waits for confirmation (first download or large change).
    #[serde(skip)]
    pub pending: Option<Vec<String>>,
    /// Time the pending state was downloaded.
    pub pending_at: Option<i64>,
    /// Time of the last download that succeeded.
    pub last_success_at: Option<i64>,
    /// Reason of the last failure (download, check or refused adoption).
    pub last_error: Option<String>,
    /// Time of the last failure.
    pub last_error_at: Option<i64>,
    /// Time of the last failure alarm.
    pub last_alarm_at: Option<i64>,
}

/// HTTPS client of the downloads: the hardened client of the provider connections
/// (`access::portal::oidc::http_client`): TLS 1.3 with certificate verification, no redirects,
/// no proxy, time limits, and every resolved address must be public.
pub struct Fetcher {
    client: reqwest::Client,
    policy: Arc<HostPolicy>,
}

impl Fetcher {
    /// The fetcher of the master.
    ///
    /// # Errors
    /// The HTTP client cannot be built.
    pub fn production() -> Result<Self, MasterError> {
        Self::new(&[], false)
    }

    /// Tests only: `roots` are additional trust anchors and loopback targets are allowed (as for
    /// the OIDC tests).
    ///
    /// # Errors
    /// The HTTP client cannot be built.
    pub fn for_tests(roots: &[CertificateDer<'static>]) -> Result<Self, MasterError> {
        Self::new(roots, true)
    }

    fn new(roots: &[CertificateDer<'static>], loopback: bool) -> Result<Self, MasterError> {
        let policy = Arc::new(HostPolicy::new("known-service", "", loopback));
        // shortcut: no proxy support, because a proxy would bypass the address check; add an
        // explicit proxy setting when a master without direct internet access needs one.
        let client = http_client("known services", roots, policy.clone(), false)?;
        Ok(Self { client, policy })
    }

    /// Reads one URL, at most [`MAX_BODY_BYTES`].
    async fn body(&self, url: &str) -> Result<Vec<u8>, String> {
        let url = reqwest::Url::parse(url).map_err(|_| "invalid url".to_owned())?;
        check_literal(&self.policy, &url).map_err(|_| "address not allowed".to_owned())?;
        let mut response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|_| "request failed".to_owned())?;
        if !response.status().is_success() {
            return Err(format!("HTTP status {}", response.status().as_u16()));
        }
        if response
            .content_length()
            .is_some_and(|n| n > MAX_BODY_BYTES as u64)
        {
            return Err("response too large".to_owned());
        }
        let mut bytes = Vec::new();
        while let Some(chunk) = response
            .chunk()
            .await
            .map_err(|_| "reading the response failed".to_owned())?
        {
            if chunk.len() > MAX_BODY_BYTES - bytes.len() {
                return Err("response too large".to_owned());
            }
            bytes.extend_from_slice(&chunk);
        }
        Ok(bytes)
    }
}

/// Parses a downloaded list into canonical networks. A JSON body yields every string value that
/// parses completely as an address or network. Any other body is read line by line: `#` and `;`
/// start a comment, and the whitespace-separated tokens that parse completely are taken. Every
/// network must be canonical, public, and not wider than /8 (IPv4) or /19 (IPv6); one violation
/// rejects the whole body.
///
/// # Errors
/// Not UTF-8, or an entry that violates the rules above.
pub fn parse_body(body: &[u8]) -> Result<Vec<IpNet>, String> {
    let text = std::str::from_utf8(body).map_err(|_| "the body is not UTF-8".to_owned())?;
    let mut candidates = Vec::new();
    let json = if text.trim_start().starts_with(['{', '[']) {
        serde_json::from_str::<serde_json::Value>(text).ok()
    } else {
        None
    };
    match json {
        Some(value) => collect_strings(&value, &mut candidates),
        None => {
            for line in text.lines() {
                let line = line.split(['#', ';']).next().unwrap_or_default();
                candidates.extend(line.split_whitespace().map(str::to_owned));
            }
        }
    }
    let protected = builtin();
    let mut nets = Vec::new();
    for candidate in &candidates {
        // Strings that are not addresses or networks are not entries (labels, dates, TTLs).
        let Some(net) = candidate
            .parse::<IpNet>()
            .ok()
            .or_else(|| candidate.parse::<IpAddr>().ok().map(IpNet::from))
        else {
            continue;
        };
        nets.push(check_net(net, &protected)?);
    }
    Ok(nets)
}

fn collect_strings(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => out.push(s.clone()),
        serde_json::Value::Array(items) => items.iter().for_each(|v| collect_strings(v, out)),
        serde_json::Value::Object(map) => map.values().for_each(|v| collect_strings(v, out)),
        _ => {}
    }
}

/// Canonical, public and not too wide. An IPv4-mapped IPv6 prefix is checked as the IPv4
/// network it stands for (`::ffff:176.0.0.0/100` is `176.0.0.0/4`), the one the allowlist keeps.
fn check_net(net: IpNet, protected: &AllowSet) -> Result<IpNet, String> {
    if net.trunc() != net {
        return Err(format!("{net} is not a canonical network"));
    }
    let net = normalize_net(net);
    let min = min_prefix(&net);
    if net.prefix_len() < min {
        return Err(format!("{net} is wider than /{min}"));
    }
    if protected.overlaps(&net) {
        return Err(format!("{net} is not public address space"));
    }
    Ok(net)
}

/// Sorts, removes networks contained in another one and merges the two halves of a supernet
/// into it. Adjacent networks that are not siblings cannot form one CIDR and stay apart.
#[must_use]
pub fn merge(mut nets: Vec<IpNet>) -> Vec<IpNet> {
    nets.sort();
    nets.dedup();
    let mut out: Vec<IpNet> = Vec::with_capacity(nets.len());
    for net in nets {
        // Sorted and disjoint: a container of `net` is always the last kept network.
        if out.last().is_some_and(|last| last.contains(&net)) {
            continue;
        }
        out.push(net);
        while out.len() >= 2 {
            let (a, b) = (out[out.len() - 2], out[out.len() - 1]);
            let parent = a
                .prefix_len()
                .checked_sub(1)
                .and_then(|p| IpNet::new(a.addr(), p).ok())
                .map(|n| n.trunc());
            match parent {
                Some(p)
                    if a.prefix_len() == b.prefix_len()
                        && a != b
                        && p.prefix_len() >= min_prefix(&a)
                        && p.contains(&a)
                        && p.contains(&b) =>
                {
                    out.truncate(out.len() - 2);
                    out.push(p);
                }
                _ => break,
            }
        }
    }
    out
}

/// Addresses covered by `nets`, per family (IPv4, IPv6).
fn covered(nets: &[IpNet]) -> (u128, u128) {
    nets.iter().fold((0, 0), |(v4, v6), net| match net {
        IpNet::V4(n) => (
            v4.saturating_add(1u128 << (32 - u32::from(n.prefix_len()))),
            v6,
        ),
        IpNet::V6(n) => (
            v4,
            v6.saturating_add(1u128 << (128 - u32::from(n.prefix_len()))),
        ),
    })
}

/// Is the change from `old` to `new` large? True if more than 20 % of the entries, or more than
/// 20 % of the covered space of one family, is added or removed. A first list counts as large.
fn is_large_change(old: &[IpNet], new: &[IpNet]) -> bool {
    let old_set: BTreeSet<IpNet> = old.iter().copied().collect();
    let new_set: BTreeSet<IpNet> = new.iter().copied().collect();
    let moved: Vec<IpNet> = new_set
        .difference(&old_set)
        .chain(old_set.difference(&new_set))
        .copied()
        .collect();
    let (old4, old6) = covered(old);
    let (moved4, moved6) = covered(&moved);
    let over = |moved: u128, old: u128| {
        moved.saturating_mul(100) > LARGE_CHANGE_PERCENT.saturating_mul(old)
    };
    over(moved.len() as u128, old.len() as u128) || over(moved4, old4) || over(moved6, old6)
}

/// Entries added and removed from `old` to `new` (canonical strings, complete lists).
#[must_use]
pub fn diff(old: &[String], new: &[String]) -> (Vec<String>, Vec<String>) {
    let old: BTreeSet<&String> = old.iter().collect();
    let new: BTreeSet<&String> = new.iter().collect();
    let added = new.difference(&old).map(|s| (*s).clone()).collect();
    let removed = old.difference(&new).map(|s| (*s).clone()).collect();
    (added, removed)
}

/// Fingerprint (BLAKE3, hex) of an entry list. The confirmation names the pending state by it.
#[must_use]
pub fn hash_entries(entries: &[String]) -> String {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"swarmblock known service v1\n");
    for e in entries {
        hasher.update(e.as_bytes());
        hasher.update(b"\n");
    }
    hasher.finalize().to_hex().to_string()
}

/// Host of a download URL: the only part of it that reaches the state, the audit and the logs.
fn url_host(url: &str) -> String {
    reqwest::Url::parse(url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .unwrap_or_default()
}

/// Downloads all URLs of a service; all must succeed and have entries. Returns the merged networks.
async fn fetch_service(fetcher: &Fetcher, svc: &KnownServiceConfig) -> Result<Vec<IpNet>, String> {
    let mut nets = Vec::new();
    for url in &svc.urls {
        let host = url_host(url);
        let body = fetcher
            .body(url)
            .await
            .map_err(|e| format!("{}: {host}: {e}", svc.name))?;
        let list = parse_body(&body).map_err(|e| format!("{}: {host}: {e}", svc.name))?;
        // An error page with status 200 must not look like a list that lost its entries.
        if list.is_empty() {
            return Err(format!("{}: {host}: the list has no addresses", svc.name));
        }
        nets.extend(list);
    }
    Ok(merge(nets))
}

fn record_key(name: &str) -> String {
    format!("known_service:{name}")
}

/// Allowlist row of the adopted entries. Names are at most 48 characters, so the scope stays
/// within the 70 characters the store accepts for a scope.
fn adopted_scope(name: &str) -> String {
    format!("known:{name}")
}

fn confirmed_scope(name: &str) -> String {
    format!("known:{name}:confirmed")
}

fn pending_scope(name: &str) -> String {
    format!("known:{name}:pending")
}

impl<S: MasterStore> MasterState<S> {
    /// Stored state of a known service (empty before the first download). An empty list counts
    /// as no list.
    pub(crate) async fn known_record(&self, name: &str) -> Result<Record, MasterError> {
        let mut rec: Record = match self.store.get_state(&record_key(name)).await? {
            None => Record::default(),
            Some(text) => serde_json::from_str(&text).map_err(|_| {
                MasterError::Invalid(format!(
                    "the stored state of known service '{name}' is unreadable"
                ))
            })?,
        };
        rec.adopted = self
            .store
            .get_allowlist(&adopted_scope(name))
            .await?
            .filter(|l| !l.is_empty());
        rec.pending = self
            .store
            .get_allowlist(&pending_scope(name))
            .await?
            .filter(|l| !l.is_empty());
        rec.confirmed = self
            .store
            .get_allowlist(&confirmed_scope(name))
            .await?
            .filter(|l| !l.is_empty());
        Ok(rec)
    }

    // shortcut: one allowlist row holds at most 64 KiB of JSON (about 2,000 long IPv6 entries or more
    // short ones); a larger list fails this write and is recorded as a failure, upgrade to a table
    // of its own when a community list needs more entries.
    async fn save_record(&self, name: &str, rec: &Record) -> Result<(), MasterError> {
        let text = serde_json::to_string(rec).map_err(|e| MasterError::Invalid(e.to_string()))?;
        let now = self.now();
        // The lists first: they are the entries in force. The metadata follows, so a failed
        // list write leaves no timestamp that claims an adoption which did not happen.
        self.store
            .set_allowlist(
                &adopted_scope(name),
                rec.adopted.as_deref().unwrap_or_default(),
                now,
                "system",
            )
            .await?;
        self.store
            .set_allowlist(
                &pending_scope(name),
                rec.pending.as_deref().unwrap_or_default(),
                now,
                "system",
            )
            .await?;
        // Written last: a confirmed baseline is only moved once the adoption is stored.
        self.store
            .set_allowlist(
                &confirmed_scope(name),
                rec.confirmed.as_deref().unwrap_or_default(),
                now,
                "system",
            )
            .await?;
        self.store.set_state(&record_key(name), &text).await?;
        Ok(())
    }

    /// Networks adopted by all services of `scope`. The service `name` counts with `nets`
    /// instead of its stored state (`""`: no such service). Services that are not configured
    /// do not count, so a removed service leaves at the next start.
    pub(crate) async fn known_service_nets(
        &self,
        scope: KnownServiceScope,
        name: &str,
        nets: &[IpNet],
    ) -> Result<Vec<IpNet>, MasterError> {
        let mut out = Vec::new();
        for svc in self.known_services.iter().filter(|s| s.scope == scope) {
            if svc.name == name {
                out.extend_from_slice(nets);
                continue;
            }
            if let Some(adopted) = self.known_record(&svc.name).await?.adopted {
                out.extend(parse_entries_uncapped(&adopted).map_err(MasterError::Invalid)?);
            }
        }
        out.sort();
        out.dedup();
        Ok(out)
    }

    /// Replaces the adopted state of the known services at startup (before the startup
    /// adjustment passes). A failed community reload is logged; the start does not fail.
    pub(crate) async fn restore_known_services(&self) -> Result<(), MasterError> {
        let global = self
            .known_service_nets(KnownServiceScope::Global, "", &[])
            .await?;
        self.replace_services(global);
        if let Err(e) = self.reload_community_allowlist().await {
            tracing::error!(error = %e, "known services: community allowlist not loaded");
        }
        Ok(())
    }

    /// Downloads and adopts all configured known services (background job, at startup and
    /// every [`REFRESH_INTERVAL`]).
    pub(crate) async fn refresh_known_services(&self) {
        let fetcher = match Fetcher::production() {
            Ok(f) => f,
            Err(e) => {
                tracing::error!(error = %e, "known services: cannot build the HTTP client");
                return;
            }
        };
        for svc in &self.known_services {
            self.refresh_known_service(&fetcher, svc).await;
        }
    }

    /// One download of `svc`: fetch without a lock, then decide and adopt under `allowlist_lock`.
    /// A failure at any step (download, check, store) keeps the last state, is recorded and
    /// alarmed at most once a day.
    pub async fn refresh_known_service(&self, fetcher: &Fetcher, svc: &KnownServiceConfig) {
        let outcome = match fetch_service(fetcher, svc).await {
            Ok(nets) => {
                let file = self.read_community_file().await;
                match self.decide_known_service(svc, nets, file).await {
                    Ok(()) => Ok(()),
                    Err(e) => Err(e.to_string()),
                }
            }
            Err(reason) => Err(reason),
        };
        match outcome {
            Ok(()) => crate::metrics::known_service_fetch(&svc.name, true),
            Err(reason) => {
                crate::metrics::known_service_fetch(&svc.name, false);
                if let Err(e) = self.fail_known_service(svc, &reason).await {
                    tracing::error!(service = %svc.name, error = %e, "known service failure not recorded");
                }
            }
        }
    }

    async fn fail_known_service(
        &self,
        svc: &KnownServiceConfig,
        reason: &str,
    ) -> Result<(), MasterError> {
        let _guard = self.allowlist_lock.write().await;
        let mut rec = self.known_record(&svc.name).await?;
        self.fail_locked(svc, &mut rec, "alarm.known_service_failed", reason)
            .await
    }

    /// Records a failure and raises `key` at most once per day (lock held). The last adopted
    /// state stays in force.
    async fn fail_locked(
        &self,
        svc: &KnownServiceConfig,
        rec: &mut Record,
        key: &str,
        reason: &str,
    ) -> Result<(), MasterError> {
        let now = self.now();
        tracing::warn!(service = %svc.name, reason, "known service list not updated; the last state stays");
        rec.last_error = Some(reason.to_owned());
        rec.last_error_at = Some(now);
        if rec
            .last_alarm_at
            .is_none_or(|t| now.saturating_sub(t) >= ALARM_INTERVAL_MS)
        {
            rec.last_alarm_at = Some(now);
            self.audit(
                "system",
                key,
                Some(svc.name.clone()),
                serde_json::json!({ "reason": reason }),
            )
            .await;
        }
        self.save_record(&svc.name, rec).await
    }

    /// Decides on a downloaded list (under `allowlist_lock`): unchanged, adopted (small change
    /// against the last confirmed list), or pending (first download or large change).
    async fn decide_known_service(
        &self,
        svc: &KnownServiceConfig,
        nets: Vec<IpNet>,
        file: Result<Vec<IpNet>, MasterError>,
    ) -> Result<(), MasterError> {
        let _guard = self.allowlist_lock.write().await;
        let mut rec = self.known_record(&svc.name).await?;
        let now = self.now();
        let entries: Vec<String> = nets.iter().map(ToString::to_string).collect();
        if rec.adopted.as_deref() == Some(entries.as_slice()) {
            self.sync_adopted(svc, file).await?;
            rec.pending = None;
            rec.pending_at = None;
            rec.last_success_at = Some(now);
            rec.last_error = None;
            rec.last_error_at = None;
            return self.save_record(&svc.name, &rec).await;
        }
        let small = match rec.confirmed.as_deref() {
            Some(old) => {
                let old_nets = parse_entries_uncapped(old).map_err(MasterError::Invalid)?;
                !is_large_change(&old_nets, &nets)
            }
            None => false,
        };
        if small {
            // A newer small change replaces the pending list, adopted or refused alike.
            rec.pending = None;
            rec.pending_at = None;
            // Refusals are recorded and alarmed inside; nothing is changed then.
            self.adopt_known_service(svc, &nets, &mut rec, "system", false, file)
                .await?;
            return Ok(());
        }
        rec.last_success_at = Some(now);
        rec.last_error = None;
        rec.last_error_at = None;
        let (added, removed) = diff(rec.adopted.as_deref().unwrap_or_default(), &entries);
        let hash = hash_entries(&entries);
        rec.pending = Some(entries.clone());
        rec.pending_at = Some(now);
        self.save_record(&svc.name, &rec).await?;
        self.audit(
            "system",
            "alarm.known_service_pending",
            Some(svc.name.clone()),
            serde_json::json!({
                "hash": hash,
                "entries": entries.len(),
                "added_count": added.len(),
                "removed_count": removed.len(),
                "added": added.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                "removed": removed.iter().take(MAX_LISTED).collect::<Vec<_>>(),
            }),
        )
        .await;
        Ok(())
    }

    /// Brings memory and blocks in line with the stored adoption of `svc` (lock held). A write
    /// that failed after the adoption was stored leaves them behind; the next run finds them so.
    async fn sync_adopted(
        &self,
        svc: &KnownServiceConfig,
        file: Result<Vec<IpNet>, MasterError>,
    ) -> Result<(), MasterError> {
        match svc.scope {
            KnownServiceScope::Global => {
                let union = self
                    .known_service_nets(KnownServiceScope::Global, "", &[])
                    .await?;
                // Every run, not only on a difference: a failed apply or bump of an earlier run
                // leaves no difference to see. Both are cheap when nothing has changed.
                self.replace_services(union);
                // Same path as `adopt_known_service`: blocks adjusted, versions bumped, streams signaled.
                let adjusted = self.apply_allowlist_change(None, "system").await;
                let bumped = self.bump_allowlist_versions(None).await;
                self.bump_control();
                adjusted?;
                bumped?;
            }
            KnownServiceScope::Community => {
                self.apply_community_locked(file).await?;
            }
        }
        Ok(())
    }

    /// Adopts `nets` for `svc` (caller holds `allowlist_lock`, write side). The change is audited
    /// before anything is written. Returns `Ok(true)` if it was adopted, `Ok(false)` if it was
    /// refused (recorded and alarmed as `alarm.known_service_refused`; nothing changed).
    /// `confirmed`: an operator confirmed this list; it becomes the baseline of the 20 % rule.
    /// `file`: the community allowlist file, read before the lock was taken (community scope).
    ///
    /// # Errors
    /// Store, audit or apply failure.
    pub(crate) async fn adopt_known_service(
        &self,
        svc: &KnownServiceConfig,
        nets: &[IpNet],
        rec: &mut Record,
        actor: &str,
        confirmed: bool,
        file: Result<Vec<IpNet>, MasterError>,
    ) -> Result<bool, MasterError> {
        let entries: Vec<String> = nets.iter().map(ToString::to_string).collect();
        match svc.scope {
            KnownServiceScope::Global => {
                let union = self
                    .known_service_nets(KnownServiceScope::Global, &svc.name, nets)
                    .await?;
                let mut candidate = (*self.allow()).clone();
                candidate.set_services(union.clone());
                let (len, current) = (candidate.max_signed_len(), self.allow().max_signed_len());
                if refuses_signed_growth(current, len) {
                    let reason = format!(
                        "the effective allowlist would exceed {MAX_SIGNED_ALLOWLIST_ENTRIES} entries"
                    );
                    self.fail_locked(svc, rec, "alarm.known_service_refused", &reason)
                        .await?;
                    return Ok(false);
                }
                if self
                    .admin_block_fragmented_by(None, &candidate)
                    .await?
                    .is_some()
                {
                    let reason =
                        "an admin_wide block would be split into too many parts or removed";
                    self.fail_locked(svc, rec, "alarm.known_service_refused", reason)
                        .await?;
                    return Ok(false);
                }
                self.store_adoption(svc, &entries, rec, actor, confirmed)
                    .await?;
                self.replace_services(union);
                // Same path as `PUT /allowlist`: blocks are adjusted, versions bumped, streams signaled.
                let adjusted = self.apply_allowlist_change(None, actor).await;
                let bumped = self.bump_allowlist_versions(None).await;
                self.bump_control();
                adjusted?;
                bumped?;
            }
            KnownServiceScope::Community => {
                self.store_adoption(svc, &entries, rec, actor, confirmed)
                    .await?;
                self.apply_community_locked(file).await?;
            }
        }
        Ok(true)
    }

    /// Audit (fail-closed), then the stored state of the adoption.
    async fn store_adoption(
        &self,
        svc: &KnownServiceConfig,
        entries: &[String],
        rec: &mut Record,
        actor: &str,
        confirmed: bool,
    ) -> Result<(), MasterError> {
        let (added, removed) = diff(rec.adopted.as_deref().unwrap_or_default(), entries);
        self.audit_checked(
            actor,
            "known_service.adopt",
            Some(svc.name.clone()),
            serde_json::json!({
                "scope": svc.scope.as_str(),
                "entries": entries.len(),
                "added_count": added.len(),
                "removed_count": removed.len(),
                "added": added.iter().take(MAX_LISTED).collect::<Vec<_>>(),
                "removed": removed.iter().take(MAX_LISTED).collect::<Vec<_>>(),
            }),
        )
        .await?;
        let now = self.now();
        rec.adopted = Some(entries.to_vec());
        rec.adopted_at = Some(now);
        if confirmed {
            rec.confirmed = Some(entries.to_vec());
        }
        rec.pending = None;
        rec.pending_at = None;
        rec.last_success_at = Some(now);
        rec.last_error = None;
        rec.last_error_at = None;
        self.save_record(&svc.name, rec).await
    }
}

/// Addresses of the IPv4 networks in `entries` (the stored canonical form).
pub(crate) fn ipv4_addresses(entries: &[String]) -> Result<u64, MasterError> {
    let nets = parse_entries_uncapped(entries).map_err(MasterError::Invalid)?;
    Ok(u64::try_from(covered(&nets).0).unwrap_or(u64::MAX))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn nets(v: &[&str]) -> Vec<IpNet> {
        v.iter()
            .map(|s| {
                s.parse::<IpNet>()
                    .or_else(|_| s.parse::<IpAddr>().map(IpNet::from))
                    .unwrap()
            })
            .collect()
    }

    #[test]
    fn cloudflare_style_text_is_parsed_with_comments() {
        let body = b"173.245.48.0/20\n103.21.244.0/22\n# comment line\n2400:cb00::/32 ; trailing\n";
        let got = parse_body(body).unwrap();
        assert_eq!(
            got,
            nets(&["173.245.48.0/20", "103.21.244.0/22", "2400:cb00::/32"])
        );
    }

    #[test]
    fn root_hints_style_yields_addresses_and_skips_names_and_ttls() {
        let body =
            b";  root hints\n.                        3600000      NS    A.ROOT-SERVERS.NET.\n\
A.ROOT-SERVERS.NET.      3600000      A     198.41.0.4\n\
A.ROOT-SERVERS.NET.      3600000      AAAA  2001:503:ba3e::2:30\n";
        let got = parse_body(body).unwrap();
        assert_eq!(got, nets(&["198.41.0.4", "2001:503:ba3e::2:30"]));
    }

    #[test]
    fn json_style_collects_every_string_value_that_is_a_network() {
        let body = br#"{"creationTime":"2024-01-03T10:00:00.121331","prefixes":[{"ipv4Prefix":"157.55.39.0/24"},{"ipv6Prefix":"2001:4860:4801::/64"}]}"#;
        let got = parse_body(body).unwrap();
        assert_eq!(got, nets(&["157.55.39.0/24", "2001:4860:4801::/64"]));
        let fastly = br#"{"addresses":["23.235.32.0/20"],"ipv6_addresses":["2a04:4e42::/32"]}"#;
        assert_eq!(parse_body(fastly).unwrap().len(), 2);
    }

    #[test]
    fn private_too_wide_and_non_canonical_entries_reject_the_body() {
        assert!(parse_body(b"10.0.0.0/8\n")
            .unwrap_err()
            .contains("not public"));
        assert!(parse_body(b"44.0.0.0/7\n").unwrap_err().contains("wider"));
        assert!(parse_body(b"2600::/18\n").unwrap_err().contains("wider"));
        assert!(parse_body(b"45.33.32.1/24\n")
            .unwrap_err()
            .contains("canonical"));
        assert!(parse_body(b"45.33.32.0/24\n10.1.2.3\n").is_err());
        assert!(parse_body(b"0.0.0.0/0\n").is_err());
    }

    #[test]
    fn body_without_addresses_is_an_empty_list() {
        assert!(parse_body(b"# nothing here\nfoo bar\n").unwrap().is_empty());
        assert!(parse_body(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn merge_drops_contained_and_joins_siblings() {
        let got = merge(nets(&[
            "10.0.0.0/24",
            "10.0.1.0/24",
            "45.33.0.0/16",
            "45.33.32.0/24",
            "8.8.8.0/25",
            "8.8.8.128/25",
        ]));
        assert_eq!(got, nets(&["8.8.8.0/24", "10.0.0.0/23", "45.33.0.0/16"]));
        // Adjacent but not siblings stay apart.
        let got = merge(nets(&["10.0.1.0/24", "10.0.2.0/24"]));
        assert_eq!(got, nets(&["10.0.1.0/24", "10.0.2.0/24"]));
        // Chains of siblings merge all the way up.
        let got = merge(nets(&["10.0.0.0/25", "10.0.0.128/25", "10.0.1.0/24"]));
        assert_eq!(got, nets(&["10.0.0.0/23"]));
    }

    #[test]
    fn twenty_percent_rule_in_both_directions() {
        let base: Vec<IpNet> = (0..10u8)
            .map(|i| format!("45.{i}.0.0/16").parse().unwrap())
            .collect();
        // One of ten entries moved (10 %): not large.
        assert!(!is_large_change(&base, &base[..9]));
        // Two of ten moved (20 %) is not "more than 20 %".
        assert!(!is_large_change(&base, &base[..8]));
        // Three of ten removed (30 %): large.
        assert!(is_large_change(&base, &base[..7]));
        // Two entries replaced in a list of ten: four moved (40 %), large.
        let mut swapped = base.clone();
        swapped[0] = "46.0.0.0/16".parse().unwrap();
        swapped[1] = "46.1.0.0/16".parse().unwrap();
        assert!(is_large_change(&base, &swapped));
        // The first list is always large.
        assert!(is_large_change(&[], &base));
        // Space rule alone: the entry count barely moves (2 of 11), but the one IPv6 /19 is
        // replaced by a /20 that covers far less space of the family.
        let mut old: Vec<IpNet> = (0..10u8)
            .map(|i| format!("2400:{i}::/48").parse().unwrap())
            .collect();
        old.push("2a00::/19".parse().unwrap());
        let mut new = old.clone();
        new.pop();
        new.push("2a20::/20".parse().unwrap());
        assert!(
            is_large_change(&old, &new),
            "more than 20 % of the IPv6 space moves"
        );
        // The same count of entries, but small networks only: not large.
        let mut small = old.clone();
        small[0] = "2400:20::/48".parse().unwrap();
        assert!(!is_large_change(&old, &small));
    }

    #[test]
    fn ipv4_mapped_prefixes_are_checked_as_the_ipv4_network_they_stand_for() {
        // `::ffff:176.0.0.0/100` is 176.0.0.0/4: too wide, even though /100 is a legal IPv6 width.
        assert!(parse_body(b"::ffff:176.0.0.0/100\n")
            .unwrap_err()
            .contains("wider than /8"));
        // `::ffff:45.0.0.0/104` is 45.0.0.0/8 and is kept as that IPv4 network.
        assert_eq!(
            parse_body(b"::ffff:45.0.0.0/104\n").unwrap(),
            nets(&["45.0.0.0/8"])
        );
    }

    #[test]
    fn merge_never_widens_past_the_minimum_prefix() {
        // Two /8 siblings would form a /7: refused, so both stay.
        assert_eq!(
            merge(nets(&["8.0.0.0/8", "9.0.0.0/8"])),
            nets(&["8.0.0.0/8", "9.0.0.0/8"])
        );
        // Two /19 siblings would form a /18: refused, so both stay.
        assert_eq!(
            merge(nets(&["2a00::/19", "2a20::/19"])),
            nets(&["2a00::/19", "2a20::/19"])
        );
    }

    #[test]
    fn diff_and_hash_are_stable() {
        let a = vec!["1.0.0.0/8".to_owned(), "2.0.0.0/8".to_owned()];
        let b = vec!["2.0.0.0/8".to_owned(), "3.0.0.0/8".to_owned()];
        let (added, removed) = diff(&a, &b);
        assert_eq!(added, vec!["3.0.0.0/8".to_owned()]);
        assert_eq!(removed, vec!["1.0.0.0/8".to_owned()]);
        assert_eq!(hash_entries(&a), hash_entries(&a));
        assert_ne!(hash_entries(&a), hash_entries(&b));
    }
}

#[cfg(test)]
mod sync_tests {
    use std::sync::Arc;

    use super::*;
    use crate::clock::SystemClock;
    use crate::config::MasterConfig;
    use crate::identity::MasterIdentity;
    use crate::init::{init, open_initialized_store, open_keystore};
    use crate::store::{AllowlistStore, ZoneStore};

    struct Cleanup(std::path::PathBuf);
    impl Drop for Cleanup {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn a_run_repeats_apply_and_bump_after_memory_already_changed() {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = Cleanup(std::env::temp_dir().join(format!("swb-known-sync-{hex}")));
        std::fs::create_dir_all(&dir.0).unwrap();
        let svc = KnownServiceConfig {
            name: "edge".into(),
            // Never fetched in this test; the config only needs one URL.
            urls: vec!["https://edge.example.invalid/list".into()],
            scope: KnownServiceScope::Global,
        };
        let mut cfg = MasterConfig::for_tests("m1", dir.0.join("data"));
        cfg.known_services = vec![svc.clone()];
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let now = crate::util::now_millis();
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
        store.create_zone("z", "{}", now).await.unwrap();

        // First run: the stored adoption reaches memory and the zone gets its fingerprint.
        let first: Vec<String> = vec!["45.0.200.0/24".into()];
        store
            .set_allowlist("known:edge", &first, now, "system")
            .await
            .unwrap();
        state.sync_adopted(&svc, Ok(Vec::new())).await.unwrap();
        let before = store.get_zone("z").await.unwrap().unwrap().version;

        // A later change is stored and reaches memory, but its apply and bump failed: the next
        // run must still repeat both, although memory and store already agree.
        let second: Vec<String> = vec!["45.0.201.0/24".into()];
        store
            .set_allowlist("known:edge", &second, now, "system")
            .await
            .unwrap();
        state.replace_services(vec!["45.0.201.0/24".parse().unwrap()]);
        state.sync_adopted(&svc, Ok(Vec::new())).await.unwrap();
        assert!(store.get_zone("z").await.unwrap().unwrap().version > before);
    }
}
