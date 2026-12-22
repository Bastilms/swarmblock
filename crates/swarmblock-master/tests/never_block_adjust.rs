//! Retroactive never-block adjustment: existing active block decisions are cut or withdrawn
//! when the never-block set of a zone changes (client approval, client address change, peer
//! added or endpoint changed, resolved peer addresses changed, startup).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use ipnet::IpNet;
use swarmblock_core::blocklist::ip_prefix_to_net;
use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_master::admin::{Actor, Admin, AdminError};
use swarmblock_master::bus::DeltaStream;
use swarmblock_master::clock::{Clock, ManualClock, SystemClock};
use swarmblock_master::config::{MasterConfig, PeerConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::peer::{export_peer_offer, ImportParams, PeerUpdate};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AuditEvent, AuditLog, Change, ClientKind, ClientStatus, ClientStore, DecisionStore, NewClient,
    SqliteStore, StateStore, ZoneStore,
};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, IpPrefix, OverrideClass};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-nb-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn now_ms() -> i64 {
    swarmblock_master::util::now_millis()
}

/// Start of the current hour (Unix ms): manual clocks start here, so that "same hour" rules
/// are deterministic.
fn hour_start() -> i64 {
    let now = now_ms();
    now - now.rem_euclid(3_600_000)
}

const MIN: i64 = 60_000;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

struct Node {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    state: Arc<MasterState<SqliteStore>>,
}

impl Node {
    /// A master with zone `z`; `endpoint` is its own public peer endpoint.
    async fn start(id: &str, endpoint: &str) -> Self {
        Self::start_with_clock(id, endpoint, Arc::new(SystemClock)).await
    }

    /// As [`Self::start`], with the given clock (manual clocks for time-dependent rules).
    async fn start_with_clock(id: &str, endpoint: &str, clock: Arc<dyn Clock>) -> Self {
        let tmp = TempDir::new();
        let cfg = MasterConfig {
            peer: PeerConfig {
                public_endpoint: Some(endpoint.into()),
                tls_server_name: Some("localhost".into()),
                ..PeerConfig::default()
            },
            ..MasterConfig::for_tests(id, tmp.0.join("data"))
        };
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let state = MasterState::new(store.clone(), identity, &cfg, clock).unwrap();
        store
            .create_zone(
                "z",
                &serde_json::to_string(&ZonePolicy::default()).unwrap(),
                now_ms(),
            )
            .await
            .unwrap();
        Self {
            _tmp: tmp,
            cfg,
            store,
            state,
        }
    }

    fn admin(&self) -> Admin<SqliteStore> {
        Admin::new(self.state.clone())
    }

    /// Target networks of the active block decisions of zone `z`.
    async fn active_blocks(&self) -> Vec<IpNet> {
        self.store
            .active_decisions("z", now_ms())
            .await
            .unwrap()
            .iter()
            .filter(|d| d.action == i32::from(Action::Block))
            .filter_map(|d| d.target.as_ref().and_then(|t| ip_prefix_to_net(t).ok()))
            .collect()
    }

    async fn audit(&self) -> Vec<AuditEvent> {
        self.store.list(200, None).await.unwrap()
    }
}

fn prefix(ip: [u8; 4], len: u32) -> IpPrefix {
    IpPrefix {
        addr: ip.to_vec(),
        prefix_len: len,
    }
}

/// A shareable local block (as `issue_decisions` creates it).
fn local_block(n: u8, ip: [u8; 4], len: u32) -> DecisionBody {
    let mut id = vec![9u8; 16];
    id[15] = n;
    DecisionBody {
        decision_id: id,
        zone_id: "z".into(),
        shareable: true,
        target: Some(prefix(ip, len)),
        action: Action::Block.into(),
        source: DecisionSource::Local.into(),
        score: 3.0,
        confidence: 1.0,
        scenarios: vec!["ssh-bruteforce".into()],
        created_at_ms: now_ms(),
        // Long-lived: some tests move the manual clock by many hours.
        expires_at_ms: now_ms() + 40 * 24 * 3_600_000,
        origin_master_id: "nb".into(),
        ..DecisionBody::default()
    }
}

async fn put(n: &Node, body: DecisionBody) -> DecisionBody {
    let saved = n.store.put_decision("z", body).await.unwrap();
    n.state.publish_upsert("z", saved.clone()).await;
    saved
}

async fn add_pending_client(n: &Node, client_id: &str) {
    n.store
        .add_client(&NewClient {
            zone_id: "z".into(),
            client_id: client_id.into(),
            kind: ClientKind::Client,
            hybrid_public_key: HybridKeyPair::generate().unwrap().public_key().to_bytes(),
            cert_serial: None,
            enrolled_at: now_ms(),
        })
        .await
        .unwrap();
}

async fn approve(n: &Node, client_id: &str) {
    n.admin()
        .approve_client("z", client_id, &Actor::admin("root"))
        .await
        .unwrap();
}

/// Number of audit entries with `action` whose details carry `trigger`.
fn audit_with(entries: &[AuditEvent], action: &str, trigger: &str) -> usize {
    entries
        .iter()
        .filter(|e| e.action == action && e.details["trigger"] == trigger)
        .count()
}

async fn next_events(s: &mut Box<dyn DeltaStream>, n: usize) -> Vec<Change> {
    let mut out = Vec::new();
    for _ in 0..n {
        let ev = tokio::time::timeout(std::time::Duration::from_secs(10), s.recv())
            .await
            .expect("timed out waiting for a change")
            .expect("client stream ended early");
        out.push(ev.change);
    }
    out
}

#[tokio::test]
async fn approval_cuts_block_on_new_clients_address_and_peers_get_the_revocation() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let db = sqlx_pool(&a).await;
    let d1 = put(&a, local_block(1, [45, 67, 89, 0], 24)).await;
    add_pending_client(&a, "c1").await;
    // The address of the pending client is known; it is protected from the approval on.
    a.state.note_client_ip("z", "c1", ip("45.67.89.9"));
    let mut stream = a.state.bus.subscribe("z").await.unwrap();

    approve(&a, "c1").await;

    let blocks = a.active_blocks().await;
    assert!(
        !blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))),
        "no active block covers the client: {blocks:?}"
    );
    assert_eq!(
        blocks.len(),
        8,
        "the /24 without the client's /32 is 8 parts"
    );
    assert!(!a
        .store
        .active_decisions("z", now_ms())
        .await
        .unwrap()
        .iter()
        .any(|d| d.decision_id == d1.decision_id));
    assert_eq!(
        revocation_rows(&db).await,
        1,
        "peers receive the revocation"
    );

    // Subscribers see one consistent chain: removal first, then the parts, consecutive versions.
    let events = next_events(&mut stream, 9).await;
    let mut versions = Vec::new();
    match &events[0] {
        Change::Remove {
            decision_id,
            version,
        } => {
            assert_eq!(decision_id, &d1.decision_id);
            versions.push(*version);
        }
        other => panic!("expected removal first, got {other:?}"),
    }
    for ev in &events[1..] {
        match ev {
            Change::Upsert(part) => versions.push(part.version),
            other => panic!("expected parts after the removal, got {other:?}"),
        }
    }
    let first = versions[0];
    assert_eq!(versions, (first..first + 9).collect::<Vec<u64>>());

    let audit = a.audit().await;
    assert_eq!(
        audit_with(&audit, "never_block.adjust_decisions", "client_approved"),
        1,
        "one audit entry per run with the trigger"
    );
}

#[tokio::test]
async fn approval_keeps_admin_wide_block_that_would_vanish_and_succeeds() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let mut admin_block = local_block(2, [45, 67, 89, 9], 32);
    admin_block.override_class = OverrideClass::AdminWide.into();
    admin_block.source = DecisionSource::Manual.into();
    admin_block.shareable = false;
    let kept = put(&a, admin_block).await;
    add_pending_client(&a, "c2").await;
    a.state.note_client_ip("z", "c2", ip("45.67.89.9"));

    // The approval succeeds although the admin block cannot be cut.
    approve(&a, "c2").await;

    let active = a.store.active_decisions("z", now_ms()).await.unwrap();
    assert!(
        active.iter().any(|d| d.decision_id == kept.decision_id),
        "admin_wide block is kept"
    );
    let audit = a.audit().await;
    assert_eq!(
        audit_with(&audit, "alarm.admin_wide_block_kept", "client_approved"),
        1
    );
    assert_eq!(
        audit_with(&audit, "never_block.adjust_decisions", "client_approved"),
        1
    );
    let client = a.store.get_client("z", "c2").await.unwrap().unwrap();
    assert_eq!(client.status, ClientStatus::Active);
}

#[tokio::test]
async fn client_ip_change_keeps_existing_block_and_raises_one_alarm() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c3").await;
    // Approved without a known address: nothing is confirmed yet.
    approve(&a, "c3").await;
    put(&a, local_block(3, [45, 67, 89, 0], 24)).await;
    let db = sqlx_pool(&a).await;

    // First address of the client: a change, but the existing block stays whole.
    assert!(a.state.client_ip_seen("z", "c3", ip("45.67.89.9")).await);
    let blocks = a.active_blocks().await;
    assert_eq!(
        blocks.len(),
        1,
        "the /24 is not cut by an unconfirmed address"
    );
    assert!(blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(
        count_action(&a.audit().await, "alarm.client_address_changed"),
        1
    );
    assert_eq!(
        a.state.open_address_alarm("z", "c3"),
        Some(ip("45.67.89.9"))
    );

    // The same address again: no change, no second alarm.
    assert!(!a.state.client_ip_seen("z", "c3", ip("45.67.89.9")).await);
    assert_eq!(
        count_action(&a.audit().await, "alarm.client_address_changed"),
        1
    );

    // An administrator confirms the current address: the block is cut and revoked at the peers.
    let outcome = a
        .admin()
        .confirm_client_address("z", "c3", ip("45.67.89.9"), &Actor::admin("root"))
        .await
        .unwrap();
    assert_eq!(outcome.cut, 1);
    let blocks = a.active_blocks().await;
    assert_eq!(
        blocks.len(),
        8,
        "the /24 without the client's /32 is 8 parts"
    );
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(
        revocation_rows(&db).await,
        1,
        "peers receive the revocation"
    );
    assert_eq!(a.state.open_address_alarm("z", "c3"), None);
}

#[tokio::test]
async fn confirmation_refuses_a_stale_address_and_changes_nothing() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c9").await;
    a.state.note_client_ip("z", "c9", ip("45.67.89.9"));
    approve(&a, "c9").await;
    put(&a, local_block(9, [45, 67, 89, 0], 24)).await;
    // The client moved on; the administrator reviewed the old address.
    a.state.client_ip_seen("z", "c9", ip("45.67.89.10")).await;

    let err = a
        .admin()
        .confirm_client_address("z", "c9", ip("45.67.89.9"), &Actor::admin("root"))
        .await
        .unwrap_err();
    assert!(
        matches!(err, AdminError::InvalidState(_)),
        "stale address is refused: {err:?}"
    );
    assert_eq!(a.active_blocks().await.len(), 1, "the block stays whole");
    assert_eq!(
        count_action(&a.audit().await, "client.confirm_address"),
        0,
        "nothing was intended, so nothing is audited"
    );
    // A pending client has no confirmable address.
    add_pending_client(&a, "c10").await;
    let err = a
        .admin()
        .confirm_client_address("z", "c10", ip("45.67.89.10"), &Actor::admin("root"))
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        AdminError::NotFound | AdminError::InvalidState(_)
    ));
}

#[tokio::test]
async fn admin_wide_keep_alarm_is_written_once_per_block_and_cause() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let mut admin_block = local_block(41, [45, 67, 89, 9], 32);
    admin_block.override_class = OverrideClass::AdminWide.into();
    admin_block.source = DecisionSource::Manual.into();
    admin_block.shareable = false;
    put(&a, admin_block).await;
    add_pending_client(&a, "c11").await;
    a.state.note_client_ip("z", "c11", ip("45.67.89.9"));
    approve(&a, "c11").await;
    assert_eq!(
        count_action(&a.audit().await, "alarm.admin_wide_block_kept"),
        1
    );

    // Confirmation is another trigger cause: one alarm more for the same block.
    a.admin()
        .confirm_client_address("z", "c11", ip("45.67.89.9"), &Actor::admin("root"))
        .await
        .unwrap();
    assert_eq!(
        count_action(&a.audit().await, "alarm.admin_wide_block_kept"),
        2
    );

    // Repeating the confirmation runs the same block with the same cause: no further alarm.
    a.admin()
        .confirm_client_address("z", "c11", ip("45.67.89.9"), &Actor::admin("root"))
        .await
        .unwrap();
    assert_eq!(
        count_action(&a.audit().await, "alarm.admin_wide_block_kept"),
        2
    );
}

#[tokio::test]
async fn adjustment_audit_names_the_cause_and_the_outcome() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    put(&a, local_block(12, [45, 67, 89, 0], 24)).await;
    add_pending_client(&a, "c12").await;
    a.state.note_client_ip("z", "c12", ip("45.67.89.9"));
    approve(&a, "c12").await;

    let audit = a.audit().await;
    let run = audit
        .iter()
        .find(|e| {
            e.action == "never_block.adjust_decisions" && e.details["trigger"] == "client_approved"
        })
        .expect("intent entry");
    assert_eq!(run.details["result"], "intended");
    assert_eq!(run.details["cause"]["client_id"], "c12");
    assert_eq!(run.details["cause"]["address"], "45.67.89.9");
    let result = audit
        .iter()
        .find(|e| {
            e.action == "never_block.adjust_result" && e.details["trigger"] == "client_approved"
        })
        .expect("outcome entry");
    assert_eq!(result.details["result"], "completed");
    assert_eq!(result.details["cut"], 1);
    assert_eq!(result.details["revoked"], 0);
    assert_eq!(result.details["decisions_failed"], 0);
    assert_eq!(result.details["cause"]["client_id"], "c12");
}

#[tokio::test]
async fn failed_adjustment_stays_pending_until_the_retry_job_runs_it() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    let db = sqlx_pool(&a).await;
    put(&a, local_block(30, [45, 67, 89, 0], 24)).await;
    add_pending_client(&a, "c6").await;
    a.state.note_client_ip("z", "c6", ip("45.67.89.9"));
    // Injected failure: every revocation insert fails.
    sqlx::query(
        "CREATE TRIGGER fail_revocations BEFORE INSERT ON peer_revocations \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .execute(&db)
    .await
    .unwrap();

    // The approval itself succeeds; the adjustment of the block fails and is left unchanged.
    approve(&a, "c6").await;
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "failed decision unchanged"
    );
    assert_eq!(
        count_action(&a.audit().await, "never_block.adjust_decision_failed"),
        1
    );

    // Injection removed. The first retry is due after the first backoff (10 minutes), not before.
    sqlx::query("DROP TRIGGER fail_revocations")
        .execute(&db)
        .await
        .unwrap();
    a.state.retry_pending_adjustments().await.unwrap();
    assert_eq!(a.active_blocks().await.len(), 1, "not due yet");
    clock.advance(10 * MIN);
    a.state.retry_pending_adjustments().await.unwrap();
    let blocks = a.active_blocks().await;
    assert_eq!(blocks.len(), 8, "the /24 is cut around the client's /32");
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(revocation_rows(&db).await, 1);

    // Nothing is pending anymore: another retry writes no run.
    let runs = count_action(&a.audit().await, "never_block.adjust_decisions");
    clock.advance(24 * 60 * MIN);
    a.state.retry_pending_adjustments().await.unwrap();
    assert_eq!(
        count_action(&a.audit().await, "never_block.adjust_decisions"),
        runs
    );
}

#[tokio::test]
async fn peer_added_cuts_block_on_its_endpoint() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let b = Node::start("nb-b", "45.67.89.30:7445").await;
    put(&a, local_block(4, [45, 67, 89, 0], 24)).await;

    let offer = export_peer_offer(&b.cfg).await.unwrap().encode().unwrap();
    a.state
        .import_peer(&offer, ImportParams::default())
        .await
        .unwrap();

    let blocks = a.active_blocks().await;
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.30"))));
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "peer_changed"
        ),
        1
    );
}

#[tokio::test]
async fn peer_endpoint_change_cuts_block_on_the_new_endpoint() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let b = Node::start("nb-b", "45.67.90.30:7445").await;
    let offer = export_peer_offer(&b.cfg).await.unwrap().encode().unwrap();
    a.state
        .import_peer(&offer, ImportParams::default())
        .await
        .unwrap();
    put(&a, local_block(5, [45, 67, 89, 0], 24)).await;

    a.state
        .update_peer(
            "nb-b",
            PeerUpdate {
                endpoint: Some("45.67.89.31:7445".into()),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();

    let blocks = a.active_blocks().await;
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.31"))));
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "peer_changed"
        ),
        1
    );
}

#[tokio::test]
async fn resolved_peer_address_is_adjusted_only_when_seen_in_two_refreshes() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    let b = Node::start("nb-b", "45.67.90.30:7445").await;
    let offer = export_peer_offer(&b.cfg).await.unwrap().encode().unwrap();
    a.state
        .import_peer(&offer, ImportParams::default())
        .await
        .unwrap();
    // A host name endpoint: its addresses come from the resolution cache.
    let endpoint = "peer-b.example:7445";
    a.state
        .update_peer(
            "nb-b",
            PeerUpdate {
                endpoint: Some(endpoint.into()),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    let endpoints = vec![endpoint.to_owned()];
    put(&a, local_block(6, [45, 67, 89, 0], 24)).await;
    let answer = || vec![(endpoint.to_owned(), vec![ip("45.67.89.9")])];

    // Seen once: the cache protects new blocks, but the existing block is not adjusted.
    let changed = a
        .state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert!(changed);
    assert_eq!(a.active_blocks().await.len(), 1);
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "peer_address_resolved"
        ),
        0
    );

    // Seen again in the next refresh, but first seen only moments ago: not admitted yet.
    clock.advance(10_000);
    let changed = a
        .state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert!(!changed, "the same set again");
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "two refreshes within seconds do not admit the address"
    );

    // Seen in a consecutive refresh 30 minutes after the first sighting: adjusted.
    clock.advance(30 * MIN);
    a.state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    let blocks = a.active_blocks().await;
    assert_eq!(blocks.len(), 8);
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "peer_address_resolved"
        ),
        1
    );

    // Already adjusted: a further identical answer runs nothing.
    a.state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "peer_address_resolved"
        ),
        1
    );
}

#[tokio::test]
async fn resolved_peer_addresses_are_adjusted_at_most_16_per_hour() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    let b = Node::start("nb-b", "45.67.90.30:7445").await;
    let offer = export_peer_offer(&b.cfg).await.unwrap().encode().unwrap();
    a.state
        .import_peer(&offer, ImportParams::default())
        .await
        .unwrap();
    let endpoint = "peer-b.example:7445";
    a.state
        .update_peer(
            "nb-b",
            PeerUpdate {
                endpoint: Some(endpoint.into()),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    let endpoints = vec![endpoint.to_owned()];
    // One /32 block per address, so every adjusted address is visible as a withdrawn block.
    let addrs: Vec<IpAddr> = (1..=17u8).map(|i| ip(&format!("45.67.89.{i}"))).collect();
    for i in 1..=17u8 {
        put(&a, local_block(50 + i, [45, 67, 89, i], 32)).await;
    }
    let answer = || vec![(endpoint.to_owned(), addrs.clone())];

    a.state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert_eq!(
        a.active_blocks().await.len(),
        17,
        "first sighting: nothing adjusted"
    );

    // Second refresh 30 minutes later (same hour): the DNS rule admits the addresses.
    clock.advance(30 * MIN);
    a.state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    // 16 addresses are adjusted in this hour; the 17th is held back.
    let blocks = a.active_blocks().await;
    let still_covered: Vec<IpAddr> = addrs
        .iter()
        .copied()
        .filter(|addr| blocks.iter().any(|n| n.contains(addr)))
        .collect();
    assert_eq!(still_covered, vec![ip("45.67.89.17")]);
    let audit = a.audit().await;
    assert_eq!(
        count_action(&audit, "alarm.peer_address_adjust_capped"),
        1,
        "the held back address raises an alarm"
    );

    // Within the hour the budget is used up: the held back address is not adjusted, and the
    // alarm for this endpoint and hour is not repeated.
    clock.advance(MIN);
    a.state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert_eq!(a.active_blocks().await.len(), 1);
    assert_eq!(
        count_action(&a.audit().await, "alarm.peer_address_adjust_capped"),
        1,
        "one capped alarm per endpoint and hour"
    );
}
#[tokio::test]
async fn startup_applies_only_confirmed_client_addresses() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c4").await;
    approve(&a, "c4").await;
    // The last seen address was never confirmed by an administrator.
    a.store
        .set_client_last_addr("z", "c4", "45.67.89.9")
        .await
        .unwrap();
    put(&a, local_block(8, [45, 67, 89, 0], 24)).await;

    let restarted = restart(&a).await;
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "an unconfirmed address does not lift the block at startup"
    );

    // Confirmed on the restarted master; the block is cut at once.
    Admin::new(restarted)
        .confirm_client_address("z", "c4", ip("45.67.89.9"), &Actor::admin("root"))
        .await
        .unwrap();
    assert!(!a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("45.67.89.9"))));

    // A block stored over the confirmed address (not possible through the API) is cut at the
    // next start: the confirmation survived the restart.
    put(&a, local_block(10, [45, 67, 89, 0], 24)).await;
    restart(&a).await;
    assert!(!a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(
        audit_with(&a.audit().await, "never_block.adjust_decisions", "startup"),
        1,
        "only the run that had work is audited"
    );
}

/// Starts a second master state on the same store, as after a restart.
async fn restart(a: &Node) -> Arc<MasterState<SqliteStore>> {
    let restarted = MasterState::new(
        a.store.clone(),
        a.state.identity.clone(),
        &a.cfg,
        Arc::new(SystemClock),
    )
    .unwrap();
    restarted.restore_runtime().await.unwrap();
    restarted
}

/// Number of audit entries with `action`.
fn count_action(entries: &[AuditEvent], action: &str) -> usize {
    entries.iter().filter(|e| e.action == action).count()
}
/// Second connection to the database file of `a` (revocation rows are counted there).
async fn sqlx_pool(a: &Node) -> sqlx::SqlitePool {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(a.cfg.db_path()))
        .await
        .unwrap()
}

async fn revocation_rows(db: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM peer_revocations")
        .fetch_one(db)
        .await
        .unwrap()
}

#[tokio::test]
async fn stale_confirmed_address_does_not_protect_blocks_at_startup() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c7").await;
    a.state.note_client_ip("z", "c7", ip("45.67.89.9"));
    // Approval confirms .89.9; the client then moves on to another address.
    approve(&a, "c7").await;
    a.state.client_ip_seen("z", "c7", ip("45.67.200.5")).await;
    a.store
        .set_client_last_addr("z", "c7", "45.67.200.5")
        .await
        .unwrap();
    // The block on the confirmed address is allowed while the client is elsewhere.
    put(&a, local_block(7, [45, 67, 89, 0], 24)).await;
    assert_eq!(a.active_blocks().await.len(), 1);

    // The startup pass must not cut it: the stored confirmation protects nothing while the
    // client is at another address.
    restart(&a).await;
    let blocks = a.active_blocks().await;
    assert_eq!(blocks.len(), 1, "the /24 stays whole");
    assert_eq!(blocks[0].prefix_len(), 24);
}

#[tokio::test]
async fn client_address_checks_are_rate_limited_and_audited_once_per_hour() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    add_pending_client(&a, "c8").await;
    approve(&a, "c8").await;
    put(&a, local_block(8, [45, 67, 89, 0], 24)).await;
    let alarms = |entries: &[AuditEvent]| count_action(entries, "alarm.client_address_changed");

    // First address: checked, alarm and audit entry.
    assert!(a.state.client_ip_seen("z", "c8", ip("45.67.89.9")).await);
    assert_eq!(alarms(&a.audit().await), 1);

    // Two more addresses within 10 minutes: no covering check, so no audit entry.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c8", ip("45.67.89.10")).await);
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c8", ip("45.67.89.11")).await);
    assert_eq!(alarms(&a.audit().await), 1);

    // Check again after 10 minutes, still in the same hour: the alarm is not audited again.
    clock.advance(9 * MIN);
    assert!(a.state.client_ip_seen("z", "c8", ip("45.67.89.12")).await);
    assert_eq!(alarms(&a.audit().await), 1, "at most one entry per hour");

    // Next hour: the entry is written and reports the skipped checks and the suppressed alarm.
    clock.advance(60 * MIN);
    assert!(a.state.client_ip_seen("z", "c8", ip("45.67.89.13")).await);
    let entries = a.audit().await;
    assert_eq!(alarms(&entries), 2);
    let last = entries
        .iter()
        .filter(|e| e.action == "alarm.client_address_changed")
        .max_by_key(|e| e.id)
        .unwrap();
    assert_eq!(
        last.details["checks_skipped_since_last_entry"].as_u64(),
        Some(2)
    );
    // The two addresses skipped inside the interval were checked at the next free slot (.12 is
    // the current one): their alarms were counted in the hour, not audited.
    assert_eq!(
        last.details["addresses_not_audited_since_last_entry"].as_u64(),
        Some(3)
    );
    assert_eq!(
        a.state.open_address_alarm("z", "c8"),
        Some(ip("45.67.89.13")),
        "the open alarm follows the checked address"
    );
}

#[tokio::test]
async fn address_change_inside_the_interval_is_checked_once_the_interval_has_passed() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    add_pending_client(&a, "c21").await;
    approve(&a, "c21").await;
    put(&a, local_block(21, [45, 67, 89, 0], 24)).await;
    let alarms = |entries: &[AuditEvent]| count_action(entries, "alarm.client_address_changed");

    // First address is not covered: checked (no alarm), and the interval starts now.
    assert!(a.state.client_ip_seen("z", "c21", ip("45.67.200.5")).await);
    assert_eq!(a.state.open_address_alarm("z", "c21"), None);

    // Moves into the covered /24 within the interval: the check is skipped and counted.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c21", ip("45.67.89.9")).await);
    assert_eq!(a.state.open_address_alarm("z", "c21"), None);
    assert_eq!(alarms(&a.audit().await), 0);

    // The client stays on that address: no change, but the check is still owed. Nothing runs
    // inside the interval, and no session counts as a skipped change.
    clock.advance(4 * MIN);
    assert!(!a.state.client_ip_seen("z", "c21", ip("45.67.89.9")).await);
    assert_eq!(a.state.open_address_alarm("z", "c21"), None);
    assert_eq!(alarms(&a.audit().await), 0);

    // The interval has passed: the next session runs the check and raises the alarm once.
    clock.advance(5 * MIN);
    assert!(!a.state.client_ip_seen("z", "c21", ip("45.67.89.9")).await);
    assert_eq!(
        a.state.open_address_alarm("z", "c21"),
        Some(ip("45.67.89.9"))
    );
    let entries = a.audit().await;
    assert_eq!(alarms(&entries), 1);
    let entry = entries
        .iter()
        .find(|e| e.action == "alarm.client_address_changed")
        .unwrap();
    assert_eq!(
        entry.details["checks_skipped_since_last_entry"].as_u64(),
        Some(1),
        "the one skipped change is reported"
    );

    // Later sessions on the checked address do not raise it again.
    clock.advance(MIN);
    assert!(!a.state.client_ip_seen("z", "c21", ip("45.67.89.9")).await);
    clock.advance(30 * MIN);
    assert!(!a.state.client_ip_seen("z", "c21", ip("45.67.89.9")).await);
    assert_eq!(alarms(&a.audit().await), 1);
    assert_eq!(
        a.state.open_address_alarm("z", "c21"),
        Some(ip("45.67.89.9"))
    );
}

#[tokio::test]
async fn confirming_one_address_keeps_an_open_alarm_for_another() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    add_pending_client(&a, "c12").await;
    approve(&a, "c12").await;
    put(&a, local_block(12, [45, 67, 89, 0], 24)).await;
    a.state.client_ip_seen("z", "c12", ip("45.67.89.9")).await;
    assert_eq!(
        a.state.open_address_alarm("z", "c12"),
        Some(ip("45.67.89.9"))
    );

    // Moves to .89.10 within 10 minutes: its covering check is skipped, the alarm for .89.9 stays.
    clock.advance(MIN);
    a.state.client_ip_seen("z", "c12", ip("45.67.89.10")).await;
    assert_eq!(
        a.state.open_address_alarm("z", "c12"),
        Some(ip("45.67.89.9"))
    );

    // Confirming the current address closes only an alarm for that address.
    a.admin()
        .confirm_client_address("z", "c12", ip("45.67.89.10"), &Actor::admin("root"))
        .await
        .unwrap();
    assert_eq!(
        a.state.open_address_alarm("z", "c12"),
        Some(ip("45.67.89.9")),
        "the alarm for another address stays open"
    );
}

#[tokio::test]
async fn approval_audit_names_the_confirmed_address() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c14").await;
    a.state.note_client_ip("z", "c14", ip("45.67.89.14"));
    approve(&a, "c14").await;
    let entries = a.audit().await;
    let intent = entries
        .iter()
        .filter(|e| e.action == "client.approve")
        .max_by_key(|e| e.id)
        .unwrap();
    assert_eq!(intent.details["address"].as_str(), Some("45.67.89.14"));
}

#[tokio::test]
async fn removing_a_client_drops_its_address_state() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c15").await;
    a.state.note_client_ip("z", "c15", ip("45.67.89.15"));
    approve(&a, "c15").await;
    put(&a, local_block(15, [45, 67, 89, 0], 24)).await;
    a.state.client_ip_seen("z", "c15", ip("45.67.89.16")).await;
    assert_eq!(
        a.state.open_address_alarm("z", "c15"),
        Some(ip("45.67.89.16"))
    );
    assert!(a
        .store
        .get_state("confirmed_client_addr:z:c15")
        .await
        .unwrap()
        .is_some());

    a.admin()
        .remove_client("z", "c15", &Actor::admin("root"))
        .await
        .unwrap();
    assert_eq!(a.state.open_address_alarm("z", "c15"), None);
    assert!(a
        .store
        .get_state("confirmed_client_addr:z:c15")
        .await
        .unwrap()
        .is_none());
    assert!(a
        .store
        .get_state("client_address_alarm:z:c15")
        .await
        .unwrap()
        .is_none());
}

#[tokio::test]
async fn failed_retry_alarms_at_the_first_failure_and_then_once_a_day() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    let db = sqlx_pool(&a).await;
    put(&a, local_block(31, [45, 67, 89, 0], 24)).await;
    add_pending_client(&a, "c16").await;
    a.state.note_client_ip("z", "c16", ip("45.67.89.9"));
    // Injected failure that stays: every retry fails.
    sqlx::query(
        "CREATE TRIGGER fail_revocations BEFORE INSERT ON peer_revocations \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .execute(&db)
    .await
    .unwrap();
    approve(&a, "c16").await;
    let failed_runs =
        |entries: &[AuditEvent]| count_action(entries, "never_block.adjust_decision_failed");
    let alarms = |entries: &[AuditEvent]| count_action(entries, "alarm.never_block_adjust_failed");
    assert_eq!(alarms(&a.audit().await), 0);

    // Failure at time 0: retries are due at 10, 30, 70, 150, 310, 630, then every 6 hours
    // (990, 1350, 1710 minutes). A retry runs only when due.
    let schedule: [i64; 9] = [10, 30, 70, 150, 310, 630, 990, 1350, 1710];
    let mut prev = 0;
    for (index, due) in schedule.iter().enumerate() {
        clock.advance((due - prev - 1) * MIN);
        let before = failed_runs(&a.audit().await);
        a.state.retry_pending_adjustments().await.unwrap();
        assert_eq!(
            failed_runs(&a.audit().await),
            before,
            "retry {} does not run before it is due",
            index + 1
        );
        clock.advance(MIN);
        a.state.retry_pending_adjustments().await.unwrap();
        assert_eq!(
            failed_runs(&a.audit().await),
            before + 1,
            "retry {} runs when due",
            index + 1
        );
        // Alarm at the first failed retry (10 minutes), then again only once a day has passed
        // (at 1710 minutes, more than 24 hours after the first alarm).
        let expected = if index < 8 { 1 } else { 2 };
        assert_eq!(
            alarms(&a.audit().await),
            expected,
            "alarms after retry {}",
            index + 1
        );
        prev = *due;
    }
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "the block stays unchanged"
    );
}

/// Waits (bounded) until the spawned adjustments have cut the blocks around `address`.
async fn wait_until_not_covering(a: &Node, address: IpAddr) {
    for _ in 0..500 {
        if !a.active_blocks().await.iter().any(|n| n.contains(&address)) {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Block on `45.67.89.0/24`, client `client_id` approved at `45.67.89.9` and then at
/// `45.67.200.5` (checked, not covered) at the time of the call.
async fn client_returning_setup(clock: Arc<ManualClock>, client_id: &str) -> Node {
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock).await;
    add_pending_client(&a, client_id).await;
    a.state.note_client_ip("z", client_id, ip("45.67.89.9"));
    approve(&a, client_id).await;
    assert!(
        a.state
            .client_ip_seen("z", client_id, ip("45.67.200.5"))
            .await
    );
    // The block on the confirmed address is created while the client is away from it.
    put(&a, local_block(30, [45, 67, 89, 0], 24)).await;
    assert_eq!(a.active_blocks().await.len(), 1);
    a
}

#[tokio::test]
async fn returning_to_the_confirmed_address_cuts_blocks_created_meanwhile() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = client_returning_setup(clock.clone(), "c30").await;

    // Back at the confirmed address once the interval has passed: the blocks covering it are
    // cut by a spawned adjustment, audited with the trigger client_address_returned.
    clock.advance(10 * MIN);
    assert!(a.state.client_ip_seen("z", "c30", ip("45.67.89.9")).await);
    wait_until_not_covering(&a, ip("45.67.89.9")).await;
    let blocks = a.active_blocks().await;
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(blocks.len(), 8, "the /24 is cut around the client's /32");
    let entries = a.audit().await;
    assert_eq!(
        audit_with(
            &entries,
            "never_block.adjust_decisions",
            "client_address_returned"
        ),
        1
    );
    assert_eq!(
        count_action(&entries, "alarm.client_address_changed"),
        0,
        "the confirmed address is not alarmed"
    );
}

#[tokio::test]
async fn return_inside_the_interval_is_cut_at_the_next_free_slot() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = client_returning_setup(clock.clone(), "c32").await;

    // Back at the confirmed address inside the interval: nothing is cut yet.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c32", ip("45.67.89.9")).await);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(a.active_blocks().await.len(), 1, "rate limited");

    // The next session after the interval (still at that address, no change) cuts it.
    clock.advance(9 * MIN);
    assert!(!a.state.client_ip_seen("z", "c32", ip("45.67.89.9")).await);
    wait_until_not_covering(&a, ip("45.67.89.9")).await;
    assert!(!a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("45.67.89.9"))));
}

#[tokio::test]
async fn address_skipped_inside_the_interval_is_alarmed_when_the_client_is_back() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    put(&a, local_block(40, [45, 67, 89, 0], 24)).await;
    let alarms = |entries: &[AuditEvent]| count_action(entries, "alarm.client_address_changed");

    // Checked address B (not covered) at time 0.
    assert!(a.state.client_ip_seen("z", "c40", ip("45.67.200.5")).await);
    // Moves to the covered C inside the interval: the check is skipped, C is remembered.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c40", ip("45.67.89.9")).await);
    // Back at B before the interval ends: B is still the checked address, no alarm yet.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c40", ip("45.67.200.5")).await);
    assert_eq!(alarms(&a.audit().await), 0);

    // Stays at B: at the next free slot the remembered C is checked and named in the alarm.
    clock.advance(8 * MIN);
    assert!(!a.state.client_ip_seen("z", "c40", ip("45.67.200.5")).await);
    let entries = a.audit().await;
    let entry = entries
        .iter()
        .find(|e| e.action == "alarm.client_address_changed")
        .expect("an alarm for the skipped address");
    assert_eq!(entry.details["new_address"], "45.67.89.9");
    assert_eq!(entry.details["skipped_check"], true);
    assert_eq!(
        a.state.open_address_alarm("z", "c40"),
        None,
        "the client is not at C, so no open alarm"
    );
}

#[tokio::test]
async fn repeated_skipped_checks_write_one_aggregated_entry_without_an_alarm() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    assert!(a.state.client_ip_seen("z", "c41", ip("45.67.200.5")).await);
    // Twelve changes inside the interval, none of them checked.
    for n in 1..=12u8 {
        a.state
            .client_ip_seen("z", "c41", ip(&format!("45.67.89.{}", 100 + n)))
            .await;
    }
    let entries = a.audit().await;
    let aggregated: Vec<&AuditEvent> = entries
        .iter()
        .filter(|e| e.action == "alarm.client_address_checks_skipped")
        .collect();
    assert_eq!(aggregated.len(), 1, "one entry per client and hour");
    assert_eq!(aggregated[0].details["skipped_checks_in_hour"], 11);
    assert_eq!(count_action(&entries, "alarm.client_address_changed"), 0);
}

#[tokio::test]
async fn approval_with_an_expected_address_refuses_a_changed_address() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c50").await;
    a.state.note_client_ip("z", "c50", ip("45.67.89.50"));
    let admin = a.admin();

    let err = admin
        .approve_client_expecting(
            "z",
            "c50",
            &Actor::admin("root"),
            None,
            Some(ip("45.67.89.51")),
        )
        .await
        .unwrap_err();
    assert!(matches!(err, AdminError::InvalidState(_)), "{err}");
    let rec = a.store.get_client("z", "c50").await.unwrap().unwrap();
    assert!(
        rec.status == ClientStatus::Pending,
        "the client stays pending"
    );
    assert!(a
        .store
        .get_state("confirmed_client_addr:z:c50")
        .await
        .unwrap()
        .is_none());
    assert_eq!(count_action(&a.audit().await, "client.approve"), 0);

    admin
        .approve_client_expecting(
            "z",
            "c50",
            &Actor::admin("root"),
            None,
            Some(ip("45.67.89.50")),
        )
        .await
        .unwrap();
    assert_eq!(
        a.store
            .get_state("confirmed_client_addr:z:c50")
            .await
            .unwrap()
            .as_deref(),
        Some("45.67.89.50")
    );
}

#[tokio::test]
async fn removing_a_client_succeeds_when_its_address_state_cannot_be_deleted() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    add_pending_client(&a, "c51").await;
    a.state.note_client_ip("z", "c51", ip("45.67.89.51"));
    approve(&a, "c51").await;
    put(&a, local_block(51, [45, 67, 89, 0], 24)).await;
    a.state.client_ip_seen("z", "c51", ip("45.67.89.52")).await;
    assert_eq!(
        a.state.open_address_alarm("z", "c51"),
        Some(ip("45.67.89.52"))
    );
    let db = sqlx_pool(&a).await;
    sqlx::query(
        "CREATE TRIGGER fail_state_delete BEFORE DELETE ON master_state \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END;",
    )
    .execute(&db)
    .await
    .unwrap();

    // The removal succeeds; the failed delete is logged, not returned. The in-memory state is
    // gone, and the persisted value that could not be deleted remains.
    a.admin()
        .remove_client("z", "c51", &Actor::admin("root"))
        .await
        .unwrap();
    assert_eq!(a.state.open_address_alarm("z", "c51"), None);
    assert!(a.store.get_client("z", "c51").await.unwrap().is_none());
    assert!(a
        .store
        .get_state("confirmed_client_addr:z:c51")
        .await
        .unwrap()
        .is_some());
    sqlx::query("DROP TRIGGER fail_state_delete")
        .execute(&db)
        .await
        .unwrap();
}

/// Return-cut scenario A (ADR-0016): the client was at its confirmed address, moved on to other
/// addresses inside the interval, so the confirmed address is only remembered as skipped. No cut
/// happens while the client is elsewhere; the cut happens once it is back at that address.
#[tokio::test]
async fn return_cut_is_not_run_while_the_client_is_at_another_address() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = client_returning_setup(clock.clone(), "c70").await;

    // Moves to the confirmed, covered address inside the interval: skipped and remembered.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c70", ip("45.67.89.9")).await);
    // Moves on to an uncovered address, still inside the interval: skipped and remembered.
    clock.advance(MIN);
    assert!(a.state.client_ip_seen("z", "c70", ip("45.67.201.7")).await);

    // The next free slot runs with the client at 45.67.201.7; the remembered confirmed address
    // is checked, but the client is not at it.
    clock.advance(9 * MIN);
    assert!(!a.state.client_ip_seen("z", "c70", ip("45.67.201.7")).await);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "the client is not at its confirmed address: nothing is cut"
    );
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "client_address_returned"
        ),
        0
    );

    // Back at the confirmed address after the interval: the covering block is cut.
    clock.advance(10 * MIN);
    assert!(a.state.client_ip_seen("z", "c70", ip("45.67.89.9")).await);
    wait_until_not_covering(&a, ip("45.67.89.9")).await;
    assert!(!a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("45.67.89.9"))));
}

/// Return-cut scenario B (ADR-0016): the client is suspended before the return is checked, so
/// the task must find it inactive under the lock and change nothing.
#[tokio::test]
async fn suspended_client_is_not_returned_to_its_confirmed_address() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = client_returning_setup(clock.clone(), "c71").await;
    a.admin()
        .suspend_client("z", "c71", &Actor::admin("root"))
        .await
        .unwrap();

    clock.advance(10 * MIN);
    assert!(a.state.client_ip_seen("z", "c71", ip("45.67.89.9")).await);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "a suspended client is not returned"
    );
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "client_address_returned"
        ),
        0
    );
}

/// Return-cut scenario B (ADR-0016): the client is removed before the return is checked.
#[tokio::test]
async fn removed_client_is_not_returned_to_its_confirmed_address() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = client_returning_setup(clock.clone(), "c72").await;
    a.admin()
        .remove_client("z", "c72", &Actor::admin("root"))
        .await
        .unwrap();

    clock.advance(10 * MIN);
    a.state.client_ip_seen("z", "c72", ip("45.67.89.9")).await;
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert_eq!(
        a.active_blocks().await.len(),
        1,
        "a removed client is not returned"
    );
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "client_address_returned"
        ),
        0
    );
}

/// Return-cut scenario B (ADR-0016): the operator confirms another address before the client
/// returns to the old one. The old address is no longer confirmed: nothing is cut, and the
/// covering block is alarmed instead.
#[tokio::test]
async fn confirming_another_address_before_the_return_cuts_nothing() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = client_returning_setup(clock.clone(), "c73").await;

    clock.advance(10 * MIN);
    assert!(a.state.client_ip_seen("z", "c73", ip("45.67.201.7")).await);
    a.admin()
        .confirm_client_address("z", "c73", ip("45.67.201.7"), &Actor::admin("root"))
        .await
        .unwrap();

    clock.advance(10 * MIN);
    assert!(a.state.client_ip_seen("z", "c73", ip("45.67.89.9")).await);
    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    assert!(
        a.active_blocks()
            .await
            .iter()
            .any(|n| n.contains(&ip("45.67.89.9"))),
        "the old address is not confirmed any more: its block stays"
    );
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "client_address_returned"
        ),
        0
    );
    assert_eq!(
        a.state.open_address_alarm("z", "c73"),
        Some(ip("45.67.89.9"))
    );
}

/// Skipped addresses that fall out of the bounded memory are counted and reported in the
/// aggregated `alarm.client_address_checks_skipped` entry.
#[tokio::test]
async fn dropped_skipped_addresses_are_counted_in_the_aggregated_entry() {
    let clock = Arc::new(ManualClock::new(hour_start()));
    let a = Node::start_with_clock("nb-a", "45.67.90.1:7445", clock.clone()).await;
    let aggregated = |entries: &[AuditEvent]| -> Vec<AuditEvent> {
        entries
            .iter()
            .filter(|e| e.action == "alarm.client_address_checks_skipped")
            .cloned()
            .collect()
    };

    // One checked address starts the interval; then 30 changes inside it, all skipped. The
    // memory keeps 16 of them, so 14 are dropped. The hour's entry is written at the 11th skip,
    // before any drop happened.
    assert!(a.state.client_ip_seen("z", "c74", ip("45.67.200.5")).await);
    for n in 1..=30u8 {
        a.state
            .client_ip_seen("z", "c74", ip(&format!("45.67.89.{}", 100 + n)))
            .await;
    }
    let first = aggregated(&a.audit().await);
    assert_eq!(first.len(), 1);
    assert_eq!(first[0].details["skipped_checks_in_hour"], 11);
    assert_eq!(first[0].details["addresses_dropped_since_last_entry"], 0);

    // The next hour: a checked address, then 11 skips. The entry of this hour reports the 14
    // addresses dropped since the previous entry.
    clock.advance(60 * MIN);
    assert!(a.state.client_ip_seen("z", "c74", ip("45.67.200.6")).await);
    for n in 1..=11u8 {
        a.state
            .client_ip_seen("z", "c74", ip(&format!("45.67.89.{}", 130 + n)))
            .await;
    }
    let all = aggregated(&a.audit().await);
    assert_eq!(all.len(), 2, "one entry per client and hour");
    assert!(
        all.iter()
            .any(|e| e.details["addresses_dropped_since_last_entry"] == 14),
        "the second hour's entry reports the 14 dropped addresses"
    );
}

// ------------------------------------------------------------ Own addresses (interfaces, gateway)

use swarmblock_master::admin::Actor as OwnActor;
use swarmblock_master::own_addresses::OwnAddressSource;

/// Own-address source with injectable data. A `None` part makes that read fail.
#[derive(Default)]
struct FakeOwnSource {
    interfaces: std::sync::Mutex<Option<Vec<IpAddr>>>,
    route_v4: std::sync::Mutex<Option<String>>,
}

impl FakeOwnSource {
    fn with(interfaces: Option<Vec<IpAddr>>, route_v4: Option<String>) -> Arc<Self> {
        Arc::new(Self {
            interfaces: std::sync::Mutex::new(interfaces),
            route_v4: std::sync::Mutex::new(route_v4),
        })
    }

    fn set(&self, interfaces: Option<Vec<IpAddr>>, route_v4: Option<String>) {
        *self.interfaces.lock().unwrap() = interfaces;
        *self.route_v4.lock().unwrap() = route_v4;
    }
}

impl OwnAddressSource for FakeOwnSource {
    fn interface_addrs(&self) -> std::io::Result<Vec<IpAddr>> {
        self.interfaces
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| std::io::Error::other("simulated read failure"))
    }
    fn route_table_v4(&self) -> std::io::Result<String> {
        self.route_v4
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| std::io::Error::other("simulated read failure"))
    }
    fn route_table_v6(&self) -> std::io::Result<String> {
        Ok(String::new())
    }
}

/// `/proc/net/route` text with one default route via `gateway` (little-endian hex, as the kernel writes it).
fn default_route(gateway: [u8; 4]) -> String {
    let raw = u32::from_le_bytes(gateway);
    format!(
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n\
         eth0\t00000000\t{raw:08X}\t0003\t0\t0\t100\t00000000\t0\t0\t0\n"
    )
}

/// Attempt to block one address manually; `true` if the master refused it as protected.
async fn manual_block_refused(a: &Node, target: &str) -> bool {
    let ttl = std::time::Duration::from_secs(600);
    matches!(
        a.admin()
            .add_manual_block(
                "z",
                target.parse().unwrap(),
                ttl,
                &OwnActor::operator("op"),
                "test"
            )
            .await,
        Err(AdminError::FullyProtected(_))
    )
}

#[tokio::test]
async fn own_interface_address_is_never_blocked_until_it_is_removed() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let src = FakeOwnSource::with(Some(vec![ip("45.67.89.9")]), Some(String::new()));
    a.state.set_own_address_source(src.clone());
    a.state.refresh_own_addresses().await.unwrap();
    assert!(manual_block_refused(&a, "45.67.89.9/32").await);

    // Removed from the interfaces: it leaves the set and can be blocked again.
    src.set(Some(vec![]), Some(String::new()));
    a.state.refresh_own_addresses().await.unwrap();
    assert!(!manual_block_refused(&a, "45.67.89.9/32").await);
}

#[tokio::test]
async fn own_address_that_appears_cuts_the_existing_block_with_its_own_trigger() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    put(&a, local_block(40, [45, 67, 89, 0], 24)).await;
    let src = FakeOwnSource::with(Some(vec![]), Some(String::new()));
    a.state.set_own_address_source(src.clone());
    a.state.refresh_own_addresses().await.unwrap();
    assert!(a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("45.67.89.9"))));

    // A DHCP renewal brings the address.
    src.set(Some(vec![ip("45.67.89.9")]), Some(String::new()));
    a.state.refresh_own_addresses().await.unwrap();
    let blocks = a.active_blocks().await;
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert!(blocks.iter().any(|n| n.contains(&ip("45.67.89.10"))));
    assert_eq!(
        audit_with(
            &a.audit().await,
            "never_block.adjust_decisions",
            "own_address_changed"
        ),
        1
    );
}

#[tokio::test]
async fn gateway_protects_new_blocks_at_once_but_cuts_existing_ones_only_after_two_reads() {
    let gateway = [198, 51, 100, 1];
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    put(&a, local_block(41, gateway, 32)).await;
    let src = FakeOwnSource::with(Some(vec![]), Some(default_route(gateway)));
    a.state.set_own_address_source(src);

    // First read: the existing block stays, but a new block on the gateway is refused.
    a.state.refresh_own_addresses().await.unwrap();
    assert!(a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("198.51.100.1"))));
    assert!(manual_block_refused(&a, "198.51.100.1/32").await);

    // Second consecutive read: the existing block is withdrawn.
    a.state.refresh_own_addresses().await.unwrap();
    assert!(!a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("198.51.100.1"))));
}

#[tokio::test]
async fn admin_wide_block_on_own_address_is_kept_and_alarmed_as_in_adr_0016() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let mut admin_block = local_block(42, [45, 67, 89, 9], 32);
    admin_block.override_class = OverrideClass::AdminWide.into();
    admin_block.source = DecisionSource::Manual.into();
    admin_block.shareable = false;
    put(&a, admin_block).await;
    a.state.set_own_address_source(FakeOwnSource::with(
        Some(vec![ip("45.67.89.9")]),
        Some(String::new()),
    ));
    a.state.refresh_own_addresses().await.unwrap();

    assert!(a
        .active_blocks()
        .await
        .iter()
        .any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(
        count_action(&a.audit().await, "alarm.admin_wide_block_kept"),
        1
    );
}

#[tokio::test]
async fn failed_read_keeps_the_last_known_own_set() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    let src = FakeOwnSource::with(Some(vec![ip("45.67.89.9")]), Some(String::new()));
    a.state.set_own_address_source(src.clone());
    a.state.refresh_own_addresses().await.unwrap();

    src.set(None, None);
    a.state
        .refresh_own_addresses()
        .await
        .expect("a failed read never fails the job");
    assert!(manual_block_refused(&a, "45.67.89.9/32").await);
}

#[tokio::test]
async fn startup_reads_own_addresses_before_the_startup_pass() {
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
    put(&a, local_block(43, [45, 67, 89, 9], 32)).await;
    let restarted = MasterState::new(
        a.store.clone(),
        a.state.identity.clone(),
        &a.cfg,
        Arc::new(SystemClock),
    )
    .unwrap();
    restarted.set_own_address_source(FakeOwnSource::with(
        Some(vec![ip("45.67.89.9")]),
        Some(String::new()),
    ));
    restarted.restore_runtime().await.unwrap();

    assert!(a.active_blocks().await.is_empty());
    assert_eq!(
        audit_with(&a.audit().await, "never_block.adjust_decisions", "startup"),
        1
    );
}
