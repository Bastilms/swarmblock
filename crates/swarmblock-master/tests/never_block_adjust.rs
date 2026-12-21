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
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::{MasterConfig, PeerConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::peer::{export_peer_offer, ImportParams, PeerUpdate};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AuditEvent, AuditLog, Change, ClientKind, ClientStatus, ClientStore, DecisionStore, NewClient,
    SqliteStore, ZoneStore,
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
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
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
        expires_at_ms: now_ms() + 3_600_000,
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
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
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

    // Injection removed: the retry job runs the pending adjustment.
    sqlx::query("DROP TRIGGER fail_revocations")
        .execute(&db)
        .await
        .unwrap();
    a.state.retry_pending_adjustments().await.unwrap();
    let blocks = a.active_blocks().await;
    assert_eq!(blocks.len(), 8, "the /24 is cut around the client's /32");
    assert!(!blocks.iter().any(|n| n.contains(&ip("45.67.89.9"))));
    assert_eq!(revocation_rows(&db).await, 1);

    // Nothing is pending anymore: another retry writes no run.
    let runs = count_action(&a.audit().await, "never_block.adjust_decisions");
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
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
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

    // Seen in the second consecutive refresh: adjusted.
    let changed = a
        .state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert!(!changed, "the same set again");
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
    let a = Node::start("nb-a", "45.67.90.1:7445").await;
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

    // Within the hour the budget is used up: the held back address is not adjusted.
    a.state
        .apply_resolved_peer_addrs(&endpoints, answer())
        .await
        .unwrap();
    assert_eq!(a.active_blocks().await.len(), 1);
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
