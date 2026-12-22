//! Integration tests of federation (milestone 7b): evaluate foreign decisions,
//! adopt, observe, pass on and withdraw. Real masters A, B, C with
//! PQ-TLS peer connections; the "client view" is the delta stream of the
//! `DecisionBus` (same source as the service's subscribe stream).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_core::crypto::{HybridPublicKey, KeyId};
use swarmblock_core::key_directory::sign_key_directory;
use swarmblock_core::provenance::{add_hop, sign_origin, sign_revocation};
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_master::admin::{Actor, Admin};
use swarmblock_master::bus::DeltaStream;
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::{MasterConfig, PeerConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::peer::{
    export_peer_offer, serve_peer, spawn_dialers, FederationInbox, ImportParams, InboundMessage,
    PeerBody, PeerInbox, PeerTableDirectory,
};
use swarmblock_master::peer::{DirectoryEntry, KeyDirectory};
use swarmblock_master::signals::ClientCtx;
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AllowlistStore, AuditLog, Change, ClientKind, ClientStatus, ClientStore, DecisionStore,
    NewClient, PeerDecisionStore, PeerRole, PeerStore, ReceiveMode, SqliteStore, TrustLevel,
    ZoneStore,
};
use swarmblock_proto::v1::{
    Action, Aggregate, AggregateBatch, Decision, DecisionBody, DecisionRevocation, DecisionSource,
    IpPrefix, KeyDirectory as KeyDirectoryMsg, KeyDirectoryEntry, KeyStatus, OverrideClass,
};
use tokio::net::TcpListener;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-fed-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Node {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    key: Arc<HybridKeyPair>,
    state: Arc<MasterState<SqliteStore>>,
}

fn now_ms() -> i64 {
    swarmblock_master::util::now_millis()
}

impl Node {
    async fn start(id: &str, hop_limit: usize) -> Self {
        Self::start_with(id, hop_limit, |_| {}).await
    }

    async fn start_with(id: &str, hop_limit: usize, tune: impl FnOnce(&mut PeerConfig)) -> Self {
        Self::start_full(id, hop_limit, tune, |_| {}).await
    }

    async fn start_full(
        id: &str,
        hop_limit: usize,
        tune: impl FnOnce(&mut PeerConfig),
        tune_cfg: impl FnOnce(&mut MasterConfig),
    ) -> Self {
        let tmp = TempDir::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut peer = PeerConfig {
            public_endpoint: Some(format!("127.0.0.1:{}", addr.port())),
            tls_server_name: Some("localhost".into()),
            dial_backoff_min: Duration::from_millis(50),
            dial_backoff_max: Duration::from_millis(200),
            hop_limit,
            ..PeerConfig::default()
        };
        tune(&mut peer);
        let mut cfg = MasterConfig {
            peer,
            ..MasterConfig::for_tests(id, tmp.0.join("data"))
        };
        tune_cfg(&mut cfg);
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let key = identity.signing_key.clone();
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
        store
            .create_zone(
                "z",
                &serde_json::to_string(&ZonePolicy::default()).unwrap(),
                now_ms(),
            )
            .await
            .unwrap();
        let inbox: Arc<dyn PeerInbox> = Arc::new(FederationInbox::new(state.clone()));
        {
            let (state, inbox, cfg) = (state.clone(), inbox.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_peer(listener, state, inbox, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        spawn_dialers(state.clone(), inbox);
        Self {
            _tmp: tmp,
            cfg,
            store,
            key,
            state,
        }
    }

    fn id(&self) -> &str {
        &self.cfg.master_id
    }

    async fn import(&self, other: &Node, p: ImportParams) {
        let offer = export_peer_offer(&other.cfg)
            .await
            .unwrap()
            .encode()
            .unwrap();
        self.state.import_peer(&offer, p).await.unwrap();
    }

    async fn set_peer_policy(&self, k: u32, t: f64) {
        let mut p = ZonePolicy::default();
        p.peer.k_peer = k;
        p.peer.t_peer = t;
        self.state.set_zone_policy("z", p).await.unwrap();
    }

    fn results(&self, peer: &str, result: &str) -> u64 {
        self.state
            .peers
            .stats(peer)
            .decisions
            .get(result)
            .copied()
            .unwrap_or(0)
    }

    async fn active(&self) -> Vec<DecisionBody> {
        self.store.active_decisions("z", now_ms()).await.unwrap()
    }

    async fn trust(&self, peer: &str) -> f64 {
        self.store
            .get_peer(peer)
            .await
            .unwrap()
            .unwrap()
            .trust_score
    }
}

fn accept(extra: &str) -> String {
    format!(r#"{{"scenarios":["ssh-bruteforce"],"target_zones":["z"]{extra}}}"#)
}

/// Acceptance as [`accept`], additionally with the pseudo-scenario `manual` (manual blocks).
fn manual_accept() -> String {
    r#"{"scenarios":["ssh-bruteforce","manual"],"target_zones":["z"]}"#.to_owned()
}

fn manual_params(me: &str, other: &str) -> ImportParams {
    let _ = (me, other);
    import_params(ReceiveMode::Apply, true, &manual_accept())
}

fn import_params(mode: ReceiveMode, send: bool, accept_json: &str) -> ImportParams {
    ImportParams {
        trust_level: TrustLevel::Trusted,
        trust_score: 0.5,
        send_enabled: send,
        receive_mode: mode,
        accept_policy_json: accept_json.into(),
        ..ImportParams::default()
    }
}

async fn eventually<F, Fut>(what: &str, f: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        if f().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

fn prefix(ip: [u8; 4], len: u32) -> IpPrefix {
    IpPrefix {
        addr: ip.to_vec(),
        prefix_len: len,
    }
}

fn id_for(n: u8) -> Vec<u8> {
    let mut v = vec![7u8; 16];
    v[15] = n;
    v
}

fn body(origin: &str, n: u8, ip: [u8; 4], len: u32) -> DecisionBody {
    DecisionBody {
        decision_id: id_for(n),
        zone_id: "z".into(),
        shareable: true,
        single_source: false,
        target: Some(prefix(ip, len)),
        action: Action::Block.into(),
        source: DecisionSource::Local.into(),
        score: 3.0,
        confidence: 1.0,
        scenarios: vec!["ssh-bruteforce".into()],
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 3_600_000,
        origin_master_id: origin.into(),
        ..DecisionBody::default()
    }
}

/// Creates a local decision of the master (as `issue_decisions` creates it).
async fn local_decision(n: &Node, b: DecisionBody) -> DecisionBody {
    let saved = n.store.put_decision("z", b).await.unwrap();
    n.state.publish_upsert("z", saved.clone()).await;
    saved
}

/// Reconciles until `n` has sent at least `at_least` messages.
async fn forward_until(n: &Node, at_least: usize) {
    let mut total = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    while total < at_least {
        total += n.state.run_peer_forward().await.unwrap();
        assert!(tokio::time::Instant::now() < deadline, "forward timed out");
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
}

async fn next_event(s: &mut Box<dyn DeltaStream>) -> Option<Change> {
    tokio::time::timeout(Duration::from_secs(10), s.recv())
        .await
        .ok()
        .and_then(Result::ok)
        .map(|e| e.change)
}

async fn no_event(s: &mut Box<dyn DeltaStream>) -> bool {
    tokio::time::timeout(Duration::from_millis(600), s.recv())
        .await
        .is_err()
}

/// A, B, C pairwise connected. `cfg` per (importer, imported) -> parameters.
async fn trio(hop_limit: usize, params: impl Fn(&str, &str) -> ImportParams) -> (Node, Node, Node) {
    trio_with(hop_limit, |_| {}, params).await
}

/// As [`trio`]; `tune_b` adjusts the peer configuration of B.
async fn trio_with(
    hop_limit: usize,
    tune_b: impl FnOnce(&mut PeerConfig),
    params: impl Fn(&str, &str) -> ImportParams,
) -> (Node, Node, Node) {
    let a = Node::start("fed-a", hop_limit).await;
    let b = Node::start_with("fed-b", hop_limit, tune_b).await;
    let c = Node::start("fed-c", hop_limit).await;
    for (x, y) in [(&a, &b), (&a, &c), (&b, &a), (&b, &c), (&c, &a), (&c, &b)] {
        x.import(y, params(x.id(), y.id())).await;
    }
    eventually("mesh connected", || async {
        a.state.peers.is_connected("fed-b")
            && a.state.peers.is_connected("fed-c")
            && b.state.peers.is_connected("fed-c")
            && b.state.peers.is_connected("fed-a")
            && c.state.peers.is_connected("fed-a")
            && c.state.peers.is_connected("fed-b")
    })
    .await;
    (a, b, c)
}

fn default_params(me: &str, other: &str) -> ImportParams {
    let _ = (me, other);
    import_params(ReceiveMode::Apply, true, &accept(""))
}

#[tokio::test]
async fn local_decision_is_applied_on_peer_and_reaches_its_clients() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let mut stream = b.state.bus.subscribe("z").await.unwrap();
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    let Some(Change::Upsert(d)) = next_event(&mut stream).await else {
        panic!("client stream saw nothing");
    };
    assert_eq!(d.source, i32::from(DecisionSource::Peer));
    assert_eq!(d.origin_master_id, "fed-a");
    assert_eq!(d.target, Some(prefix([45, 67, 89, 9], 32)));
    assert!(!d.shareable);
    // The counter rises only after the evaluation (and thus after the bus event).
    eventually("applied counted", || async {
        b.results("fed-a", "applied") == 1
    })
    .await;
    // Repeated delivery does not count twice.
    assert_eq!(b.active().await.len(), 1);
    let (enforced, observed) = b.state.peer_decision_counts("fed-a").await.unwrap();
    assert_eq!((enforced, observed), (1, 0));
    // No echo: A has received nothing from B.
    assert!(a.state.peers.stats("fed-b").decisions.is_empty());
}

#[tokio::test]
async fn observe_mode_stores_but_never_distributes() {
    let (a, b, _c) = trio(2, |me, other| {
        if me == "fed-b" && other == "fed-a" {
            import_params(ReceiveMode::Observe, true, &accept(""))
        } else {
            import_params(ReceiveMode::Apply, true, &accept(""))
        }
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    let mut stream = b.state.bus.subscribe("z").await.unwrap();
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("observed", || async { b.results("fed-a", "observed") == 1 }).await;
    assert!(
        no_event(&mut stream).await,
        "client must not see observed decisions"
    );
    assert!(b.active().await.is_empty());
    let obs = b.state.observed_decisions("z").await.unwrap();
    assert_eq!(obs.len(), 1);
    assert!(!obs[0].0.enforced);
    // Also never passed on to other peers.
    assert_eq!(b.state.run_peer_forward().await.unwrap(), 0);
}

#[tokio::test]
async fn quorum_needs_k_peer_independent_origins() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(2, 1.0).await;
    let mut stream = b.state.bus.subscribe("z").await.unwrap();
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("pending", || async { b.results("fed-a", "pending") == 1 }).await;
    assert!(no_event(&mut stream).await);
    assert!(b.active().await.is_empty());
    local_decision(&c, body("fed-c", 2, [45, 67, 89, 9], 32)).await;
    forward_until(&c, 1).await;
    let Some(Change::Upsert(d)) = next_event(&mut stream).await else {
        panic!("quorum should be reached");
    };
    assert_eq!(d.source, i32::from(DecisionSource::Peer));
    eventually("applied counted", || async {
        b.results("fed-c", "applied") == 1
    })
    .await;
}

#[tokio::test]
async fn same_operator_counts_once_and_single_source_never_suffices() {
    let (a, b, c) = trio(2, |me, other| {
        let mut p = default_params(me, other);
        if me == "fed-b" {
            p.operator_id = Some("op-shared".into());
        }
        p
    })
    .await;
    // Two origins of the same operator: one vote.
    b.set_peer_policy(2, 0.5).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    local_decision(&c, body("fed-c", 2, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    forward_until(&c, 1).await;
    eventually("both pending", || async {
        b.results("fed-a", "pending") + b.results("fed-c", "pending") == 2
    })
    .await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn single_source_contributions_alone_never_apply() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.05).await;
    let mut d1 = body("fed-a", 1, [45, 67, 89, 9], 32);
    d1.single_source = true;
    let mut d2 = body("fed-c", 2, [45, 67, 89, 9], 32);
    d2.single_source = true;
    local_decision(&a, d1).await;
    local_decision(&c, d2).await;
    forward_until(&a, 1).await;
    forward_until(&c, 1).await;
    eventually("pending", || async {
        b.results("fed-a", "pending") + b.results("fed-c", "pending") == 2
    })
    .await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn policy_rejections_prefix_scenario_ttl_and_limits() {
    let (a, b, _c) = trio(2, |me, other| {
        if me == "fed-b" && other == "fed-a" {
            let mut p = import_params(ReceiveMode::Apply, true, &accept(r#","max_ttl_secs":60"#));
            p.rate_limits_json = r#"{"max_new_decisions_per_hour":2}"#.into();
            p
        } else {
            default_params(me, other)
        }
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    // /16 and disallowed scenario.
    local_decision(&a, body("fed-a", 1, [45, 68, 0, 0], 16)).await;
    let mut other = body("fed-a", 2, [45, 67, 89, 20], 32);
    other.scenarios = vec!["other".into()];
    local_decision(&a, other).await;
    forward_until(&a, 2).await;
    eventually("rejections", || async {
        b.results("fed-a", "prefix_too_wide") == 1 && b.results("fed-a", "scenario") == 1
    })
    .await;
    assert!(b.active().await.is_empty());
    // TTL cap and source limit (2 per hour).
    for n in 3..=6u8 {
        local_decision(&a, body("fed-a", n, [45, 67, 89, n], 32)).await;
    }
    forward_until(&a, 4).await;
    eventually("limit", || async {
        b.results("fed-a", "applied") == 2 && b.results("fed-a", "source_limit") == 2
    })
    .await;
    let active = b.active().await;
    assert_eq!(active.len(), 2);
    for d in &active {
        assert!(d.expires_at_ms <= now_ms() + 61_000, "ttl capped to 60 s");
    }
    let audit = b.store.list(100, None).await.unwrap();
    assert!(audit
        .iter()
        .any(|e| e.action == "peer.source_limit_exceeded"));
}

#[tokio::test]
async fn withdraw_removes_decisions_and_sends_delta() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let mut stream = b.state.bus.subscribe("z").await.unwrap();
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    let Some(Change::Upsert(d)) = next_event(&mut stream).await else {
        panic!("no upsert");
    };
    assert_eq!(
        b.state
            .withdraw_peer_decisions("fed-a", "test")
            .await
            .unwrap(),
        1
    );
    let Some(Change::Remove { decision_id, .. }) = next_event(&mut stream).await else {
        panic!("no remove delta");
    };
    assert_eq!(decision_id, d.decision_id);
    assert!(b.active().await.is_empty());
    // The same origin decision is not adopted again.
    let dir = PeerTableDirectory::new(b.state.peers.registry.clone());
    let again = Decision {
        origin: Some(sign_origin(&a.key, &body("fed-a", 1, [45, 67, 89, 9], 32)).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", again).await,
        "withdrawn"
    );
}

#[tokio::test]
async fn disabling_a_peer_withdraws_its_decisions() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("applied", || async { b.active().await.len() == 1 }).await;
    b.state
        .update_peer(
            "fed-a",
            swarmblock_master::peer::PeerUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn forwarding_adds_hop_and_never_returns_to_the_chain() {
    // A sends only to B; B forwards (only_local = false) to C.
    let (a, b, c) = trio(3, |me, other| match (me, other) {
        ("fed-a", "fed-b") => import_params(ReceiveMode::Apply, true, &accept("")),
        ("fed-b", "fed-c") => {
            let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
            p.forward_policy_json = r#"{"only_local":false}"#.into();
            p
        }
        ("fed-b", "fed-a") => import_params(ReceiveMode::Apply, true, &accept("")),
        _ => import_params(ReceiveMode::Apply, false, &accept("")),
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    c.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("b applied", || async { b.results("fed-a", "applied") == 1 }).await;
    forward_until(&b, 1).await;
    eventually("c applied", || async { c.results("fed-b", "applied") == 1 }).await;
    let d = c.active().await;
    assert_eq!(d[0].origin_master_id, "fed-a");
    let inbox = c.store.list_peer_inbox(Some("fed-b"), 10).await.unwrap();
    assert_eq!(inbox[0].hops, 1);
    // Not back to A (origin): B has nothing more to send.
    assert_eq!(b.state.run_peer_forward().await.unwrap(), 0);
    assert!(a.state.peers.stats("fed-b").decisions.is_empty());
}

#[tokio::test]
async fn admin_and_unshareable_decisions_are_never_sent() {
    let (a, b, _c) = trio(2, default_params).await;
    let admin = Admin::new(a.state.clone());
    admin
        .add_manual_block(
            "z",
            "45.67.0.0/16".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "wide test",
        )
        .await
        .unwrap();
    eventually("wide admin block active", || async {
        a.active()
            .await
            .iter()
            .any(|d| d.override_class == i32::from(OverrideClass::AdminWide))
    })
    .await;
    let mut k1 = body("fed-a", 9, [45, 67, 89, 60], 32);
    k1.shareable = false;
    local_decision(&a, k1).await;
    assert_eq!(a.state.run_peer_forward().await.unwrap(), 0);
    assert!(b.state.peers.stats("fed-a").decisions.is_empty());
    assert_eq!(b.store.count_peer_inbox("fed-a").await.unwrap(), 0);
}

#[tokio::test]
async fn narrow_manual_block_goes_as_single_source_only_to_send_enabled_peers() {
    // A sends to B, but not to C (`send_enabled = false`).
    let (a, b, c) = trio(2, |me, other| {
        let send = !(me == "fed-a" && other == "fed-c");
        import_params(ReceiveMode::Apply, send, &manual_accept())
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    c.set_peer_policy(1, 0.4).await;
    Admin::new(a.state.clone())
        .add_manual_block(
            "z",
            "45.67.89.9/32".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "test",
        )
        .await
        .unwrap();
    forward_until(&a, 1).await;
    // With k_peer = 1 and t_peer = 0.4 a decision with quorum would be adopted
    // (cf. `local_decision_is_applied_on_peer_and_reaches_its_clients`). Here it
    // remains pending: the contribution is `single_source` and never counts toward k_peer.
    eventually("b pending (single_source)", || async {
        b.results("fed-a", "pending") == 1
    })
    .await;
    assert!(b.active().await.is_empty());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(c.state.peers.stats("fed-a").decisions.is_empty());
    assert_eq!(c.store.count_peer_inbox("fed-a").await.unwrap(), 0);
}

#[tokio::test]
async fn manual_block_from_peer_is_rejected_without_manual_in_accept_policy() {
    // The acceptance policy does not list `manual`: the decision without scenario is rejected.
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    Admin::new(a.state.clone())
        .add_manual_block(
            "z",
            "45.67.89.9/32".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "test",
        )
        .await
        .unwrap();
    forward_until(&a, 1).await;
    eventually("b rejects manual block", || async {
        b.results("fed-a", "scenario") == 1
    })
    .await;
    assert_eq!(b.results("fed-a", "pending"), 0);
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn removing_a_shared_manual_block_revokes_it_at_peers() {
    let (a, b, _c) = trio(2, manual_params).await;
    b.set_peer_policy(1, 0.4).await;
    let manual = Admin::new(a.state.clone())
        .add_manual_block(
            "z",
            "45.67.89.9/32".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "test",
        )
        .await
        .unwrap();
    forward_until(&a, 1).await;
    eventually("b pending (single_source)", || async {
        b.results("fed-a", "pending") == 1
    })
    .await;
    admin_remove(&a, &manual.decisions[0].decision_id).await;
    forward_until(&a, 1).await;
    eventually("b revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn allowlist_change_revokes_shared_manual_block_at_peers() {
    let (a, b, _c) = trio(2, manual_params).await;
    b.set_peer_policy(1, 0.4).await;
    Admin::new(a.state.clone())
        .add_manual_block(
            "z",
            "45.67.89.9/32".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "test",
        )
        .await
        .unwrap();
    forward_until(&a, 1).await;
    eventually("b pending (single_source)", || async {
        b.results("fed-a", "pending") == 1
    })
    .await;
    // The allowlist covers the /32 (as `put_allowlist` in the handler).
    a.state
        .replace_allowlist(Some("z"), vec!["45.67.89.9/32".parse().unwrap()]);
    let adjusted = a
        .state
        .apply_allowlist_change(Some("z"), "root")
        .await
        .unwrap();
    assert_eq!(adjusted.revoked, 1);
    assert_eq!(adjusted.cut, 0);
    a.state.bump_control();
    assert!(a
        .store
        .active_decisions("z", now_ms())
        .await
        .unwrap()
        .is_empty());
    forward_until(&a, 1).await;
    eventually("b revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn allowlist_cut_of_shared_manual_block_revokes_original_at_peers() {
    let (a, b, _c) = trio(2, manual_params).await;
    b.set_peer_policy(1, 0.4).await;
    Admin::new(a.state.clone())
        .add_manual_block(
            "z",
            "45.67.89.0/24".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "test",
        )
        .await
        .unwrap();
    forward_until(&a, 1).await;
    eventually("b pending /24 (single_source)", || async {
        b.results("fed-a", "pending") == 1
    })
    .await;
    // /28 within the shared /24: the original is replaced.
    a.state
        .replace_allowlist(Some("z"), vec!["45.67.89.16/28".parse().unwrap()]);
    let adjusted = a
        .state
        .apply_allowlist_change(Some("z"), "root")
        .await
        .unwrap();
    assert_eq!(adjusted.cut, 1);
    assert_eq!(adjusted.revoked, 0);
    a.state.bump_control();
    let parts = a.store.active_decisions("z", now_ms()).await.unwrap();
    assert_eq!(parts.len(), 4);
    assert!(parts.iter().all(|d| d.shareable && d.single_source));
    forward_until(&a, 1).await;
    // The original is withdrawn at the peers ...
    eventually("b revoked original", || async {
        b.results("fed-a", "revoked") == 1
    })
    .await;
    assert!(b.active().await.is_empty());
    // ... and the cut-out parts are passed on as new decisions.
    eventually("b pending parts", || async {
        b.results("fed-a", "pending") == 1 + parts.len() as u64
    })
    .await;
}

#[tokio::test]
async fn invalid_origins_and_chains_are_rejected() {
    let (a, b, c) = trio(1, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = PeerTableDirectory::new(b.state.peers.registry.clone());
    let origin = |k: &HybridKeyPair, o: &str| Decision {
        origin: Some(sign_origin(k, &body(o, 1, [45, 67, 89, 9], 32)).unwrap()),
        provenance: Vec::new(),
    };
    // Unknown origin (key not in the peer table).
    let stranger = HybridKeyPair::generate().unwrap();
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", origin(&stranger, "fed-x"))
            .await,
        "unknown_origin"
    );
    // Sender does not match the chain.
    let via_c = add_hop(&c.key, "fed-c", &origin(&a.key, "fed-a")).unwrap();
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", via_c.clone())
            .await,
        "wrong_sender"
    );
    // Manipulated hop.
    let mut tampered = via_c.clone();
    tampered.provenance[0].signature.as_mut().unwrap().signature[0] ^= 1;
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-c", tampered).await,
        "bad_chain"
    );
    // Hop limit 1: two hops.
    let two = add_hop(&a.key, "fed-a", &via_c).unwrap();
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", two).await,
        "hop_limit"
    );
    // Own origin decision (loop).
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", origin(&b.key, "fed-b"))
            .await,
        "loop"
    );
    // Valid via C.
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-c", via_c).await,
        "applied"
    );
}

#[tokio::test]
async fn allowlist_hit_costs_trust_and_admin_removal_too_while_confirmation_raises_it() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    b.state
        .replace_allowlist(None, vec!["45.67.89.77/32".parse().unwrap()]);
    let dir = PeerTableDirectory::new(b.state.peers.registry.clone());
    let dec = |n: u8, ip: [u8; 4]| Decision {
        origin: Some(sign_origin(&a.key, &body("fed-a", n, ip, 32)).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", dec(1, [45, 67, 89, 77]))
            .await,
        "allowlisted"
    );
    let after_allow = b.trust("fed-a").await;
    assert!(after_allow < 0.5, "penalty applied: {after_allow}");
    // Adoption, then local confirmation: slight increase, only once.
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", dec(2, [45, 67, 89, 78]))
            .await,
        "applied"
    );
    let net = "45.67.89.78/32".parse().unwrap();
    b.state.confirm_peer_decisions_for("z", &net).await;
    let gained = b.trust("fed-a").await;
    assert!(gained > after_allow);
    b.state.confirm_peer_decisions_for("z", &net).await;
    assert!((b.trust("fed-a").await - gained).abs() < f64::EPSILON);
    // Admin removes the adopted decision: deduction.
    let id = b.active().await[0].decision_id.clone();
    Admin::new(b.state.clone())
        .remove_decision("z", &id, &Actor::operator("op"))
        .await
        .unwrap();
    assert!(b.trust("fed-a").await < gained);
    // A local allow entry prevents further adoption (local precedence).
    Admin::new(b.state.clone())
        .add_allow(
            "z",
            "45.67.89.90/32".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::operator("op"),
            "t",
        )
        .await
        .unwrap();
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", dec(3, [45, 67, 89, 90]))
            .await,
        "local_allow"
    );
    let _ = OverrideClass::None;
}

#[tokio::test]
async fn decision_on_other_peers_endpoint_is_discarded() {
    let (a, b, _c) = trio(2, default_params).await;
    // The endpoint of fed-c lies at B in a non-built-in network.
    let mut recs: Vec<_> = b
        .state
        .peers
        .registry
        .all()
        .iter()
        .map(|p| (**p).clone())
        .collect();
    for r in recs.iter_mut().filter(|r| r.peer_id == "fed-c") {
        r.endpoint = "45.67.89.79:7445".into();
    }
    b.state.peers.registry.replace_all(recs);
    let dir = PeerTableDirectory::new(b.state.peers.registry.clone());
    let dec = Decision {
        origin: Some(sign_origin(&a.key, &body("fed-a", 1, [45, 67, 89, 79], 32)).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", dec).await,
        "never_block"
    );
    assert!(b.active().await.is_empty());
    assert!(b.trust("fed-a").await < 0.5, "penalty applied");
}

// ------------------------------------------------------- Security fixes (peers)

#[tokio::test]
async fn pending_contribution_is_not_applied_once_its_ip_is_allowlisted() {
    // A contribution waits for the quorum partner. Afterwards the IP is allowed at B: the
    // quorum partner no longer reaches the quorum, the decision does not arise.
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(2, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("b pending", || async { b.results("fed-a", "pending") == 1 }).await;
    b.state
        .replace_allowlist(Some("z"), vec!["45.67.89.9/32".parse().unwrap()]);
    local_decision(&c, body("fed-c", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&c, 1).await;
    eventually("c contribution refused", || async {
        b.results("fed-c", "allowlisted") == 1
    })
    .await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn withdrawn_block_is_not_resurrected_as_parts_by_a_later_cut() {
    // A withdrawn block must not reappear as subnetworks when cutting.
    // (The real interplay between planning and execution is not reproduced here.)
    let a = Node::start("fed-a", 2).await;
    let saved = local_decision(&a, body("fed-a", 3, [45, 67, 89, 0], 24)).await;
    admin_remove(&a, &saved.decision_id).await;
    assert!(a.active().await.is_empty());
    a.state
        .replace_allowlist(Some("z"), vec!["45.67.89.16/28".parse().unwrap()]);
    let adjusted = a
        .state
        .apply_allowlist_change(Some("z"), "root")
        .await
        .unwrap();
    assert_eq!(adjusted.cut, 0);
    assert_eq!(adjusted.revoked, 0);
    assert!(a.active().await.is_empty());
}

#[tokio::test]
async fn restart_repairs_allowlist_change_that_was_persisted_but_not_applied() {
    // Simulates a crash after saving the allowlist: the decision is still
    // active in the store and is adjusted against the stored allowlist on restart.
    let a = Node::start("fed-a", 2).await;
    let now = now_ms();
    a.store
        .set_allowlist("zone:z", &["45.67.89.0/24".to_owned()], now, "root")
        .await
        .unwrap();
    let mut b = body("fed-a", 9, [45, 67, 89, 9], 32);
    b.shareable = false;
    b.source = DecisionSource::Local.into();
    a.store.put_decision("z", b).await.unwrap();
    assert_eq!(a.active().await.len(), 1);
    let restarted = MasterState::new(
        a.store.clone(),
        a.state.identity.clone(),
        &a.cfg,
        Arc::new(SystemClock),
    )
    .unwrap();
    restarted.restore_runtime().await.unwrap();
    let left = a.store.active_decisions("z", now_ms()).await.unwrap();
    assert!(left.is_empty(), "covered block removed at startup");
    let audit = a.store.list(100, None).await.unwrap();
    assert_eq!(audit_count(&audit, "allowlist.adjust_decisions"), 1);
}

/// Second connection to the database file of `n` (failure injection by triggers).
async fn raw_db(n: &Node) -> sqlx::SqlitePool {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().filename(n.cfg.db_path()))
        .await
        .unwrap()
}

async fn exec_raw(db: &sqlx::SqlitePool, sql: String) {
    sqlx::query(sqlx::AssertSqlSafe(sql.as_str()))
        .execute(db)
        .await
        .unwrap();
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

async fn revocation_rows(db: &sqlx::SqlitePool) -> i64 {
    sqlx::query_scalar("SELECT COUNT(*) FROM peer_revocations")
        .fetch_one(db)
        .await
        .unwrap()
}

/// Collects the next `n` events of a stream.
async fn next_events(s: &mut Box<dyn DeltaStream>, n: usize) -> Vec<Change> {
    let mut out = Vec::new();
    for _ in 0..n {
        out.push(next_event(s).await.expect("client stream ended early"));
    }
    out
}

#[tokio::test]
async fn allowlist_adjustment_keeps_a_decision_whose_revocation_failed_and_adjusts_the_others() {
    let a = Node::start("fed-a", 2).await;
    let d1 = local_decision(&a, body("fed-a", 1, [45, 67, 89, 0], 24)).await;
    let d2 = local_decision(&a, body("fed-a", 2, [45, 67, 89, 17], 32)).await;
    let d3 = local_decision(&a, body("fed-a", 3, [45, 67, 90, 0], 24)).await;
    // The revocation of d2 cannot be stored: d2 must stay unchanged, the others go on.
    let db = raw_db(&a).await;
    exec_raw(
        &db,
        format!(
            "CREATE TRIGGER fail_revocation BEFORE INSERT ON peer_revocations \
             WHEN NEW.remote_decision_id = X'{}' \
             BEGIN SELECT RAISE(ABORT, 'injected revocation failure'); END",
            hex_of(&d2.decision_id)
        ),
    )
    .await;
    let mut stream = a.state.bus.subscribe("z").await.unwrap();
    // Covers d1 partially (4 parts) and d2 completely (withdrawn); d3 is outside.
    a.state
        .replace_allowlist(Some("z"), vec!["45.67.89.16/28".parse().unwrap()]);
    let adjusted = a
        .state
        .apply_allowlist_change(Some("z"), "root")
        .await
        .unwrap();
    assert_eq!(adjusted.decisions_failed, 1);
    assert_eq!(adjusted.cut, 1);
    assert_eq!(adjusted.revoked, 0);

    let active: Vec<Vec<u8>> = a
        .store
        .active_decisions("z", now_ms())
        .await
        .unwrap()
        .into_iter()
        .map(|d| d.decision_id)
        .collect();
    assert!(
        active.contains(&d2.decision_id),
        "failed decision stays active"
    );
    assert!(
        active.contains(&d3.decision_id),
        "unaffected decision stays active"
    );
    assert!(
        !active.contains(&d1.decision_id),
        "cut decision is replaced"
    );
    assert_eq!(active.len(), 6, "d2, d3 and the four parts of d1");
    // Only the revocation of d1 exists; the failure is audited.
    assert_eq!(revocation_rows(&db).await, 1);
    let audit = a.store.list(100, None).await.unwrap();
    assert_eq!(audit_count(&audit, "allowlist.adjust_decision_failed"), 1);

    // Subscribers see one consistent chain: the removal of d1, then its parts, consecutive versions.
    let events = next_events(&mut stream, 5).await;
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
    assert_eq!(versions, (first..first + 5).collect::<Vec<u64>>());
}

#[tokio::test]
async fn allowlist_adjustment_original_withdrawn_before_the_transaction_stores_no_parts() {
    // The replacement transaction checks that the original is still active: a block withdrawn
    // (or expired) before it does not reappear as parts.
    let a = Node::start("fed-a", 2).await;
    let now = now_ms();
    let d = local_decision(&a, body("fed-a", 1, [45, 67, 89, 0], 24)).await;
    assert!(a
        .store
        .remove_decision("z", &d.decision_id, now)
        .await
        .unwrap()
        .is_some());
    let part = body("fed-a", 50, [45, 67, 89, 0], 25);
    let replaced = a
        .store
        .replace_decision("z", &d.decision_id, vec![part], now)
        .await
        .unwrap();
    assert!(replaced.is_none());
    assert!(a.active().await.is_empty());
    let log: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM decision_log WHERE op = 'upsert'")
        .fetch_one(&raw_db(&a).await)
        .await
        .unwrap();
    assert_eq!(log, 1, "only the original upsert is logged");
}

#[tokio::test]
async fn allowlist_adjustment_crash_after_revocation_is_finished_on_restart() {
    // Crash simulation: the revocation is stored, the transaction fails (the removal's log entry
    // cannot be written). The decision stays active; the startup pass finishes the job and a
    // second revocation is harmless.
    let a = Node::start("fed-a", 2).await;
    let now = now_ms();
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 0], 24)).await;
    a.store
        .set_allowlist("zone:z", &["45.67.89.16/28".to_owned()], now, "root")
        .await
        .unwrap();
    let db = raw_db(&a).await;
    exec_raw(
        &db,
        "CREATE TRIGGER fail_tx BEFORE INSERT ON decision_log WHEN NEW.op = 'remove' \
         BEGIN SELECT RAISE(ABORT, 'injected transaction failure'); END"
            .to_owned(),
    )
    .await;
    a.state
        .replace_allowlist(Some("z"), vec!["45.67.89.16/28".parse().unwrap()]);
    let adjusted = a
        .state
        .apply_allowlist_change(Some("z"), "root")
        .await
        .unwrap();
    assert_eq!(adjusted.decisions_failed, 1);
    assert_eq!(revocation_rows(&db).await, 1);
    let left = a.store.active_decisions("z", now_ms()).await.unwrap();
    assert_eq!(left.len(), 1, "failed transaction: original still active");

    // Restart without the fault.
    exec_raw(&db, "DROP TRIGGER fail_tx".to_owned()).await;
    let restarted = MasterState::new(
        a.store.clone(),
        a.state.identity.clone(),
        &a.cfg,
        Arc::new(SystemClock),
    )
    .unwrap();
    restarted.restore_runtime().await.unwrap();
    let after = a.store.active_decisions("z", now_ms()).await.unwrap();
    assert_eq!(after.len(), 4, "original replaced by its four parts");
    assert!(after.iter().all(|d| d.decision_id != left[0].decision_id));
    assert_eq!(
        revocation_rows(&db).await,
        1,
        "second revocation was a no-op"
    );
}

#[tokio::test]
async fn restart_keeps_admin_block_that_stored_allowlist_covers_completely() {
    // At startup an admin_wide block is never removed, not even when fully covered.
    let a = Node::start("fed-a", 2).await;
    let now = now_ms();
    let mut b = body("fed-a", 9, [45, 67, 0, 0], 20);
    b.shareable = false;
    b.source = DecisionSource::Local.into();
    b.override_class = OverrideClass::AdminWide.into();
    a.store.put_decision("z", b).await.unwrap();
    let entries: Vec<String> = (0..16).map(|i| format!("45.67.{i}.0/24")).collect();
    a.store
        .set_allowlist("zone:z", &entries, now, "root")
        .await
        .unwrap();
    let restarted = MasterState::new(
        a.store.clone(),
        a.state.identity.clone(),
        &a.cfg,
        Arc::new(SystemClock),
    )
    .unwrap();
    restarted.restore_runtime().await.unwrap();
    let left = a.store.active_decisions("z", now_ms()).await.unwrap();
    assert_eq!(left.len(), 1, "admin_wide block kept");
    assert_eq!(left[0].override_class, i32::from(OverrideClass::AdminWide));
}

#[tokio::test]
async fn only_own_invalid_bodies_and_origin_faults_count_as_invalid() {
    // Labels of decision evaluation that feed the abuse counter (`invalid` counts; the others
    // do not): time failures and broken bodies of relayed decisions are not the sender's fault.
    let (a, b, c) = trio(2, default_params).await;
    let sender = b.state.peers.registry.get("fed-a").unwrap();
    let dir = dir_of(&b);
    let future = now_ms() + 600_000;
    // Decision whose origin body is signed by `key` (the key of the claimed origin unless
    // stated otherwise); `len` != 16 breaks the body.
    let signed_with = |key: &HybridKeyPair, origin: &str, n: u8, len: usize, created: i64| {
        let mut bd = body(origin, n, [45, 67, 89, 9], 32);
        bd.decision_id = vec![n; len];
        bd.created_at_ms = created;
        bd.expires_at_ms = created + 60_000;
        Decision {
            origin: Some(sign_origin(key, &bd).unwrap()),
            provenance: Vec::new(),
        }
    };
    // Own origin with a time failure.
    let label = b
        .state
        .handle_peer_decision_with_sender(
            &dir,
            sender.clone(),
            signed_with(&a.key, "fed-a", 1, 16, future),
        )
        .await;
    assert_eq!(label, "not_yet_valid");
    // Relayed origin (fed-c, not the sender) with a time failure.
    let label = b
        .state
        .handle_peer_decision_with_sender(
            &dir,
            sender.clone(),
            signed_with(&c.key, "fed-c", 2, 16, future),
        )
        .await;
    assert_eq!(label, "not_yet_valid");
    // Correctly signed by fed-c, relayed by fed-a as last hop, broken body: the chain verifies,
    // so the failure belongs to the origin and is not counted.
    let relayed = add_hop(
        &a.key,
        "fed-a",
        &signed_with(&c.key, "fed-c", 3, 3, now_ms()),
    )
    .unwrap();
    let label = b
        .state
        .handle_peer_decision_with_sender(&dir, sender.clone(), relayed)
        .await;
    assert_eq!(label, "relayed_invalid");
    // Made-up foreign origin (fed-x, key of a stranger) with a broken body: the key is unknown,
    // so the label is `unknown_origin` and the sender is not charged.
    let stranger = HybridKeyPair::generate().unwrap();
    let label = b
        .state
        .handle_peer_decision_with_sender(
            &dir,
            sender.clone(),
            signed_with(&stranger, "fed-x", 4, 3, now_ms()),
        )
        .await;
    assert_eq!(label, "unknown_origin");
    // Foreign origin name (fed-c) signed with the key of fed-a, broken body: the origin identity
    // does not match the signature, so the sender is charged.
    let label = b
        .state
        .handle_peer_decision_with_sender(
            &dir,
            sender.clone(),
            signed_with(&a.key, "fed-c", 5, 3, now_ms()),
        )
        .await;
    assert_eq!(label, "invalid");
    // Own origin with a broken body: counted.
    let label = b
        .state
        .handle_peer_decision_with_sender(
            &dir,
            sender.clone(),
            signed_with(&a.key, "fed-a", 6, 3, now_ms()),
        )
        .await;
    assert_eq!(label, "invalid");
    let stats = b.state.peers.stats("fed-a");
    assert_eq!(
        stats.decisions.get("invalid"),
        Some(&2),
        "{:?}",
        stats.decisions
    );
    assert_eq!(stats.decisions.get("unknown_origin"), Some(&1));
    assert_eq!(stats.decisions.get("relayed_invalid"), Some(&1));
    assert_eq!(stats.decisions.get("not_yet_valid"), Some(&2));
}

#[tokio::test]
async fn made_up_origin_with_unknown_key_is_not_counted_while_known_bad_chains_are() {
    // Garbage bodies from a made-up origin whose key is unknown get `unknown_origin` and are not
    // counted: the same label as a valid body with an unknown key. Known keys with a broken
    // chain (wrong signature, wrong last hop) stay `invalid` and are counted.
    let (a, b, c) = trio(2, default_params).await;
    let sender = b.state.peers.registry.get("fed-a").unwrap();
    let dir = dir_of(&b);
    let stranger = HybridKeyPair::generate().unwrap();
    for n in 0..5u8 {
        let mut bd = body(&format!("fed-x{n}"), n, [45, 67, 89, 9], 32);
        bd.decision_id = vec![n; 3];
        let d = Decision {
            origin: Some(sign_origin(&stranger, &bd).unwrap()),
            provenance: Vec::new(),
        };
        let label = b
            .state
            .handle_peer_decision_with_sender(&dir, sender.clone(), d)
            .await;
        assert_eq!(label, "unknown_origin");
    }
    // Claimed origin fed-c (known key) signed with the key of fed-a, broken body: the signature
    // does not match the claimed origin, so the sender is charged.
    let mut bd = body("fed-c", 8, [45, 67, 89, 9], 32);
    bd.decision_id = vec![8; 3];
    let wrong_sig = Decision {
        origin: Some(sign_origin(&a.key, &bd).unwrap()),
        provenance: Vec::new(),
    };
    let label = b
        .state
        .handle_peer_decision_with_sender(&dir, sender.clone(), wrong_sig)
        .await;
    assert_eq!(label, "invalid");
    // A valid chain of fed-c's own body, but the last hop is fed-c and not the sender fed-a,
    // with a broken body: the chain verifies with known keys, so the sender is charged.
    let mut bd = body("fed-c", 9, [45, 67, 89, 9], 32);
    bd.decision_id = vec![9; 3];
    let via_c = add_hop(
        &c.key,
        "fed-c",
        &Decision {
            origin: Some(sign_origin(&c.key, &bd).unwrap()),
            provenance: Vec::new(),
        },
    )
    .unwrap();
    let label = b
        .state
        .handle_peer_decision_with_sender(&dir, sender.clone(), via_c)
        .await;
    assert_eq!(label, "invalid");
    let stats = b.state.peers.stats("fed-a");
    assert_eq!(
        stats.decisions.get("invalid"),
        Some(&2),
        "{:?}",
        stats.decisions
    );
    assert_eq!(stats.decisions.get("unknown_origin"), Some(&5));
    assert_eq!(stats.decisions.get("relayed_invalid"), None);
}

fn signed_by(node: &Node, n: u8, ip: [u8; 4]) -> Decision {
    Decision {
        origin: Some(sign_origin(&node.key, &body(node.id(), n, ip, 32)).unwrap()),
        provenance: Vec::new(),
    }
}

fn dir_of(n: &Node) -> PeerTableDirectory {
    PeerTableDirectory::new(n.state.peers.registry.clone())
}

fn audit_count(entries: &[swarmblock_master::store::AuditEvent], action: &str) -> usize {
    entries.iter().filter(|e| e.action == action).count()
}

#[tokio::test]
async fn inbox_keeps_payload_only_for_applied_decisions() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    local_decision(&a, body("fed-a", 2, [45, 68, 0, 0], 16)).await;
    forward_until(&a, 2).await;
    eventually("evaluated and stored", || async {
        b.results("fed-a", "applied") == 1
            && b.results("fed-a", "prefix_too_wide") == 1
            && b.store.count_peer_inbox("fed-a").await.unwrap() == 2
    })
    .await;
    let rows = b.store.list_peer_inbox(Some("fed-a"), 10).await.unwrap();
    let full: Vec<_> = rows.iter().filter(|r| !r.payload.is_empty()).collect();
    assert_eq!(full.len(), 1, "only the applied decision keeps its payload");
    let d = Decision::decode(full[0].payload.as_slice()).unwrap();
    assert!(!d.origin.as_ref().unwrap().payload.is_empty());
    assert_eq!(full[0].payload_size, full[0].payload.len() as u64);
    let meta: Vec<_> = rows.iter().filter(|r| r.payload.is_empty()).collect();
    assert_eq!(meta.len(), 1);
    assert!(meta[0].payload_size > 0);
    assert_eq!(meta[0].payload_hash.as_ref().map(Vec::len), Some(32));
}

#[tokio::test]
async fn flooding_peer_cannot_fill_the_quorum_store_of_others() {
    let (a, b, c) = trio_with(2, |p| p.quorum_max_per_sender = 3, default_params).await;
    b.set_peer_policy(2, 0.9).await;
    let dir = dir_of(&b);
    for n in 1..=5u8 {
        let r = b
            .state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, n, [45, 67, 89, n]))
            .await;
        assert_eq!(
            r,
            if n <= 3 {
                "pending"
            } else {
                "quorum_sender_limit"
            },
            "n = {n}"
        );
    }
    // C gets through further and completes the quorum for an existing target.
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-c", signed_by(&c, 10, [45, 67, 89, 1]))
            .await,
        "applied"
    );
    assert_eq!(b.active().await.len(), 1);
    let audit = b.store.list(200, None).await.unwrap();
    assert_eq!(
        audit_count(&audit, "peer.quorum_sender_limit"),
        1,
        "alarm is throttled"
    );
}

#[tokio::test]
async fn global_quorum_overflow_evicts_the_biggest_sender_not_newcomers() {
    let (a, b, c) = trio(2, default_params).await;
    let mut p = ZonePolicy::default();
    p.peer.k_peer = 2;
    p.peer.t_peer = 0.9;
    p.peer.max_entries = 3;
    b.state.set_zone_policy("z", p).await.unwrap();
    let dir = dir_of(&b);
    for n in 1..=3u8 {
        assert_eq!(
            b.state
                .handle_peer_decision(&dir, "fed-a", signed_by(&a, n, [45, 67, 89, n]))
                .await,
            "pending"
        );
    }
    // Zone full: C's contributions are not rejected, A is displaced.
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-c", signed_by(&c, 20, [45, 67, 89, 50]))
            .await,
        "pending"
    );
    let audit = b.store.list(200, None).await.unwrap();
    let ev: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "peer.quorum_evicted")
        .collect();
    assert_eq!(ev.len(), 1);
    assert_eq!(ev[0].target.as_deref(), Some("fed-a"));
}

#[tokio::test]
async fn relayed_contributions_share_the_sender_identity() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(2, 0.5).await;
    let dir = dir_of(&b);
    // A's decision, passed on by C (origin A, sender C).
    let relayed = add_hop(&c.key, "fed-c", &signed_by(&a, 1, [45, 67, 89, 9])).unwrap();
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-c", relayed).await,
        "pending"
    );
    // C's own decision: same sender -> no second independent vote.
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-c", signed_by(&c, 2, [45, 67, 89, 9]))
            .await,
        "pending"
    );
    assert!(b.active().await.is_empty());
    // A reports itself: A and C are now independent.
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 3, [45, 67, 89, 9]))
            .await,
        "applied"
    );
}

/// Directory with a fixed key (independent of the peer table).
struct StaticDir(Vec<(HybridPublicKey, String)>);
impl KeyDirectory for StaticDir {
    fn resolve(&self, key_id: &KeyId) -> Option<DirectoryEntry> {
        self.0
            .iter()
            .find(|(k, _)| k.key_id() == *key_id)
            .map(|(k, id)| DirectoryEntry {
                public_key: k.clone(),
                master_id: id.clone(),
                operator_id: None,
            })
    }
    fn operator_of(&self, _: &str) -> Option<String> {
        None
    }
}

#[tokio::test]
async fn evaluation_with_a_stale_sender_snapshot_writes_nothing_after_disable() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = StaticDir(vec![
        (a.key.public_key().clone(), "fed-a".into()),
        (c.key.public_key().clone(), "fed-c".into()),
    ]);
    // Origin C, passed on by A: only the sender A is deactivated.
    let relayed = add_hop(&a.key, "fed-a", &signed_by(&c, 1, [45, 67, 89, 9])).unwrap();
    let snapshot = b.state.peers.registry.get("fed-a").unwrap();
    b.state
        .update_peer(
            "fed-a",
            swarmblock_master::peer::PeerUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r = b
        .state
        .handle_peer_decision_with_sender(&dir, snapshot, relayed)
        .await;
    assert_eq!(r, "peer_removed");
    assert!(b.active().await.is_empty());
    assert!(b
        .store
        .active_peer_decisions(now_ms(), None)
        .await
        .unwrap()
        .is_empty());
    // Also nothing in the quorum: C alone does not satisfy k = 2.
    b.state
        .update_peer(
            "fed-a",
            swarmblock_master::peer::PeerUpdate {
                enabled: Some(true),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    b.set_peer_policy(2, 0.5).await;
    assert_eq!(
        b.state
            .handle_peer_decision(&dir_of(&b), "fed-c", signed_by(&c, 2, [45, 67, 89, 9]))
            .await,
        "pending"
    );
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn evaluation_with_a_stale_snapshot_respects_a_changed_receive_mode() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = StaticDir(vec![
        (a.key.public_key().clone(), "fed-a".into()),
        (c.key.public_key().clone(), "fed-c".into()),
    ]);
    let relayed = add_hop(&a.key, "fed-a", &signed_by(&c, 1, [45, 67, 89, 9])).unwrap();
    let snapshot = b.state.peers.registry.get("fed-a").unwrap();
    b.state
        .update_peer(
            "fed-a",
            swarmblock_master::peer::PeerUpdate {
                receive_mode: Some(ReceiveMode::Observe),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let r = b
        .state
        .handle_peer_decision_with_sender(&dir, snapshot, relayed)
        .await;
    assert_eq!(r, "receive_mode_none");
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn source_limits_apply_to_covered_and_quorum_entry_paths() {
    let (a, b, _c) = trio(2, |me, other| {
        if me == "fed-b" && other == "fed-a" {
            let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
            p.rate_limits_json =
                r#"{"max_new_decisions_per_hour":1,"max_covered_addresses":1}"#.into();
            p
        } else {
            default_params(me, other)
        }
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    let dir = dir_of(&b);
    // covered path: local decisions cover the targets; each row counts toward the limit.
    local_decision(&b, body("fed-b", 1, [45, 67, 89, 20], 32)).await;
    local_decision(&b, body("fed-b", 2, [45, 67, 89, 21], 32)).await;
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 1, [45, 67, 89, 20]))
            .await,
        "covered"
    );
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 2, [45, 67, 89, 21]))
            .await,
        "source_limit"
    );
    let audit = b.store.list(200, None).await.unwrap();
    assert!(audit_count(&audit, "peer.source_limit_exceeded") >= 1);
}

#[tokio::test]
async fn source_limit_is_checked_when_entering_the_quorum() {
    let (a, b, _c) = trio(2, |me, other| {
        if me == "fed-b" && other == "fed-a" {
            let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
            p.rate_limits_json = r#"{"max_covered_addresses":1}"#.into();
            p
        } else {
            default_params(me, other)
        }
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    let dir = dir_of(&b);
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 1, [45, 67, 89, 9]))
            .await,
        "applied"
    );
    // With k = 2 the next contribution would only become pending; the limit applies
    // already on entry into the collection.
    b.set_peer_policy(2, 0.9).await;
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 2, [45, 67, 89, 10]))
            .await,
        "source_limit"
    );
}

#[tokio::test]
async fn peer_decision_on_own_active_client_ip_costs_trust() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    b.store
        .add_client(&NewClient {
            zone_id: "z".into(),
            client_id: "own-client".into(),
            kind: ClientKind::Client,
            hybrid_public_key: HybridKeyPair::generate().unwrap().public_key().to_bytes(),
            cert_serial: None,
            enrolled_at: now_ms(),
        })
        .await
        .unwrap();
    b.store
        .set_client_status("z", "own-client", ClientStatus::Active)
        .await
        .unwrap();
    b.store
        .set_client_last_addr("z", "own-client", "45.67.89.80")
        .await
        .unwrap();
    b.state.restore_runtime().await.unwrap();
    let before = b.trust("fed-a").await;
    assert_eq!(
        b.state
            .handle_peer_decision(&dir_of(&b), "fed-a", signed_by(&a, 1, [45, 67, 89, 80]))
            .await,
        "own_client"
    );
    let after = b.trust("fed-a").await;
    assert!(after < before, "trust lowered: {before} -> {after}");
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn allowlist_change_that_removes_a_peer_decision_costs_no_trust() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = dir_of(&b);
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 1, [45, 67, 89, 78]))
            .await,
        "applied"
    );
    assert_eq!(b.active().await.len(), 1);
    let before = b.trust("fed-a").await;
    // The admin extends the allowlist by the adopted address.
    b.state
        .replace_allowlist(None, vec!["45.67.89.78/32".parse().unwrap()]);
    b.state.apply_allowlist_change(None, "op").await.unwrap();
    // The decision is gone, but the peer is not penalized.
    assert!(b.active().await.is_empty());
    assert!((b.trust("fed-a").await - before).abs() < 1e-12);
    let audit = b.store.list(200, None).await.unwrap();
    assert_eq!(audit_count(&audit, "peer.trust_adjusted"), 0);
}

#[tokio::test]
async fn repeated_allowlist_hits_cost_trust_and_audit_only_once_per_window() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    b.state
        .replace_allowlist(None, vec!["45.67.89.77/32".parse().unwrap()]);
    let dir = dir_of(&b);
    for n in 1..=5u8 {
        assert_eq!(
            b.state
                .handle_peer_decision(&dir, "fed-a", signed_by(&a, n, [45, 67, 89, 77]))
                .await,
            "allowlisted"
        );
    }
    assert!(
        (b.trust("fed-a").await - 0.4).abs() < 1e-9,
        "one penalty only"
    );
    let audit = b.store.list(200, None).await.unwrap();
    assert_eq!(audit_count(&audit, "peer.decision_protected"), 1);
    assert_eq!(audit_count(&audit, "peer.trust_adjusted"), 1);
}

#[tokio::test]
async fn cheap_policy_checks_run_before_chain_verification() {
    let (_a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = dir_of(&b);
    // The origin key is unknown (the chain check would report "unknown_origin"),
    // but the scenario is not allowed: rejected before signatures are checked.
    let stranger = HybridKeyPair::generate().unwrap();
    let mut bad = body("fed-x", 1, [45, 67, 89, 9], 32);
    bad.scenarios = vec!["other".into()];
    let d = Decision {
        origin: Some(sign_origin(&stranger, &bad).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "scenario"
    );
    // The same with too broad a prefix and too low a score.
    let mut wide = body("fed-x", 2, [45, 68, 0, 0], 16);
    wide.score = 3.0;
    let d = Decision {
        origin: Some(sign_origin(&stranger, &wide).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "prefix_too_wide"
    );
    // Too many hops: rejected without chain check.
    let d = Decision {
        origin: Some(sign_origin(&stranger, &body("fed-x", 3, [45, 67, 89, 9], 32)).unwrap()),
        provenance: vec![Default::default(); 3],
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "hop_limit"
    );
}

#[tokio::test]
async fn peer_without_target_zones_is_rejected_before_chain_verification() {
    let (_a, b, _c) = trio(2, |me, other| {
        if me == "fed-b" && other == "fed-a" {
            import_params(
                ReceiveMode::Apply,
                true,
                r#"{"scenarios":["ssh-bruteforce"],"target_zones":[]}"#,
            )
        } else {
            default_params(me, other)
        }
    })
    .await;
    let stranger = HybridKeyPair::generate().unwrap();
    let d = Decision {
        origin: Some(sign_origin(&stranger, &body("fed-x", 1, [45, 67, 89, 9], 32)).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir_of(&b), "fed-a", d).await,
        "no_target_zone"
    );
}

#[tokio::test]
async fn leaving_apply_withdraws_and_failed_withdrawals_are_retried_for_disabled_peers() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = dir_of(&b);
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 1, [45, 67, 89, 9]))
            .await,
        "applied"
    );
    assert_eq!(b.active().await.len(), 1);
    // apply -> observe withdraws what was adopted.
    b.state
        .update_peer(
            "fed-a",
            swarmblock_master::peer::PeerUpdate {
                receive_mode: Some(ReceiveMode::Observe),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert!(b.active().await.is_empty());

    // Simulates a failed emergency stop: peer disabled, decision still active.
    b.state
        .update_peer(
            "fed-a",
            swarmblock_master::peer::PeerUpdate {
                receive_mode: Some(ReceiveMode::Apply),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        b.state
            .handle_peer_decision(&dir, "fed-a", signed_by(&a, 2, [45, 67, 89, 10]))
            .await,
        "applied"
    );
    let mut rec = b.store.get_peer("fed-a").await.unwrap().unwrap();
    rec.enabled = false;
    b.store.update_peer(&rec).await.unwrap();
    b.state.reload_peers().await.unwrap();
    assert_eq!(b.active().await.len(), 1);
    // The prune/forward job withdraws again.
    assert_eq!(b.state.withdraw_disabled_peers().await.unwrap(), 1);
    assert!(b.active().await.is_empty());
    assert_eq!(b.state.withdraw_disabled_peers().await.unwrap(), 0);
}

// ====================================================== Revocation (7c1)

fn revocation_of(origin: &str, n: u8, version: u64) -> DecisionRevocation {
    DecisionRevocation {
        origin_decision_id: id_for(n),
        version,
        origin_master_id: origin.into(),
        revoked_at_ms: now_ms(),
        reason: "test".into(),
    }
}

async fn admin_remove(n: &Node, decision_id: &[u8]) {
    assert!(Admin::new(n.state.clone())
        .remove_decision("z", decision_id, &Actor::admin("root"))
        .await
        .unwrap());
}

#[tokio::test]
async fn origin_revocation_withdraws_on_peer_and_sends_client_delta() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let mut stream = b.state.bus.subscribe("z").await.unwrap();
    let local = local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    let Some(Change::Upsert(applied)) = next_event(&mut stream).await else {
        panic!("not applied");
    };
    // A withdraws the decision (admin remove) -> revocation to the peers.
    admin_remove(&a, &local.decision_id).await;
    forward_until(&a, 1).await;
    let Some(Change::Remove { decision_id, .. }) = next_event(&mut stream).await else {
        panic!("no remove delta");
    };
    assert_eq!(decision_id, applied.decision_id);
    assert!(b.active().await.is_empty());
    eventually("revoked counted", || async {
        b.results("fed-a", "revoked") == 1
    })
    .await;
    // The same origin decision is not adopted again.
    let again = Decision {
        origin: Some(sign_origin(&a.key, &body("fed-a", 1, [45, 67, 89, 9], 32)).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state
            .handle_peer_decision(&dir_of(&b), "fed-a", again)
            .await,
        "revoked"
    );
    // Renewed sending is idempotent (a new session would repeat it).
    assert_eq!(a.state.run_peer_forward().await.unwrap(), 0);
    let audit = a.store.list(100, None).await.unwrap();
    assert_eq!(audit_count(&audit, "peer.revocation_created"), 1);
    let audit = b.store.list(100, None).await.unwrap();
    assert_eq!(audit_count(&audit, "peer.decision_revoked"), 1);
}

#[tokio::test]
async fn allow_override_revokes_own_shared_decision_at_peers() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("applied", || async { b.active().await.len() == 1 }).await;
    Admin::new(a.state.clone())
        .add_allow(
            "z",
            "45.67.89.9/32".parse().unwrap(),
            Duration::from_secs(600),
            &Actor::admin("root"),
            "false positive",
        )
        .await
        .unwrap();
    forward_until(&a, 1).await;
    eventually("revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn revocation_is_forwarded_unchanged_along_the_same_path() {
    let (a, b, c) = trio(3, |me, other| match (me, other) {
        ("fed-a", "fed-b") => import_params(ReceiveMode::Apply, true, &accept("")),
        ("fed-b", "fed-c") => {
            let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
            p.forward_policy_json = r#"{"only_local":false}"#.into();
            p
        }
        ("fed-b", "fed-a") => import_params(ReceiveMode::Apply, true, &accept("")),
        _ => import_params(ReceiveMode::Apply, false, &accept("")),
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    c.set_peer_policy(1, 0.4).await;
    let local = local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("b applied", || async { b.results("fed-a", "applied") == 1 }).await;
    forward_until(&b, 1).await;
    eventually("c applied", || async { c.results("fed-b", "applied") == 1 }).await;
    admin_remove(&a, &local.decision_id).await;
    forward_until(&a, 1).await;
    eventually("b revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    // B passes the origin-signed revocation on to C, never back to A.
    forward_until(&b, 1).await;
    eventually("c revoked", || async { c.results("fed-b", "revoked") == 1 }).await;
    assert!(c.active().await.is_empty());
    assert!(a.state.peers.stats("fed-b").decisions.is_empty());
    // B itself has nothing to send again.
    assert_eq!(b.state.run_peer_forward().await.unwrap(), 0);
}

#[tokio::test]
async fn forged_or_mismatching_revocations_are_rejected() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("applied", || async { b.active().await.len() == 1 }).await;
    let dir = b.state.peers.key_directory();
    // C claims to be A: signature C, identity A -> discarded.
    let forged = sign_revocation(&c.key, &revocation_of("fed-a", 1, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-c", forged)
            .await,
        "bad_revocation"
    );
    // C withdraws a decision of A in its own name: origin does not match the ID.
    let other_origin = sign_revocation(&c.key, &revocation_of("fed-c", 1, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-c", other_origin)
            .await,
        "unknown"
    );
    // Unknown key.
    let stranger = HybridKeyPair::generate().unwrap();
    let s = sign_revocation(&stranger, &revocation_of("fed-x", 1, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-c", s)
            .await,
        "unknown_origin"
    );
    // Own origin revocation from a peer: loop.
    let own = sign_revocation(&b.key, &revocation_of("fed-b", 1, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-a", own)
            .await,
        "loop"
    );
    assert_eq!(b.active().await.len(), 1, "forgeries must not withdraw");
    // Unknown decision and wrong version: ignored, the decision remains.
    let unknown = sign_revocation(&a.key, &revocation_of("fed-a", 99, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-a", unknown)
            .await,
        "unknown"
    );
    let wrong_version = sign_revocation(&a.key, &revocation_of("fed-a", 1, 5)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-a", wrong_version)
            .await,
        "unknown"
    );
    assert_eq!(b.active().await.len(), 1);
    assert_eq!(b.results("fed-a", "unknown"), 2);
    // Valid, but via the relay C: takes effect (only the origin's signature counts).
    let good = sign_revocation(&a.key, &revocation_of("fed-a", 1, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-c", good)
            .await,
        "revoked"
    );
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn revocation_store_failure_is_returned_by_deliver_and_a_resend_applies_it() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("applied", || async { b.active().await.len() == 1 }).await;
    let trust_before = b.trust("fed-a").await;
    let rev = sign_revocation(&a.key, &revocation_of("fed-a", 1, 0)).unwrap();
    let message = |sequence: u64| InboundMessage {
        peer_id: "fed-a".into(),
        role: PeerRole::Peer,
        receive_mode: ReceiveMode::Apply,
        sequence,
        received_at: now_ms(),
        body: PeerBody::Revocation(rev.clone()),
    };
    let inbox = FederationInbox::new(b.state.clone());
    // The tombstone of the revocation cannot be stored.
    let db = raw_db(&b).await;
    exec_raw(
        &db,
        format!(
            "CREATE TRIGGER fail_inbox_revocation BEFORE INSERT ON peer_revocations \
             WHEN NEW.remote_decision_id = X'{}' \
             BEGIN SELECT RAISE(ABORT, 'injected revocation failure'); END",
            hex_of(&id_for(1))
        ),
    )
    .await;
    // The store error is returned (the session ends), and it is not counted as abuse.
    assert!(inbox.deliver(message(10)).await.is_err());
    assert_eq!(b.results("fed-a", "internal"), 1);
    assert_eq!(b.active().await.len(), 1, "decision stays active");
    assert_eq!(b.trust("fed-a").await, trust_before, "no penalty");
    // Trigger removed; the sender's next session delivers the revocation again.
    exec_raw(&db, "DROP TRIGGER fail_inbox_revocation".to_owned()).await;
    inbox.deliver(message(11)).await.unwrap();
    assert!(b.active().await.is_empty(), "revocation applied");
    // The entry that forwards it on to the other peers is queued.
    assert_eq!(
        b.store
            .active_peer_revocations(now_ms())
            .await
            .unwrap()
            .len(),
        1,
        "forward of the revocation queued"
    );
}

#[tokio::test]
async fn local_removal_failure_keeps_the_peer_row_so_a_resend_withdraws_it() {
    let (a, b, _c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("applied", || async { b.active().await.len() == 1 }).await;
    let rev = sign_revocation(&a.key, &revocation_of("fed-a", 1, 0)).unwrap();
    let message = |sequence: u64| InboundMessage {
        peer_id: "fed-a".into(),
        role: PeerRole::Peer,
        receive_mode: ReceiveMode::Apply,
        sequence,
        received_at: now_ms(),
        body: PeerBody::Revocation(rev.clone()),
    };
    let inbox = FederationInbox::new(b.state.clone());
    // The local decision cannot be removed: the error is returned and the peer row stays active.
    let db = raw_db(&b).await;
    exec_raw(
        &db,
        "CREATE TRIGGER fail_local_removal BEFORE UPDATE OF removed_at ON decisions \
         WHEN NEW.removed_at IS NOT NULL \
         BEGIN SELECT RAISE(ABORT, 'injected removal failure'); END"
            .to_owned(),
    )
    .await;
    assert!(inbox.deliver(message(10)).await.is_err());
    assert_eq!(b.results("fed-a", "internal"), 1);
    assert_eq!(b.active().await.len(), 1, "local decision stays active");
    // Trigger removed; the resend finds the peer row again and withdraws the decision.
    exec_raw(&db, "DROP TRIGGER fail_local_removal".to_owned()).await;
    inbox.deliver(message(11)).await.unwrap();
    assert!(b.active().await.is_empty(), "resend withdraws the decision");
    assert_eq!(b.results("fed-a", "revoked"), 1);
}

#[tokio::test]
async fn peer_decision_too_wide_for_local_limits_is_dropped_and_later_messages_still_arrive() {
    let a = Node::start("fed-a", 2).await;
    // B accepts only /32 (`prefix_width_v4 = 32`), so A's /24 is too wide for B's limits.
    let b = Node::start_full("fed-b", 2, |_| {}, |cfg| cfg.service.prefix_width_v4 = 32).await;
    for (x, y) in [(&a, &b), (&b, &a)] {
        x.import(y, default_params(x.id(), y.id())).await;
    }
    eventually("connected", || async {
        a.state.peers.is_connected("fed-b") && b.state.peers.is_connected("fed-a")
    })
    .await;
    b.set_peer_policy(1, 0.4).await;
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 0], 24)).await;
    forward_until(&a, 1).await;
    eventually("too wide", || async {
        b.results("fed-a", "prefix_too_wide") == 1
    })
    .await;
    assert!(b.active().await.is_empty());
    assert_eq!(b.results("fed-a", "internal"), 0, "not an internal error");
    // The session stayed up: a following /32 is adopted and its revocation is processed.
    let narrow = local_decision(&a, body("fed-a", 2, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("narrow applied", || async { b.active().await.len() == 1 }).await;
    admin_remove(&a, &narrow.decision_id).await;
    forward_until(&a, 1).await;
    eventually("revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn revocation_removes_the_contribution_from_the_quorum() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(2, 1.0).await;
    let local = local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("pending", || async { b.results("fed-a", "pending") == 1 }).await;
    admin_remove(&a, &local.decision_id).await;
    forward_until(&a, 1).await;
    eventually("revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    // The withdrawn contribution no longer counts: C alone does not reach k = 2.
    local_decision(&c, body("fed-c", 2, [45, 67, 89, 9], 32)).await;
    forward_until(&c, 1).await;
    eventually("c pending", || async { b.results("fed-c", "pending") == 1 }).await;
    assert!(b.active().await.is_empty());
}

// ======================================================= Aggregate (7c1)

fn aggregate(ip: [u8; 4], count: u32) -> Aggregate {
    let now = now_ms();
    Aggregate {
        target: Some(prefix(ip, 32)),
        scenario: "ssh-bruteforce".into(),
        first_seen_ms: now - 60_000,
        last_seen_ms: now - 1_000,
        distinct_clients: 2,
        count,
        single_source: false,
    }
}

fn agg_batch(origin: &str, aggs: Vec<Aggregate>) -> AggregateBatch {
    AggregateBatch {
        origin_master_id: origin.into(),
        aggregates: aggs,
    }
}

fn client_ctx(id: &str, addr: &str) -> ClientCtx {
    ClientCtx {
        zone_id: "z".into(),
        client_id: id.into(),
        remote_addr: addr.parse().unwrap(),
        trust: 0.5,
    }
}

fn one_signal(ip: &str, at: i64) -> swarmblock_proto::v1::SignalBatch {
    let ip: std::net::Ipv4Addr = ip.parse().unwrap();
    swarmblock_proto::v1::SignalBatch {
        batch_id: swarmblock_master::util::uuid_v7(at).unwrap().to_vec(),
        signals: vec![swarmblock_proto::v1::Signal {
            signal_id: swarmblock_master::util::uuid_v7(at).unwrap().to_vec(),
            source_ip: ip.octets().to_vec(),
            scenario: "ssh-bruteforce".into(),
            severity: 5,
            evidence: None,
            observed_at_ms: at,
        }],
        sent_at_ms: at,
    }
}

/// Zone policy in which a single local client alone does not reach the threshold
/// (not even with foreign aggregates, contribution up to 0.6: 0.3 + 0.6 < 1.0);
/// two local clients (0.3 each) with foreign aggregates, however, already do.
async fn aggregate_zone(n: &Node) {
    let mut p = ZonePolicy {
        k_tiers: vec![(0, 1)],
        min_span_secs: 0,
        t_local: 1.0,
        per_client_cap: 0.6,
        max_trust: 0.5,
        ..ZonePolicy::default()
    };
    p.peer.aggregate_weight = 10.0;
    p.peer.aggregate_max_score = 0.6;
    n.state.set_zone_policy("z", p).await.unwrap();
}

fn aggregate_params(accept_aggs: bool, mode: ReceiveMode) -> impl Fn(&str, &str) -> ImportParams {
    move |me, other| {
        if me == "fed-b" && other == "fed-a" {
            import_params(
                mode,
                true,
                &accept(&format!(r#","accept_aggregates":{accept_aggs}"#)),
            )
        } else if me == "fed-a" && other == "fed-b" {
            let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
            p.forward_policy_json = r#"{"send_aggregates":true}"#.into();
            p
        } else {
            default_params(me, other)
        }
    }
}

#[tokio::test]
async fn peer_aggregates_raise_the_local_score_but_never_decide_alone() {
    let (_a, b, _c) = trio(2, aggregate_params(true, ReceiveMode::Apply)).await;
    aggregate_zone(&b).await;
    let now = now_ms();
    let ctx = client_ctx("local-1", "198.18.1.1:1");
    // Alone (trust 0.5, cap 0.6 -> at most 0.3 < t_local 1.0): no decision.
    b.state
        .process_batch(&ctx, &one_signal("45.67.89.77", now))
        .await
        .unwrap();
    assert!(b.active().await.is_empty());
    // An aggregate alone (without local observation of a target) triggers nothing.
    let batch = agg_batch("fed-a", vec![aggregate([45, 67, 89, 77], 10)]);
    assert_eq!(
        b.state.handle_peer_aggregates("fed-a", batch).await,
        "applied"
    );
    assert!(b.active().await.is_empty());
    // Second local client: score = local (2 x 0.3) + foreign contribution (capped, 0.6)
    // >= t_local.
    let ctx2 = client_ctx("local-2", "198.18.1.2:1");
    b.state
        .process_batch(&ctx2, &one_signal("45.67.89.77", now + 1))
        .await
        .unwrap();
    let active = b.active().await;
    assert_eq!(active.len(), 1, "{active:?}");
    assert_eq!(active[0].source, i32::from(DecisionSource::Local));
    // Another target without aggregate remains below the threshold with two clients (0.6).
    for c in [&ctx, &ctx2] {
        b.state
            .process_batch(c, &one_signal("45.67.89.78", now + 2))
            .await
            .unwrap();
    }
    assert_eq!(b.active().await.len(), 1);
}

#[tokio::test]
async fn aggregates_need_policy_apply_mode_and_valid_content() {
    // accept_aggregates = false: rejected.
    let (_a, b, _c) = trio(2, aggregate_params(false, ReceiveMode::Apply)).await;
    aggregate_zone(&b).await;
    let ok = || agg_batch("fed-a", vec![aggregate([45, 67, 89, 77], 10)]);
    assert_eq!(
        b.state.handle_peer_aggregates("fed-a", ok()).await,
        "aggregates_not_accepted"
    );
    // observe: statistics only, no influence on the score.
    let (_a2, b2, _c2) = trio(2, aggregate_params(true, ReceiveMode::Observe)).await;
    aggregate_zone(&b2).await;
    assert_eq!(
        b2.state.handle_peer_aggregates("fed-a", ok()).await,
        "observed"
    );
    let ctx = client_ctx("local-1", "198.18.1.1:1");
    let now = now_ms();
    for i in 0..3 {
        b2.state
            .process_batch(&ctx, &one_signal("45.67.89.77", now + i))
            .await
            .unwrap();
    }
    assert!(b2.active().await.is_empty());
    // apply: invalid entries (prefix wider than key, scenario, time, counters, own target
    // range) and batch limits.
    let (_a3, b3, _c3) = trio(2, aggregate_params(true, ReceiveMode::Apply)).await;
    let mut wide = aggregate([45, 67, 89, 0], 10);
    wide.target = Some(prefix([45, 67, 89, 0], 24));
    let mut scenario = aggregate([45, 67, 89, 1], 10);
    scenario.scenario = "other".into();
    let mut stale = aggregate([45, 67, 89, 2], 10);
    stale.last_seen_ms = now_ms() - 10 * 3_600_000;
    stale.first_seen_ms = stale.last_seen_ms - 1;
    let mut future = aggregate([45, 67, 89, 3], 10);
    future.last_seen_ms = now_ms() + 3_600_000;
    let mut zero = aggregate([45, 67, 89, 4], 0);
    zero.count = 0;
    let mut swapped = aggregate([45, 67, 89, 5], 5);
    std::mem::swap(&mut swapped.first_seen_ms, &mut swapped.last_seen_ms);
    assert_eq!(
        b3.state
            .handle_peer_aggregates(
                "fed-a",
                agg_batch("fed-a", vec![wide, scenario, stale, future, zero, swapped])
            )
            .await,
        "no_valid_entries"
    );
    // Forwarded aggregates (foreign origin) are not accepted.
    assert_eq!(
        b3.state
            .handle_peer_aggregates(
                "fed-a",
                agg_batch("fed-x", vec![aggregate([45, 67, 89, 6], 5)])
            )
            .await,
        "wrong_sender"
    );
    let too_many = vec![aggregate([45, 67, 89, 7], 5); b3.state.peers.cfg.aggregate_max_batch + 1];
    assert_eq!(
        b3.state
            .handle_peer_aggregates("fed-a", agg_batch("fed-a", too_many))
            .await,
        "too_many_entries"
    );
}

#[tokio::test]
async fn aggregate_memory_is_limited_per_peer() {
    let (_a, b, _c) = trio_with(
        2,
        |c| c.aggregate_max_entries_per_peer = 2,
        aggregate_params(true, ReceiveMode::Apply),
    )
    .await;
    let batch = agg_batch(
        "fed-a",
        vec![
            aggregate([45, 67, 89, 1], 5),
            aggregate([45, 67, 89, 2], 5),
            aggregate([45, 67, 89, 3], 5),
        ],
    );
    assert_eq!(
        b.state.handle_peer_aggregates("fed-a", batch).await,
        "aggregate_limit"
    );
    // Already held targets may be updated.
    let again = agg_batch("fed-a", vec![aggregate([45, 67, 89, 1], 9)]);
    assert_eq!(
        b.state.handle_peer_aggregates("fed-a", again).await,
        "applied"
    );
}

#[tokio::test]
async fn own_aggregates_are_sent_periodically_without_client_information() {
    let (a, b, _c) = trio(2, aggregate_params(true, ReceiveMode::Apply)).await;
    // A observes a target via two clients (only counters go out).
    let now = now_ms();
    for (id, addr) in [("cl-1", "198.18.1.1:1"), ("cl-2", "198.18.2.2:1")] {
        a.state
            .process_batch(&client_ctx(id, addr), &one_signal("45.67.89.88", now))
            .await
            .unwrap();
    }
    forward_until(&a, 1).await;
    eventually("aggregates received", || async {
        b.results("fed-a", "applied") + b.results("fed-a", "no_valid_entries") == 1
    })
    .await;
    assert_eq!(b.results("fed-a", "applied"), 1);
    // Within the send interval nothing is sent again.
    assert_eq!(a.state.run_peer_forward().await.unwrap(), 0);
    // Without `send_aggregates` nothing goes out (C is the default).
    assert!(a.state.peers.stats("fed-c").sent <= 1);
}

// ================================================= Key directory (7c1)

fn sub_params(me: &str, other: &str) -> ImportParams {
    let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
    match (me, other) {
        ("com-a", o) => {
            p.role = swarmblock_master::store::PeerRole::DownstreamSubmaster;
            p.operator_id = Some(format!("op-{}", o.trim_start_matches("sub-")));
            p.forward_policy_json = r#"{"only_local":false}"#.into();
        }
        (_, "com-a") => p.role = swarmblock_master::store::PeerRole::UpstreamCommunity,
        _ => {}
    }
    p
}

/// A = community, B and C = sub-masters; B and C do not know each other.
async fn community() -> (Node, Node, Node) {
    let a = Node::start_full("com-a", 3, |_| {}, |c| c.community.enabled = true).await;
    let b = Node::start("sub-b", 3).await;
    let c = Node::start("sub-c", 3).await;
    for (x, y) in [(&a, &b), (&a, &c), (&b, &a), (&c, &a)] {
        x.import(y, sub_params(x.id(), y.id())).await;
    }
    eventually("connected", || async {
        a.state.peers.is_connected("sub-b")
            && a.state.peers.is_connected("sub-c")
            && b.state.peers.is_connected("com-a")
            && c.state.peers.is_connected("com-a")
    })
    .await;
    for n in [&a, &b, &c] {
        n.set_peer_policy(1, 0.4).await;
    }
    (a, b, c)
}

#[tokio::test]
async fn key_directory_makes_non_adjacent_origins_verifiable() {
    let (a, b, c) = community().await;
    let dir = b.state.peers.key_directory();
    // A community master (`[community] enabled`) forms a quorum only from sub-master
    // decisions (7c2) and does not pass them on; the chain passed on by the community
    // master (origin C, hop A) is therefore delivered directly here.
    // B does not know C: without a directory the origin cannot be checked.
    assert_eq!(
        b.state
            .handle_peer_decision(
                dir.as_ref(),
                "com-a",
                forwarded_by_a(&a, &c, 1, [45, 67, 89, 9])
            )
            .await,
        "unknown_origin"
    );
    // The community master distributes its directory to the sub-masters.
    forward_until(&a, 1).await;
    eventually("directory", || async {
        b.results("com-a", "directory_applied") == 1
    })
    .await;
    assert!(b.active().await.is_empty());
    assert_eq!(
        b.store
            .get_key_directory("com-a")
            .await
            .unwrap()
            .unwrap()
            .version,
        1
    );
    // With the directory the chain A -> B with origin C can be checked.
    assert_eq!(
        b.state
            .handle_peer_decision(
                dir.as_ref(),
                "com-a",
                forwarded_by_a(&a, &c, 2, [45, 67, 89, 10])
            )
            .await,
        "applied"
    );
    let active = b.active().await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].origin_master_id, "sub-c");
    // Restart robustness: the directory is reloaded from the database.
    b.state.reload_peers().await.unwrap();
    assert!(b
        .state
        .peers
        .key_directory()
        .resolve(&c.key.key_id())
        .is_some());
    // The community master distributes the same version only once per session.
    assert_eq!(a.state.run_peer_forward().await.unwrap(), 0);
}

fn dir_msg(version: u64, entries: Vec<KeyDirectoryEntry>) -> KeyDirectoryMsg {
    KeyDirectoryMsg {
        issuer_master_id: "com-a".into(),
        version,
        issued_at_ms: now_ms() - 1_000,
        valid_until_ms: now_ms() + 3_600_000,
        entries,
    }
}

fn dir_entry(master: &str, key: &HybridKeyPair, status: KeyStatus) -> KeyDirectoryEntry {
    KeyDirectoryEntry {
        master_id: master.into(),
        operator_id: format!("op-{master}"),
        public_key: key.public_key().to_bytes(),
        status: status.into(),
        valid_from_ms: now_ms() - 10_000,
        valid_until_ms: now_ms() + 3_600_000,
        previous_key_ids: Vec::new(),
    }
}

fn forwarded_by_a(a: &Node, c: &Node, n: u8, ip: [u8; 4]) -> Decision {
    let d = Decision {
        origin: Some(sign_origin(&c.key, &body("sub-c", n, ip, 32)).unwrap()),
        provenance: Vec::new(),
    };
    add_hop(&a.key, "com-a", &d).unwrap()
}

#[tokio::test]
async fn revoked_directory_key_and_rollback_are_rejected() {
    let (a, b, c) = community().await;
    let dir = b.state.peers.key_directory();
    let good = |v: u64, st: KeyStatus| {
        sign_key_directory(&a.key, &dir_msg(v, vec![dir_entry("sub-c", &c.key, st)])).unwrap()
    };
    // Active key: checkable.
    assert_eq!(
        b.state
            .handle_peer_key_directory("com-a", good(10, KeyStatus::Active))
            .await,
        "directory_applied"
    );
    assert_eq!(
        b.state
            .handle_peer_decision(
                dir.as_ref(),
                "com-a",
                forwarded_by_a(&a, &c, 1, [45, 67, 89, 9])
            )
            .await,
        "applied"
    );
    // Rollback (old version) and repetition of the same version are discarded.
    assert_eq!(
        b.state
            .handle_peer_key_directory("com-a", good(9, KeyStatus::Revoked))
            .await,
        "directory_stale"
    );
    assert_eq!(
        b.state
            .handle_peer_key_directory("com-a", good(10, KeyStatus::Revoked))
            .await,
        "directory_stale"
    );
    // Key revoked: decisions of this origin are discarded.
    assert_eq!(
        b.state
            .handle_peer_key_directory("com-a", good(11, KeyStatus::Revoked))
            .await,
        "directory_applied"
    );
    assert_eq!(
        b.state
            .handle_peer_decision(
                dir.as_ref(),
                "com-a",
                forwarded_by_a(&a, &c, 2, [45, 67, 89, 10])
            )
            .await,
        "unknown_origin"
    );
    // Lapsed key (previous_key_ids of another active entry).
    let new_key = HybridKeyPair::generate().unwrap();
    let mut new_entry = dir_entry("sub-c", &new_key, KeyStatus::Active);
    new_entry.previous_key_ids = vec![c.key.key_id().as_bytes().to_vec()];
    let rollover = sign_key_directory(
        &a.key,
        &dir_msg(
            12,
            vec![dir_entry("sub-c", &c.key, KeyStatus::Active), new_entry],
        ),
    )
    .unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", rollover).await,
        "directory_applied"
    );
    assert_eq!(
        b.state
            .handle_peer_decision(
                dir.as_ref(),
                "com-a",
                forwarded_by_a(&a, &c, 3, [45, 67, 89, 11])
            )
            .await,
        "unknown_origin"
    );
    assert!(dir.resolve(&new_key.key_id()).is_some());
}

#[tokio::test]
async fn directory_acceptance_rules() {
    let (a, b, c) = community().await;
    let d = || dir_msg(50, vec![dir_entry("sub-c", &c.key, KeyStatus::Active)]);
    // Wrong issuer key (C signs in the name of A).
    let forged = sign_key_directory(&c.key, &d()).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", forged).await,
        "bad_directory"
    );
    // Issuer does not match the peer ID of the sender.
    let mut other_issuer = d();
    other_issuer.issuer_master_id = "somebody".into();
    let s = sign_key_directory(&a.key, &other_issuer).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "wrong_issuer"
    );
    // Expired.
    let mut expired = d();
    expired.issued_at_ms = now_ms() - 7_200_000;
    expired.valid_until_ms = now_ms() - 3_600_000;
    let s = sign_key_directory(&a.key, &expired).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "directory_expired"
    );
    // Only peers with role upstream_community are accepted: A has C as
    // downstream, a directory of C is ignored.
    let s = sign_key_directory(
        &c.key,
        &KeyDirectoryMsg {
            issuer_master_id: "sub-c".into(),
            ..d()
        },
    )
    .unwrap();
    assert_eq!(
        a.state.handle_peer_key_directory("sub-c", s).await,
        "not_community"
    );
    assert!(a.store.get_key_directory("sub-c").await.unwrap().is_none());
    // None of this enabled a resolution.
    assert!(b
        .state
        .peers
        .key_directory()
        .resolve(&c.key.key_id())
        .is_none());
    // Local pin takes precedence: a directory cannot re-admit a locally disabled
    // or differently pinned master.
    let s = sign_key_directory(&a.key, &d()).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "directory_applied"
    );
    let imposter = HybridKeyPair::generate().unwrap();
    let s = sign_key_directory(
        &a.key,
        &dir_msg(51, vec![dir_entry("com-a", &imposter, KeyStatus::Active)]),
    )
    .unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "directory_applied"
    );
    assert!(b
        .state
        .peers
        .key_directory()
        .resolve(&imposter.key_id())
        .is_none());
}

#[tokio::test]
async fn community_issues_and_reissues_the_directory() {
    let (a, _b, c) = community().await;
    let (v1, signed) = a.state.ensure_key_directory().await.unwrap().unwrap();
    assert_eq!(v1, 1);
    let dir = <KeyDirectoryMsg as prost::Message>::decode(signed.payload.as_slice()).unwrap();
    assert_eq!(dir.issuer_master_id, "com-a");
    let mut ids: Vec<_> = dir.entries.iter().map(|e| e.master_id.as_str()).collect();
    ids.sort_unstable();
    assert_eq!(ids, ["sub-b", "sub-c"]);
    assert!(dir
        .entries
        .iter()
        .all(|e| e.status == i32::from(KeyStatus::Active) && !e.operator_id.is_empty()));
    // Unchanged: same version.
    assert_eq!(a.state.ensure_key_directory().await.unwrap().unwrap().0, 1);
    // Disabled sub-master is recorded as revoked (new version).
    a.state
        .update_peer(
            "sub-c",
            swarmblock_master::peer::PeerUpdate {
                enabled: Some(false),
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let (v2, signed) = a.state.ensure_key_directory().await.unwrap().unwrap();
    assert_eq!(v2, 2);
    let dir = <KeyDirectoryMsg as prost::Message>::decode(signed.payload.as_slice()).unwrap();
    let entry = dir.entries.iter().find(|e| e.master_id == "sub-c").unwrap();
    assert_eq!(entry.status, i32::from(KeyStatus::Revoked));
    assert_eq!(entry.public_key, c.key.public_key().to_bytes());
    // Without `[community] enabled` nothing is issued.
    let (_a2, b2, _c2) = community().await;
    assert!(b2.state.ensure_key_directory().await.unwrap().is_none());
}

// ====================================================== Hardening (review F2-F4)

#[tokio::test]
async fn revocation_before_decision_leaves_a_tombstone() {
    let (a, b, c) = trio(2, default_params).await;
    b.set_peer_policy(1, 0.4).await;
    let dir = b.state.peers.key_directory();
    // Valid origin revocation for a decision B does not yet know.
    let rev = sign_revocation(&a.key, &revocation_of("fed-a", 1, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-a", rev)
            .await,
        "unknown"
    );
    let now = now_ms();
    assert!(b
        .store
        .has_revocation_tombstone("fed-a", &id_for(1), 0, now)
        .await
        .unwrap());
    // Default TTL 48 h: afterwards no longer remembered.
    assert!(!b
        .store
        .has_revocation_tombstone("fed-a", &id_for(1), 0, now + 49 * 3_600_000)
        .await
        .unwrap());
    // Forged revocation (signature C, origin A) creates no tombstone.
    let forged = sign_revocation(&c.key, &revocation_of("fed-a", 2, 0)).unwrap();
    assert_eq!(
        b.state
            .handle_peer_revocation(dir.as_ref(), "fed-c", forged)
            .await,
        "bad_revocation"
    );
    assert!(!b
        .store
        .has_revocation_tombstone("fed-a", &id_for(2), 0, now)
        .await
        .unwrap());
    // The decision then arrives (other path: regular forwarding): rejected.
    local_decision(&a, body("fed-a", 1, [45, 67, 89, 9], 32)).await;
    forward_until(&a, 1).await;
    eventually("revoked", || async { b.results("fed-a", "revoked") == 1 }).await;
    assert!(b.active().await.is_empty());
    // Without tombstone (decision 2) it is adopted normally.
    local_decision(&a, body("fed-a", 2, [45, 67, 89, 10], 32)).await;
    forward_until(&a, 1).await;
    eventually("applied", || async { b.results("fed-a", "applied") == 1 }).await;
}

#[tokio::test]
async fn key_directory_counter_is_bound_to_the_pinned_key() {
    let (a, b, c) = community().await;
    let entry = || vec![dir_entry("sub-c", &c.key, KeyStatus::Active)];
    let s = sign_key_directory(&a.key, &dir_msg(10, entry())).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "directory_applied"
    );
    assert_eq!(
        b.store
            .get_key_directory("com-a")
            .await
            .unwrap()
            .unwrap()
            .issuer_key_id,
        a.key.key_id().as_bytes().to_vec()
    );
    // Remove peer: the rollback counter lapses with it.
    b.state.remove_peer("com-a").await.unwrap();
    assert!(b.store.get_key_directory("com-a").await.unwrap().is_none());
    // New community master with new key starts again at version 1.
    let a2 = Node::start("com-a", 3).await;
    b.import(&a2, sub_params("sub-b", "com-a")).await;
    let s = sign_key_directory(&a2.key, &dir_msg(1, entry())).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "directory_applied"
    );
    // For the same key the rollback protection still applies.
    let s = sign_key_directory(&a2.key, &dir_msg(1, entry())).unwrap();
    assert_eq!(
        b.state.handle_peer_key_directory("com-a", s).await,
        "directory_stale"
    );
}

#[tokio::test]
async fn directory_entries_conflicting_with_local_state_are_ignored() {
    let (a, b, c) = community().await;
    let dir = b.state.peers.key_directory();
    let ghost = HybridKeyPair::generate().unwrap();
    let applied = |v: u64, entries: Vec<KeyDirectoryEntry>| {
        let s = sign_key_directory(&a.key, &dir_msg(v, entries)).unwrap();
        let b = &b;
        async move { b.state.handle_peer_key_directory("com-a", s).await }
    };
    // Normal case: entry is resolved.
    assert_eq!(
        applied(1, vec![dir_entry("sub-c", &c.key, KeyStatus::Active)]).await,
        "directory_applied"
    );
    assert!(dir.resolve(&c.key.key_id()).is_some());
    // Entry with the own master ID is never resolved.
    assert_eq!(
        applied(2, vec![dir_entry("sub-b", &ghost, KeyStatus::Active)]).await,
        "directory_applied"
    );
    assert!(dir.resolve(&ghost.key_id()).is_none());
    assert!(dir.operator_of("sub-b").is_none());
    // Key that is pinned locally under another master_id (A itself).
    assert_eq!(
        applied(3, vec![dir_entry("evil", &a.key, KeyStatus::Active)]).await,
        "directory_applied"
    );
    assert!(dir.operator_of("evil").is_none());
    // Locally removed (revoked) key: never via the directory.
    b.import(&c, import_params(ReceiveMode::Apply, false, &accept("")))
        .await;
    b.state.remove_peer("sub-c").await.unwrap();
    assert_eq!(
        applied(5, vec![dir_entry("sub-c2", &c.key, KeyStatus::Active)]).await,
        "directory_applied"
    );
    assert!(dir.resolve(&c.key.key_id()).is_none());
    assert!(dir.operator_of("sub-c2").is_none());
}

#[tokio::test]
async fn conflicting_directory_entries_across_issuers_are_rejected_with_alarm() {
    let b = Node::start("sub-b", 3).await;
    let a1 = Node::start("com-a", 3).await;
    let a2 = Node::start("com-z", 3).await;
    for x in [&a1, &a2] {
        let mut p = import_params(ReceiveMode::Apply, true, &accept(""));
        p.role = swarmblock_master::store::PeerRole::UpstreamCommunity;
        b.import(x, p).await;
    }
    let dir = b.state.peers.key_directory();
    let shared = HybridKeyPair::generate().unwrap();
    let lone = HybridKeyPair::generate().unwrap();
    let send = |issuer: &Node, entries: Vec<KeyDirectoryEntry>| {
        let m = KeyDirectoryMsg {
            issuer_master_id: issuer.id().into(),
            ..dir_msg(1, entries)
        };
        let s = sign_key_directory(&issuer.key, &m).unwrap();
        let (b, id) = (&b, issuer.id().to_owned());
        async move { b.state.handle_peer_key_directory(&id, s).await }
    };
    // One issuer alone: resolved.
    assert_eq!(
        send(
            &a1,
            vec![
                dir_entry("m1", &shared, KeyStatus::Active),
                dir_entry("m3", &lone, KeyStatus::Active)
            ]
        )
        .await,
        "directory_applied"
    );
    assert_eq!(dir.resolve(&shared.key_id()).unwrap().master_id, "m1");
    // A second issuer maps the same key to another master_id:
    // conflict -> the key is no longer resolved at all, uninvolved ones remain.
    assert_eq!(
        send(&a2, vec![dir_entry("m2", &shared, KeyStatus::Active)]).await,
        "directory_applied"
    );
    assert!(dir.resolve(&shared.key_id()).is_none());
    assert!(dir.operator_of("m1").is_none() && dir.operator_of("m2").is_none());
    assert_eq!(dir.resolve(&lone.key_id()).unwrap().master_id, "m3");
    let alarms = b
        .store
        .list_filtered(
            &swarmblock_master::store::AuditFilter {
                action: Some("peer.directory_conflict".into()),
                ..Default::default()
            },
            10,
            None,
        )
        .await
        .unwrap();
    assert_eq!(alarms.len(), 1);
}

// ------------------------------------------------- Community quorum option

/// Zone policy of `b` with the option `community_counts_as_quorum` set as given
/// (k_peer 2 and T_peer 1.0 by default: a single contribution of weight 0.5 stays pending).
async fn set_community_option(b: &Node, on: bool) {
    let mut p = ZonePolicy::default();
    p.peer.community_counts_as_quorum = on;
    b.state.set_zone_policy("z", p).await.unwrap();
}

/// Parameters of the trio: `fed-b` pins `fed-a` as its `upstream_community` master, all other
/// pairs are ordinary peers. Every pair uses `accept_json` as acceptance policy.
fn community_params(accept_json: String) -> impl Fn(&str, &str) -> ImportParams {
    move |me, other| {
        let mut p = import_params(ReceiveMode::Apply, true, &accept_json);
        if me == "fed-b" && other == "fed-a" {
            p.role = PeerRole::UpstreamCommunity;
        }
        p
    }
}

/// Decision signed by the community master `community` with `source = community` and the
/// given action (its own `k_c`-confirmed block or canary observation), sent without hops.
fn community_decision(community: &Node, n: u8, ip: [u8; 4], action: Action) -> Decision {
    let mut b = body(community.id(), n, ip, 32);
    b.source = DecisionSource::Community.into();
    b.action = action.into();
    Decision {
        origin: Some(sign_origin(&community.key, &b).unwrap()),
        provenance: Vec::new(),
    }
}

fn applied_adoption(audit: &[swarmblock_master::store::AuditEvent]) -> Vec<String> {
    audit
        .iter()
        .filter(|e| e.action == "peer.decision_applied")
        .filter_map(|e| e.details["adoption"].as_str().map(str::to_owned))
        .collect()
}

#[tokio::test]
async fn community_block_stays_pending_without_the_option() {
    let (a, b, _c) = trio(2, community_params(accept(""))).await;
    set_community_option(&b, false).await;
    let dir = dir_of(&b);
    let d = community_decision(&a, 1, [45, 67, 89, 40], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "pending"
    );
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn community_block_is_adopted_alone_with_the_option_and_the_reason_is_audited() {
    // Weight 1.0 reaches the zone's t_peer; a lower weight takes the normal quorum path.
    let (a, b, _c) = trio(2, community_params_scored(accept(""), 1.0)).await;
    set_community_option(&b, true).await;
    let dir = dir_of(&b);
    let d = community_decision(&a, 2, [45, 67, 89, 41], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "applied"
    );
    let active = b.active().await;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].origin_master_id, "fed-a");
    assert_eq!(b.results("fed-a", "applied"), 1);
    let audit = b.store.list(200, None).await.unwrap();
    assert_eq!(
        applied_adoption(&audit),
        vec!["community_counts_as_quorum".to_owned()]
    );
}

#[tokio::test]
async fn only_confirmed_community_blocks_count_alone() {
    let (a, b, c) = trio(2, community_params(accept(""))).await;
    set_community_option(&b, true).await;
    let dir = dir_of(&b);
    // Canary version of the community master: never enforced, never a quorum.
    let canary = community_decision(&a, 3, [45, 67, 89, 42], Action::Observe);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", canary).await,
        "observed"
    );
    // Decision of another master that the community master merely relays.
    let relayed = add_hop(&a.key, "fed-a", &signed_by(&c, 4, [45, 67, 89, 43])).unwrap();
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", relayed).await,
        "pending"
    );
    // Ordinary peer with its own decision.
    let ordinary = signed_by(&c, 5, [45, 67, 89, 44]);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-c", ordinary).await,
        "pending"
    );
    // Ordinary peer claiming the community master as origin without a chain from it.
    let claimed = community_decision(&a, 6, [45, 67, 89, 45], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-c", claimed).await,
        "wrong_sender"
    );
    assert!(b.active().await.is_empty());
}

/// As [`community_params`], with the trust score of `fed-a` (the base weight of its votes;
/// penalties lower the trust, and so the weight).
fn community_params_scored(
    accept_json: String,
    community_score: f64,
) -> impl Fn(&str, &str) -> ImportParams {
    move |me, other| {
        let mut p = import_params(ReceiveMode::Apply, true, &accept_json);
        if me == "fed-b" && other == "fed-a" {
            p.role = PeerRole::UpstreamCommunity;
            p.trust_score = community_score;
        }
        p
    }
}

#[tokio::test]
async fn penalized_community_peer_does_not_count_alone() {
    // Weight 0.5 is below the zone's t_peer (1.0): the normal quorum path applies.
    let (a, b, _c) = trio(2, community_params_scored(accept(""), 0.5)).await;
    set_community_option(&b, true).await;
    let dir = dir_of(&b);
    let d = community_decision(&a, 7, [45, 67, 89, 46], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "pending"
    );
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn community_peer_at_t_peer_counts_alone() {
    let (a, b, _c) = trio(2, community_params_scored(accept(""), 1.0)).await;
    set_community_option(&b, true).await;
    let dir = dir_of(&b);
    let d = community_decision(&a, 8, [45, 67, 89, 47], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "applied"
    );
    assert_eq!(b.active().await.len(), 1);
}

#[tokio::test]
async fn community_block_is_still_filtered_by_the_accept_policy() {
    // Scenario not permitted by the accept policy.
    let (a, b, _c) = trio(
        2,
        community_params(r#"{"scenarios":["http-scan"],"target_zones":["z"]}"#.to_owned()),
    )
    .await;
    set_community_option(&b, true).await;
    let dir = dir_of(&b);
    let d = community_decision(&a, 7, [45, 67, 89, 46], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "scenario"
    );
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn community_block_is_still_filtered_by_min_score() {
    let (a, b, _c) = trio(2, community_params(accept(r#","min_score":5.0"#))).await;
    set_community_option(&b, true).await;
    let dir = dir_of(&b);
    let d = community_decision(&a, 8, [45, 67, 89, 47], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "min_score"
    );
    assert!(b.active().await.is_empty());
}

#[tokio::test]
async fn community_block_is_still_never_blocked_on_allowlisted_targets() {
    let (a, b, _c) = trio(2, community_params(accept(""))).await;
    set_community_option(&b, true).await;
    b.state
        .replace_allowlist(None, vec!["45.67.89.48/32".parse().unwrap()]);
    let dir = dir_of(&b);
    let d = community_decision(&a, 9, [45, 67, 89, 48], Action::Block);
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", d).await,
        "allowlisted"
    );
    assert!(b.active().await.is_empty());
}

#[test]
fn community_quorum_option_defaults_to_off_in_stored_zone_policy() {
    // A stored policy without the key is read with `false`.
    let p: ZonePolicy = serde_json::from_str(r#"{"peer":{"k_peer":2}}"#).unwrap();
    assert!(!p.peer.community_counts_as_quorum);
    let p: ZonePolicy =
        serde_json::from_str(r#"{"peer":{"community_counts_as_quorum":true}}"#).unwrap();
    assert!(p.peer.community_counts_as_quorum);
    assert!(
        serde_json::from_str::<ZonePolicy>(r#"{"peer":{"community_counts_as_quorum":"yes"}}"#)
            .is_err()
    );
}

#[tokio::test]
async fn decision_on_own_address_is_rejected_as_own_address_without_penalty() {
    /// Interface table with one fixed address; no default gateway.
    struct OneAddress(std::net::IpAddr);
    impl swarmblock_master::own_addresses::OwnAddressSource for OneAddress {
        fn interface_addrs(&self) -> std::io::Result<Vec<std::net::IpAddr>> {
            Ok(vec![self.0])
        }
        fn route_table_v4(&self) -> std::io::Result<String> {
            Ok(String::new())
        }
        fn route_table_v6(&self) -> std::io::Result<String> {
            Ok(String::new())
        }
    }

    let (a, b, _c) = trio(2, default_params).await;
    b.state
        .set_own_address_source(Arc::new(OneAddress("45.67.89.79".parse().unwrap())));
    b.state.refresh_own_addresses().await.unwrap();

    let before = b.trust("fed-a").await;
    let dir = PeerTableDirectory::new(b.state.peers.registry.clone());
    let dec = Decision {
        origin: Some(sign_origin(&a.key, &body("fed-a", 1, [45, 67, 89, 79], 32)).unwrap()),
        provenance: Vec::new(),
    };
    assert_eq!(
        b.state.handle_peer_decision(&dir, "fed-a", dec).await,
        "own_address"
    );
    assert!(b.active().await.is_empty());
    assert!(
        (b.trust("fed-a").await - before).abs() < 1e-9,
        "no penalty for own addresses"
    );
}
