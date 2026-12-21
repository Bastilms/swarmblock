//! Integration tests of the community master logic (milestone 7c2, TECH_STACK 5.8):
//! independence quorum `k_c`, allowlist, canary stage, disputes. Real masters
//! (community `com-c`, sub-master `com-s1` ...) with PQ-TLS peer connections. The
//! operators: `com-s1` and `com-s4` share `op-a`, all others have their own.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::{CommunityConfig, MasterConfig, PeerConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::peer::{
    export_peer_offer, serve_peer, spawn_dialers, FederationInbox, ImportParams, PeerBody,
    PeerInbox, PeerUpdate,
};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AuditFilter, AuditLog, ClientKind, ClientStatus, ClientStore, CommunityDecisionRecord,
    CommunityState, CommunityStore, DecisionStore, NewClient, PeerRole, PeerStore, ReceiveMode,
    SqliteStore, TrustLevel, ZoneStore,
};
use swarmblock_proto::v1::{Action, DecisionBody, DecisionSource, IpPrefix};
use tokio::net::TcpListener;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-com-{hex}"));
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
    tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    state: Arc<MasterState<SqliteStore>>,
}

fn now_ms() -> i64 {
    swarmblock_master::util::now_millis()
}

impl Node {
    async fn start(id: &str, tune: impl FnOnce(&mut MasterConfig)) -> Self {
        let tmp = TempDir::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let peer = PeerConfig {
            public_endpoint: Some(format!("127.0.0.1:{}", addr.port())),
            tls_server_name: Some("localhost".into()),
            dial_backoff_min: Duration::from_millis(50),
            dial_backoff_max: Duration::from_millis(200),
            hop_limit: 3,
            ..PeerConfig::default()
        };
        let mut cfg = MasterConfig {
            peer,
            ..MasterConfig::for_tests(id, tmp.0.join("data"))
        };
        tune(&mut cfg);
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
        let policy = serde_json::to_string(&ZonePolicy::default()).unwrap();
        for zone in ["z", "y"] {
            store.create_zone(zone, &policy, now_ms()).await.unwrap();
        }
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
            tmp,
            cfg,
            store,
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

    /// Zone `z` already adopts community decisions with one vote.
    async fn accept_single_community(&self) {
        let mut p = ZonePolicy::default();
        p.peer.k_peer = 1;
        p.peer.t_peer = 0.2;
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

    async fn decisions(&self) -> Vec<CommunityDecisionRecord> {
        self.store.list_community_decisions(100).await.unwrap()
    }

    /// Own observation (local decision in zone `y`) that goes to the community.
    async fn contribute(&self, n: u8, ip: [u8; 4], single_source: bool) {
        self.contribute_full(n, ip, single_source, 3.0, "ssh-bruteforce")
            .await;
    }

    async fn contribute_full(
        &self,
        n: u8,
        ip: [u8; 4],
        single_source: bool,
        score: f32,
        scenario: &str,
    ) {
        let b = DecisionBody {
            decision_id: id_for(n),
            zone_id: "y".into(),
            shareable: true,
            single_source,
            target: Some(IpPrefix {
                addr: ip.to_vec(),
                prefix_len: 32,
            }),
            action: Action::Block.into(),
            source: DecisionSource::Local.into(),
            score,
            confidence: 1.0,
            scenarios: vec![scenario.into()],
            created_at_ms: now_ms(),
            expires_at_ms: now_ms() + 3_600_000,
            origin_master_id: self.id().into(),
            ..DecisionBody::default()
        };
        let saved = self.store.put_decision("y", b).await.unwrap();
        self.state.publish_upsert("y", saved).await;
        let mut total = 0;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        while total < 1 {
            total += self.state.run_peer_forward().await.unwrap();
            assert!(tokio::time::Instant::now() < deadline, "forward timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

fn id_for(n: u8) -> Vec<u8> {
    let mut v = vec![7u8; 16];
    v[15] = n;
    v
}

fn net(ip: [u8; 4]) -> ipnet::IpNet {
    format!("{}.{}.{}.{}/32", ip[0], ip[1], ip[2], ip[3])
        .parse()
        .unwrap()
}

const IP: [u8; 4] = [45, 67, 89, 9];

/// Description of a sub-master.
#[derive(Clone)]
struct Sub {
    id: &'static str,
    operator: Option<&'static str>,
    canary: bool,
    trust: f64,
}

fn sub(id: &'static str, operator: Option<&'static str>) -> Sub {
    Sub {
        id,
        operator,
        canary: false,
        trust: 0.5,
    }
}

struct World {
    c: Node,
    subs: Vec<Node>,
}

impl World {
    fn s(&self, id: &str) -> &Node {
        self.subs.iter().find(|n| n.id() == id).unwrap()
    }

    /// Number of contributions that completed a quorum (the order of
    /// arrival via the streams is not fixed).
    fn quorums(&self) -> u64 {
        self.subs
            .iter()
            .map(|n| self.c.results(n.id(), "applied"))
            .sum()
    }

    /// Pumps the reconciliation of the community master until `f` holds.
    async fn wait<F, Fut>(&self, what: &str, f: F)
    where
        F: Fn() -> Fut,
        Fut: Future<Output = bool>,
    {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
        loop {
            self.c.state.run_peer_forward().await.unwrap();
            if f().await {
                return;
            }
            if tokio::time::Instant::now() >= deadline {
                let stats: Vec<_> = self
                    .subs
                    .iter()
                    .map(|n| {
                        (
                            n.id().to_owned(),
                            self.c.state.peers.stats(n.id()).decisions,
                        )
                    })
                    .collect();
                panic!("timed out waiting for: {what}; community results: {stats:?}");
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Waits `ms`, during which the reconciliation of the community master continues.
    async fn pump_for(&self, ms: u64) {
        let end = tokio::time::Instant::now() + Duration::from_millis(ms);
        while tokio::time::Instant::now() < end {
            self.c.state.run_peer_forward().await.unwrap();
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

fn accept_json() -> String {
    r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["z"]}"#.into()
}

/// Community `com-c` with the sub-masters `specs`; each sub-master knows only the community.
async fn world(
    specs: &[Sub],
    tune_c: impl FnOnce(&mut CommunityConfig),
    tune_sub: impl Fn(&str, &mut MasterConfig),
) -> World {
    let c = Node::start("com-c", |cfg| {
        cfg.community.enabled = true;
        // Only tests shorten the minimum observation time.
        cfg.community.canary_period_min = Duration::from_secs(1);
        tune_c(&mut cfg.community);
    })
    .await;
    let mut subs = Vec::new();
    for s in specs {
        let n = Node::start(s.id, |cfg| tune_sub(s.id, cfg)).await;
        c.import(
            &n,
            ImportParams {
                role: PeerRole::DownstreamSubmaster,
                trust_level: TrustLevel::Trusted,
                trust_score: s.trust,
                send_enabled: true,
                receive_mode: ReceiveMode::Apply,
                operator_id: s.operator.map(str::to_owned),
                canary: s.canary,
                accept_policy_json: accept_json(),
                ..ImportParams::default()
            },
        )
        .await;
        n.import(
            &c,
            ImportParams {
                role: PeerRole::UpstreamCommunity,
                trust_level: TrustLevel::Trusted,
                trust_score: 0.5,
                send_enabled: true,
                receive_mode: ReceiveMode::Apply,
                accept_policy_json: accept_json(),
                ..ImportParams::default()
            },
        )
        .await;
        n.accept_single_community().await;
        subs.push(n);
    }
    let w = World { c, subs };
    let ids: Vec<String> = specs.iter().map(|s| s.id.to_owned()).collect();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    loop {
        let all = ids.iter().all(|id| {
            w.c.state.peers.is_connected(id) && w.s(id).state.peers.is_connected("com-c")
        });
        if all {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "peers did not connect"
        );
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    w
}

fn plain(_: &mut CommunityConfig) {}
fn plain_sub(_: &str, _: &mut MasterConfig) {}

fn three() -> Vec<Sub> {
    vec![
        sub("com-s1", Some("op-a")),
        sub("com-s2", Some("op-b")),
        sub("com-s3", Some("op-c")),
    ]
}

async fn only_decision(c: &Node) -> CommunityDecisionRecord {
    let mut all = c.decisions().await;
    assert_eq!(all.len(), 1, "expected exactly one community decision");
    all.remove(0)
}

// ------------------------------------------------------------------ Quorum

#[tokio::test]
async fn k_c_needs_three_independent_operators_and_duplicates_count_once() {
    let mut specs = three();
    specs.push(sub("com-s4", Some("op-a")));
    let w = world(&specs, plain, plain_sub).await;
    // Three contributions, but only two operators (s1 and s4 share `op-a`).
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s4").contribute(2, IP, false).await;
    w.s("com-s2").contribute(3, IP, false).await;
    w.wait("three pending", || async {
        w.c.results("com-s1", "pending")
            + w.c.results("com-s4", "pending")
            + w.c.results("com-s2", "pending")
            == 3
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    let status = w.c.state.community_status(10).await.unwrap();
    assert_eq!(status.candidates.len(), 1);
    assert_eq!(status.candidates[0].voters, 2);
    // The third independent operator completes the quorum.
    w.s("com-s3").contribute(4, IP, false).await;
    w.wait("quorum", || async { w.quorums() == 1 }).await;
    let d = only_decision(&w.c).await;
    assert_eq!(d.state, CommunityState::Canary);
    assert_eq!(d.target, "45.67.89.9/32");
    assert_eq!(d.contributors, vec!["op-a", "op-b", "op-c"]);
    assert!(d.confidence > 0.5 && d.confidence <= 1.0);
    // The candidate collection of the target is empty after the quorum.
    assert!(w
        .c
        .state
        .community_status(10)
        .await
        .unwrap()
        .candidates
        .is_empty());
}

#[tokio::test]
async fn contributions_without_operator_id_and_single_source_never_count() {
    let mut specs = three();
    specs.push(sub("com-s5", None));
    let w = world(&specs, plain, plain_sub).await;
    // Without operator_id the contribution never counts: s5 does not replace a third operator.
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.s("com-s5").contribute(3, IP, false).await;
    w.wait("no_operator", || async {
        w.c.results("com-s5", "no_operator") == 1
            && w.c.results("com-s1", "pending") == 1
            && w.c.results("com-s2", "pending") == 1
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    // single_source: three contributions, but only two without single_source (< k_c).
    let ip2 = [45, 67, 89, 10];
    w.s("com-s1").contribute(4, ip2, false).await;
    w.s("com-s2").contribute(5, ip2, false).await;
    w.s("com-s3").contribute(6, ip2, true).await;
    w.wait("single source pending", || async {
        w.c.results("com-s1", "pending") == 2
            && w.c.results("com-s2", "pending") == 2
            && w.c.results("com-s3", "pending") == 1
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    // Even many single sources alone never form a quorum.
    let ip3 = [45, 67, 89, 11];
    for (n, id) in [(7u8, "com-s1"), (8, "com-s2"), (9, "com-s3")] {
        w.s(id).contribute(n, ip3, true).await;
    }
    w.wait("only single sources", || async {
        w.c.results("com-s3", "pending") == 2
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
}

#[tokio::test]
async fn a_single_vote_cannot_form_a_quorum_alone() {
    // k_c = 2: without the weight cap, s1 (trust 5.0) with s2 alone would have sufficed.
    let specs = vec![
        Sub {
            trust: 5.0,
            ..sub("com-s1", Some("op-a"))
        },
        Sub {
            trust: 0.1,
            ..sub("com-s2", Some("op-b"))
        },
        sub("com-s3", Some("op-c")),
    ];
    let w = world(
        &specs,
        |c| {
            c.k_c = 2;
            c.k_dispute = 2;
        },
        plain_sub,
    )
    .await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("capped pending", || async {
        w.c.results("com-s1", "pending") == 1 && w.c.results("com-s2", "pending") == 1
    })
    .await;
    // 0.6 (capped) + 0.1 < t_c = 1.0.
    assert!(w.c.decisions().await.is_empty());
    let status = w.c.state.community_status(10).await.unwrap();
    assert!((status.candidates[0].weight - 0.7).abs() < 1e-9);
    // Another independent operator with normal trust reaches the threshold.
    w.s("com-s3").contribute(3, IP, false).await;
    w.wait("quorum", || async { w.quorums() == 1 }).await;
    assert_eq!(w.c.decisions().await.len(), 1);
}

#[tokio::test]
async fn allowlisted_ips_are_never_collected_or_distributed() {
    let dir = TempDir::new();
    let file = dir.0.join("allow.txt");
    std::fs::write(&file, "# CDN\n45.67.89.0/24   # Beispiel\n\n").unwrap();
    let w = world(
        &three(),
        |c| c.allowlist_file = Some(file.clone()),
        plain_sub,
    )
    .await;
    for (n, id) in [(1u8, "com-s1"), (2, "com-s2"), (3, "com-s3")] {
        w.s(id).contribute(n, IP, false).await;
    }
    w.wait("allowlisted", || async {
        w.c.results("com-s1", "allowlisted")
            + w.c.results("com-s2", "allowlisted")
            + w.c.results("com-s3", "allowlisted")
            == 3
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    assert!(w
        .c
        .state
        .community_status(10)
        .await
        .unwrap()
        .candidates
        .is_empty());
    // The same operators produce a decision for an unprotected address.
    for (n, id) in [(4u8, "com-s1"), (5, "com-s2"), (6, "com-s3")] {
        w.s(id).contribute(n, [45, 67, 90, 9], false).await;
    }
    w.wait("control decision", || async { w.quorums() == 1 })
        .await;
    assert_eq!(only_decision(&w.c).await.target, "45.67.90.9/32");
    // The built-in protection list (private networks) applies as well.
    w.s("com-s1").contribute(7, [10, 1, 2, 3], false).await;
    w.wait("builtin", || async {
        w.c.results("com-s1", "allowlisted") == 2
    })
    .await;
    assert_eq!(w.c.decisions().await.len(), 1);
}

#[tokio::test]
async fn community_decision_on_own_active_client_ip_is_not_applied() {
    let w = world(&three(), plain, plain_sub).await;
    // Active own client of the community master (zone "z") with address IP.
    let now = now_ms();
    w.c.store
        .add_client(&NewClient {
            zone_id: "z".into(),
            client_id: "own-client".into(),
            kind: ClientKind::Client,
            hybrid_public_key: HybridKeyPair::generate().unwrap().public_key().to_bytes(),
            cert_serial: None,
            enrolled_at: now,
        })
        .await
        .unwrap();
    w.c.store
        .set_client_status("z", "own-client", ClientStatus::Active)
        .await
        .unwrap();
    w.c.store
        .set_client_last_addr("z", "own-client", &std::net::Ipv4Addr::from(IP).to_string())
        .await
        .unwrap();
    w.c.state.restore_runtime().await.unwrap();
    for (n, id) in [(1u8, "com-s1"), (2, "com-s2"), (3, "com-s3")] {
        w.s(id).contribute(n, IP, false).await;
    }
    w.wait("own client", || async {
        w.c.results("com-s1", "own_client")
            + w.c.results("com-s2", "own_client")
            + w.c.results("com-s3", "own_client")
            == 3
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    assert!(w
        .c
        .state
        .community_status(10)
        .await
        .unwrap()
        .candidates
        .is_empty());
}

// ------------------------------------------------------------------ Canary

#[tokio::test]
async fn canary_peers_get_observe_first_then_block_goes_to_everyone() {
    let mut specs = three();
    specs[0].canary = true;
    let w = world(
        &specs,
        |c| c.canary_period = Duration::from_secs(2),
        plain_sub,
    )
    .await;
    // Another peer `com-x` hangs only on s1 (standard forwarding).
    let x = Node::start("com-x", |_| {}).await;
    x.accept_single_community().await;
    let relay = |role| ImportParams {
        role,
        trust_level: TrustLevel::Trusted,
        trust_score: 0.5,
        send_enabled: true,
        receive_mode: ReceiveMode::Apply,
        accept_policy_json: accept_json(),
        ..ImportParams::default()
    };
    w.s("com-s1").import(&x, relay(PeerRole::Peer)).await;
    x.import(w.s("com-s1"), relay(PeerRole::Peer)).await;

    for (n, id) in [(1u8, "com-s1"), (2, "com-s2"), (3, "com-s3")] {
        w.s(id).contribute(n, IP, false).await;
    }
    // Canary stage: only s1 receives the decision, namely as observe.
    w.wait("s1 observed", || async {
        w.s("com-s1").results("com-c", "observed") == 1
    })
    .await;
    let d = only_decision(&w.c).await;
    assert_eq!(d.state, CommunityState::Canary);
    for id in ["com-s2", "com-s3"] {
        assert_eq!(w.s(id).results("com-c", "observed"), 0, "{id}");
        assert_eq!(w.s(id).results("com-c", "applied"), 0, "{id}");
    }
    // observe is never enforced, even with receive_mode = apply.
    let s1 = w.s("com-s1");
    assert!(s1.active().await.is_empty());
    let observed = s1.state.observed_decisions("z").await.unwrap();
    assert_eq!(observed.len(), 1);
    assert_eq!(observed[0].1.action, i32::from(Action::Observe));
    assert_eq!(observed[0].1.source, i32::from(DecisionSource::Community));
    assert!(!observed[0].0.enforced);
    // Never passed on: even an observe entry does not reach `com-x`.
    s1.state.run_peer_forward().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(x
        .active()
        .await
        .iter()
        .all(|b| b.origin_master_id != "com-c"));
    assert_eq!(x.state.observed_decisions("z").await.unwrap().len(), 0);

    // After the observation period block goes to all.
    w.wait("block everywhere", || async {
        w.s("com-s1").results("com-c", "applied") == 1
            && w.s("com-s2").results("com-c", "applied") == 1
            && w.s("com-s3").results("com-c", "applied") == 1
    })
    .await;
    assert_eq!(only_decision(&w.c).await.state, CommunityState::Distributed);
    for id in ["com-s1", "com-s2", "com-s3"] {
        let active = w.s(id).active().await;
        assert_eq!(active.len(), 1, "{id}");
        assert_eq!(active[0].origin_master_id, "com-c");
        assert_eq!(active[0].source, i32::from(DecisionSource::Peer));
    }

    // Distribution rule: community decisions are not forwarded as long as
    // `only_local` applies ...
    s1.state.run_peer_forward().await.unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(x
        .active()
        .await
        .iter()
        .all(|b| b.origin_master_id != "com-c"));
    // ... and even with `only_local = false` a peer without community pin
    // does not accept `source = community`.
    s1.state
        .update_peer(
            "com-x",
            PeerUpdate {
                forward_policy_json: Some(r#"{"only_local":false}"#.into()),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
    // The forwarded body is checked against the origin rules (not a pinned community master):
    // x does not know the origin's key, so the failed check is `unknown_origin` and is not counted.
    while x.results("com-s1", "unknown_origin") == 0 {
        s1.state.run_peer_forward().await.unwrap();
        assert!(tokio::time::Instant::now() < deadline, "no forward seen");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(x
        .active()
        .await
        .iter()
        .all(|b| b.origin_master_id != "com-c"));
    drop(x.tmp);
}

// ---------------------------------------------------------------- Disputes

fn all_canary() -> Vec<Sub> {
    let mut specs = three();
    for s in &mut specs {
        s.canary = true;
    }
    specs
}

/// Waits until all three sub-masters have received the canary version.
async fn wait_all_observed(w: &World) {
    w.wait("all observed", || async {
        ["com-s1", "com-s2", "com-s3"]
            .iter()
            .all(|id| w.s(id).results("com-c", "observed") == 1)
    })
    .await;
}

/// Waits until `world` has a community decision; returns it.
async fn await_decision(w: &World) -> CommunityDecisionRecord {
    for (n, id) in [(1u8, "com-s1"), (2, "com-s2"), (3, "com-s3")] {
        w.s(id).contribute(n, IP, false).await;
    }
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    only_decision(&w.c).await
}

async fn dispute(w: &World, from: &str, d: &CommunityDecisionRecord, wire: &[u8]) {
    let _ = d;
    w.s(from)
        .state
        .send_dispute("com-c", net(IP), wire.to_vec(), "legit traffic")
        .await
        .unwrap();
}

#[tokio::test]
async fn single_dispute_pauses_and_dispute_quorum_withdraws() {
    let specs = all_canary();
    let w = world(
        &specs,
        |c| {
            c.canary_period = Duration::from_secs(2);
            c.dispute_pause = Duration::from_secs(120);
            c.penalize_contributors_on_withdraw = false;
        },
        plain_sub,
    )
    .await;
    let d = await_decision(&w).await;
    wait_all_observed(&w).await;
    // A single dispute marks and pauses.
    dispute(&w, "com-s2", &d, &d.observe_id).await;
    w.wait("paused", || async { w.c.results("com-s2", "paused") == 1 })
        .await;
    let rec = only_decision(&w.c).await;
    assert!(rec.disputed_at.is_some());
    assert!(rec.paused_until > now_ms() + 60_000);
    // The observation period elapses, yet no promotion and no block.
    w.pump_for(3_000).await;
    let rec = only_decision(&w.c).await;
    assert_eq!(rec.state, CommunityState::Canary);
    assert_eq!(w.s("com-s3").results("com-c", "applied"), 0);
    assert!(w.s("com-s1").active().await.is_empty());
    // Two operators do not yet form a dispute quorum (`k_dispute` = `k_c` = 3).
    dispute(&w, "com-s3", &d, &d.observe_id).await;
    w.wait("second dispute", || async {
        w.c.results("com-s3", "paused") == 1
    })
    .await;
    assert_eq!(only_decision(&w.c).await.state, CommunityState::Canary);
    // The third independent operator forms the dispute quorum: withdrawal.
    dispute(&w, "com-s1", &d, &d.observe_id).await;
    w.wait("withdrawn", || async {
        w.c.results("com-s1", "withdrawn") == 1
    })
    .await;
    let rec = only_decision(&w.c).await;
    assert_eq!(rec.state, CommunityState::Withdrawn);
    assert_eq!(rec.withdrawn_reason.as_deref(), Some("dispute_quorum"));
    // Eligible disputes do not increase trust automatically.
    assert!((w.c.trust("com-s2").await - 0.5).abs() < 1e-9);
    assert!((w.c.trust("com-s3").await - 0.5).abs() < 1e-9);
    // After the withdrawal nothing is promoted or distributed any more.
    w.pump_for(1_000).await;
    assert!(w.s("com-s2").active().await.is_empty());
    assert_eq!(w.s("com-s2").results("com-c", "applied"), 0);
}

#[tokio::test]
async fn dispute_quorum_revokes_the_observe_entry_of_canary_peers() {
    let specs = all_canary();
    let w = world(
        &specs,
        |c| c.canary_period = Duration::from_secs(60),
        plain_sub,
    )
    .await;
    let d = await_decision(&w).await;
    wait_all_observed(&w).await;
    assert_eq!(
        w.s("com-s1")
            .state
            .observed_decisions("z")
            .await
            .unwrap()
            .len(),
        1
    );
    for id in ["com-s1", "com-s2", "com-s3"] {
        dispute(&w, id, &d, &d.observe_id).await;
    }
    w.wait("withdrawn", || async {
        only_decision(&w.c).await.state == CommunityState::Withdrawn
    })
    .await;
    // The revocation reaches the canary peer; the observe entry disappears.
    w.wait("revocation arrives", || async {
        w.s("com-s1").results("com-c", "revoked") == 1
    })
    .await;
    assert!(w
        .s("com-s1")
        .state
        .observed_decisions("z")
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn dispute_quorum_removes_a_distributed_decision_from_all_sub_masters() {
    let w = world(
        &three(),
        |c| {
            c.canary_period = Duration::from_secs(1);
            c.canary_required = false;
        },
        plain_sub,
    )
    .await;
    let d = await_decision(&w).await;
    w.wait("distributed", || async {
        w.s("com-s1").active().await.len() == 1
            && w.s("com-s2").active().await.len() == 1
            && w.s("com-s3").active().await.len() == 1
    })
    .await;
    for id in ["com-s1", "com-s2", "com-s3"] {
        dispute(&w, id, &d, &d.block_id).await;
    }
    w.wait("withdrawn", || async {
        only_decision(&w.c).await.state == CommunityState::Withdrawn
    })
    .await;
    w.wait("removed on all", || async {
        w.s("com-s1").active().await.is_empty()
            && w.s("com-s2").active().await.is_empty()
            && w.s("com-s3").active().await.is_empty()
    })
    .await;
}

#[tokio::test]
async fn disputes_are_rate_limited_per_operator_but_duplicates_do_not_count() {
    let mut specs = three();
    specs[0].canary = true;
    let w = world(
        &specs,
        |c| {
            c.dispute_max_per_hour = 2;
            c.dispute_pause = Duration::from_secs(120);
        },
        plain_sub,
    )
    .await;
    let d1 = await_decision(&w).await;
    w.wait("s1 observed", || async {
        w.s("com-s1").results("com-c", "observed") == 1
    })
    .await;
    // Three repetitions of the same decision: only the first attempt counts.
    for _ in 0..4 {
        dispute(&w, "com-s1", &d1, &d1.observe_id).await;
    }
    w.wait("duplicates", || async {
        w.c.results("com-s1", "paused") == 1 && w.c.results("com-s1", "duplicate") == 3
    })
    .await;
    // A second attempt (other, unknown decision) counts, the third is limited.
    for _ in 0..2 {
        w.s("com-s1")
            .state
            .send_dispute("com-c", net(IP), vec![9u8; 16], "x")
            .await
            .unwrap();
    }
    w.wait("rate limited", || async {
        w.c.results("com-s1", "unknown_decision") == 1
            && w.c.results("com-s1", "dispute_rate_limited") == 1
    })
    .await;
    assert_eq!(only_decision(&w.c).await.state, CommunityState::Canary);
}

#[tokio::test]
async fn false_dispute_lowers_trust_once_independent_reports_confirm() {
    let mut specs = vec![
        sub("com-s1", Some("op-a")),
        sub("com-s2", Some("op-b")),
        sub("com-s3", Some("op-c")),
        sub("com-s4", Some("op-d")),
        sub("com-s5", Some("op-e")),
    ];
    specs[2].canary = true;
    let w = world(
        &specs,
        |c| {
            c.k_c = 2;
            c.k_dispute = 2;
            c.t_c = 0.8;
            c.dispute_pause = Duration::from_secs(120);
        },
        plain_sub,
    )
    .await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    let d = only_decision(&w.c).await;
    w.wait("s3 observed", || async {
        w.s("com-s3").results("com-c", "observed") == 1
    })
    .await;
    // A dispute from s3, after which two more operators confirm the report.
    dispute(&w, "com-s3", &d, &d.observe_id).await;
    w.wait("paused", || async { w.c.results("com-s3", "paused") == 1 })
        .await;
    assert!((w.c.trust("com-s3").await - 0.5).abs() < 1e-9);
    w.s("com-s4").contribute(3, IP, false).await;
    w.wait("first confirmation", || async {
        w.c.results("com-s4", "covered") == 1
    })
    .await;
    assert!(only_decision(&w.c).await.confirmed_at.is_none());
    assert!((w.c.trust("com-s3").await - 0.5).abs() < 1e-9);
    w.s("com-s5").contribute(4, IP, false).await;
    w.wait("second confirmation", || async {
        only_decision(&w.c).await.confirmed_at.is_some()
    })
    .await;
    // The false dispute lowers the trust exactly once; confirmers remain untouched.
    assert!((w.c.trust("com-s3").await - 0.4).abs() < 1e-9);
    assert!((w.c.trust("com-s4").await - 0.5).abs() < 1e-9);
    assert!((w.c.trust("com-s1").await - 0.5).abs() < 1e-9);
    // Contributions of the origin operators do not count as late confirmation.
    let status = w.c.state.community_status(10).await.unwrap();
    assert_eq!(status.decisions[0].confirmations, 2);
    assert_eq!(status.decisions[0].disputes.len(), 1);
    assert!(status.decisions[0].disputes[0].penalized);
}

#[tokio::test]
async fn sub_master_disputes_automatically_on_local_allowlist_hit() {
    let mut specs = three();
    specs[0].canary = true;
    let w = world(
        &specs,
        |c| {
            c.canary_period = Duration::from_secs(3);
            c.dispute_pause = Duration::from_secs(120);
        },
        |id, cfg| {
            if id == "com-s1" {
                cfg.allowlist.global = vec!["45.67.89.0/24".into()];
            }
        },
    )
    .await;
    let _ = await_decision(&w).await;
    // s1 (canary) has the address on its own allowlist: automatic dispute without
    // any action. It is only a hint: no pause, no quorum.
    w.wait("auto dispute", || async {
        w.c.results("com-s1", "hint") == 1
    })
    .await;
    // The counter rises only after the evaluation; the dispute goes out already during it.
    w.wait("allowlisted counted", || async {
        w.s("com-s1").results("com-c", "allowlisted") == 1
    })
    .await;
    assert!(w.s("com-s1").active().await.is_empty());
    let rec = only_decision(&w.c).await;
    assert!(rec.disputed_at.is_none());
    assert_eq!(rec.paused_until, 0);
    let status = w.c.state.community_status(10).await.unwrap();
    assert_eq!(status.decisions[0].disputes.len(), 1);
    assert!(status.decisions[0].disputes[0].automatic);
    assert!(!status.decisions[0].disputes[0].penalized);
}

// ------------------------------------------------- Limits, Allowlist, Quorum

async fn audit_count(n: &Node, action: &str) -> usize {
    n.store
        .list_filtered(
            &AuditFilter {
                action: Some(action.to_owned()),
                ..AuditFilter::default()
            },
            100,
            None,
        )
        .await
        .unwrap()
        .len()
}

/// The first target forms a decision; a further contribution for a second target
/// fails on the limit.
async fn limit_case(tune: impl FnOnce(&mut CommunityConfig)) {
    let w = world(&three(), tune, plain_sub).await;
    for (n, id) in [(1u8, "com-s1"), (2, "com-s2"), (3, "com-s3")] {
        w.s(id).contribute(n, IP, false).await;
    }
    w.wait("first decision", || async { w.quorums() == 1 })
        .await;
    w.s("com-s2").contribute(4, [45, 67, 90, 9], false).await;
    w.wait("limit", || async {
        w.c.results("com-s2", "community_limit") == 1
    })
    .await;
    assert_eq!(w.c.decisions().await.len(), 1);
    assert!(w
        .c
        .state
        .community_status(10)
        .await
        .unwrap()
        .candidates
        .is_empty());
    assert!(audit_count(&w.c, "peer.community_limit_exceeded").await >= 1);
}

#[tokio::test]
async fn community_entry_is_limited_overall_by_addresses_and_per_operator() {
    limit_case(|c| c.max_new_per_hour = 1).await;
    limit_case(|c| c.max_covered_addresses = 1).await;
    limit_case(|c| c.max_new_per_operator_per_hour = 1).await;
}

#[tokio::test]
async fn api_global_allowlist_and_reloaded_file_protect_targets() {
    let dir = TempDir::new();
    let file = dir.0.join("allow.txt");
    std::fs::write(&file, "# nothing relevant yet\n10.9.9.0/24\n").unwrap();
    let w = world(
        &three(),
        |c| c.allowlist_file = Some(file.clone()),
        plain_sub,
    )
    .await;
    let round = |first: u8, ip: [u8; 4]| {
        let w = &w;
        async move {
            for (i, id) in ["com-s1", "com-s2", "com-s3"].iter().enumerate() {
                w.s(id)
                    .contribute(first + u8::try_from(i).unwrap(), ip, false)
                    .await;
            }
        }
    };
    // The API-maintained global allowlist of the master applies to the community as well.
    w.c.state
        .replace_allowlist(None, vec!["45.67.89.0/24".parse().unwrap()]);
    round(1, IP).await;
    w.wait("global allowlist", || async {
        ["com-s1", "com-s2", "com-s3"]
            .iter()
            .all(|id| w.c.results(id, "allowlisted") == 1)
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    w.c.state.replace_allowlist(None, Vec::new());
    // The file is re-read.
    std::fs::write(&file, "45.67.90.0/24\n").unwrap();
    assert!(w.c.state.reload_community_allowlist().await.unwrap() > 1);
    round(4, [45, 67, 90, 9]).await;
    w.wait("reloaded file", || async {
        ["com-s1", "com-s2", "com-s3"]
            .iter()
            .all(|id| w.c.results(id, "allowlisted") == 2)
    })
    .await;
    // An error when reloading keeps the old state and raises an alarm.
    std::fs::remove_file(&file).unwrap();
    assert!(w.c.state.reload_community_allowlist().await.is_err());
    w.s("com-s1").contribute(7, [45, 67, 90, 10], false).await;
    w.wait("old state kept", || async {
        w.c.results("com-s1", "allowlisted") == 3
    })
    .await;
    assert_eq!(
        audit_count(&w.c, "peer.community_allowlist_reload_failed").await,
        1
    );
    assert!(w.c.decisions().await.is_empty());
}

#[tokio::test]
async fn only_apply_sub_masters_count_and_losing_a_voter_withdraws_the_decision() {
    let mut specs = three();
    specs.push(sub("com-s4", Some("op-d")));
    let w = world(&specs, plain, plain_sub).await;
    let set = |id: &'static str, upd: PeerUpdate| {
        let w = &w;
        async move { w.c.state.update_peer(id, upd).await.unwrap() }
    };
    // receive_mode = observe: the contribution does not count toward the quorum.
    set(
        "com-s3",
        PeerUpdate {
            receive_mode: Some(ReceiveMode::Observe),
            ..PeerUpdate::default()
        },
    )
    .await;
    for (n, id) in [(1u8, "com-s1"), (2, "com-s2"), (3, "com-s3")] {
        w.s(id).contribute(n, IP, false).await;
    }
    w.wait("observe sender rejected", || async {
        w.c.results("com-s3", "receive_mode_observe") == 1
            && w.c.results("com-s1", "pending") == 1
            && w.c.results("com-s2", "pending") == 1
    })
    .await;
    assert!(w.c.decisions().await.is_empty());
    set(
        "com-s3",
        PeerUpdate {
            receive_mode: Some(ReceiveMode::Apply),
            ..PeerUpdate::default()
        },
    )
    .await;
    w.s("com-s3").contribute(4, IP, false).await;
    w.wait("quorum", || async { w.quorums() == 1 }).await;
    assert_eq!(only_decision(&w.c).await.state, CommunityState::Canary);
    // A sub-master without vote drops out: the decision remains.
    set(
        "com-s4",
        PeerUpdate {
            enabled: Some(false),
            ..PeerUpdate::default()
        },
    )
    .await;
    w.pump_for(300).await;
    assert_eq!(only_decision(&w.c).await.state, CommunityState::Canary);
    // A contributor drops out (emergency stop): the quorum is no longer met.
    set(
        "com-s3",
        PeerUpdate {
            enabled: Some(false),
            ..PeerUpdate::default()
        },
    )
    .await;
    let rec = only_decision(&w.c).await;
    assert_eq!(rec.state, CommunityState::Withdrawn);
    assert_eq!(rec.withdrawn_reason.as_deref(), Some("submaster_removed"));
}

#[tokio::test]
async fn disputes_need_delivery_and_trust_and_the_pause_is_capped() {
    let mut specs = three();
    specs[0].canary = true;
    specs[1].canary = true;
    let w = world(
        &specs,
        |c| {
            c.dispute_pause = Duration::from_secs(3600);
            c.dispute_pause_max = Duration::from_secs(3600);
        },
        plain_sub,
    )
    .await;
    let d = await_decision(&w).await;
    w.wait("canaries observed", || async {
        w.s("com-s1").results("com-c", "observed") == 1
            && w.s("com-s2").results("com-c", "observed") == 1
    })
    .await;
    // s3 never received the decision.
    dispute(&w, "com-s3", &d, &d.observe_id).await;
    w.wait("not delivered", || async {
        w.c.results("com-s3", "not_delivered") == 1
    })
    .await;
    assert!(only_decision(&w.c).await.disputed_at.is_none());
    // Too little trust: no dispute.
    let set_trust = |t: f64| {
        let w = &w;
        async move {
            w.c.state
                .update_peer(
                    "com-s1",
                    PeerUpdate {
                        trust_score: Some(t),
                        ..PeerUpdate::default()
                    },
                )
                .await
                .unwrap();
        }
    };
    set_trust(0.1).await;
    dispute(&w, "com-s1", &d, &d.observe_id).await;
    w.wait("low trust", || async {
        w.c.results("com-s1", "dispute_low_trust") == 1
    })
    .await;
    assert!(only_decision(&w.c).await.disputed_at.is_none());
    set_trust(0.5).await;
    dispute(&w, "com-s1", &d, &d.observe_id).await;
    w.wait("first pause", || async {
        w.c.results("com-s1", "paused") == 1
    })
    .await;
    let first = only_decision(&w.c).await.paused_until;
    tokio::time::sleep(Duration::from_millis(100)).await;
    // A further dispute does not extend the pause beyond `dispute_pause_max`.
    dispute(&w, "com-s2", &d, &d.observe_id).await;
    w.wait("second dispute", || async {
        w.c.results("com-s2", "paused") == 1
    })
    .await;
    assert_eq!(only_decision(&w.c).await.paused_until, first);
}

#[tokio::test]
async fn automatic_dispute_is_sent_once_per_decision_not_per_zone() {
    let mut specs = three();
    specs[0].canary = true;
    let w = world(
        &specs,
        |c| c.dispute_pause = Duration::from_secs(120),
        |id, cfg| {
            if id == "com-s1" {
                cfg.allowlist.global = vec!["45.67.89.0/24".into()];
            }
        },
    )
    .await;
    w.s("com-s1")
        .state
        .update_peer(
            "com-c",
            PeerUpdate {
                accept_policy_json: Some(
                    r#"{"scenarios":["ssh-bruteforce"],"target_zones":["z","y"]}"#.into(),
                ),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    let _ = await_decision(&w).await;
    w.wait("auto dispute", || async {
        w.c.results("com-s1", "hint") == 1
    })
    .await;
    w.pump_for(1_000).await;
    assert_eq!(w.c.results("com-s1", "hint"), 1);
    assert_eq!(w.c.results("com-s1", "duplicate"), 0);
}

/// Second target (other address of the /24 of `IP`), for a second community decision.
const IP_SECOND: [u8; 4] = [45, 67, 89, 20];

/// Waits until the community master has `count` decisions; returns them.
async fn await_decisions(w: &World, count: usize) -> Vec<CommunityDecisionRecord> {
    w.wait("decisions", || async {
        w.c.decisions().await.len() == count
    })
    .await;
    w.c.decisions().await
}

#[tokio::test]
async fn exhausted_hint_budget_leaves_manual_disputes_accepted() {
    // Limit 1 per hour: the sub-master's second automatic hint is limited. A manual dispute
    // of the same operator is still accepted (separate budget).
    let mut specs = three();
    specs[0].canary = true;
    let w = world(
        &specs,
        |c| {
            c.dispute_max_per_hour = 1;
            c.dispute_pause = Duration::from_secs(120);
        },
        |id, cfg| {
            if id == "com-s1" {
                cfg.allowlist.global = vec!["45.67.89.0/24".into()];
            }
        },
    )
    .await;
    let first = await_decision(&w).await;
    for (n, id) in [(4u8, "com-s1"), (5, "com-s2"), (6, "com-s3")] {
        w.s(id).contribute(n, IP_SECOND, false).await;
    }
    await_decisions(&w, 2).await;
    // Hint for the first decision uses the hint budget; the second is limited.
    w.wait("hint budget used", || async {
        w.c.results("com-s1", "hint") == 1 && w.c.results("com-s1", "dispute_rate_limited") == 1
    })
    .await;
    assert_eq!(w.c.results("com-s1", "hint"), 1);
    // The manual budget is untouched: a manual dispute is accepted.
    dispute(&w, "com-s1", &first, &first.observe_id).await;
    w.wait("manual accepted", || async {
        w.c.results("com-s1", "paused") == 1
    })
    .await;
    assert_eq!(w.c.results("com-s1", "dispute_rate_limited"), 1);
}

#[tokio::test]
async fn exhausted_manual_budget_leaves_automatic_hints_accepted() {
    // Limit 1 per hour: one manual dispute exhausts the manual budget. An automatic hint
    // that arrives afterwards is still accepted (separate budget).
    let mut specs = three();
    specs[0].canary = true;
    let w = world(
        &specs,
        |c| {
            c.dispute_max_per_hour = 1;
            c.dispute_pause = Duration::from_secs(120);
        },
        |id, cfg| {
            if id == "com-s1" {
                cfg.allowlist.global = vec!["45.67.90.0/24".into()];
            }
        },
    )
    .await;
    let first = await_decision(&w).await;
    w.wait("s1 observed first", || async {
        w.s("com-s1").results("com-c", "observed") == 1
    })
    .await;
    dispute(&w, "com-s1", &first, &first.observe_id).await;
    w.wait("manual paused", || async {
        w.c.results("com-s1", "paused") == 1
    })
    .await;
    // Manual budget exhausted: another manual attempt is limited.
    w.s("com-s1")
        .state
        .send_dispute("com-c", net(IP), vec![9u8; 16], "x")
        .await
        .unwrap();
    w.wait("manual limited", || async {
        w.c.results("com-s1", "dispute_rate_limited") == 1
    })
    .await;
    // Now a decision inside the sub-master's allowlist arrives: its hint is accepted.
    let ip_in_allowlist = [45, 67, 90, 20];
    for (n, id) in [(4u8, "com-s1"), (5, "com-s2"), (6, "com-s3")] {
        w.s(id).contribute(n, ip_in_allowlist, false).await;
    }
    w.wait("hint accepted", || async {
        w.c.results("com-s1", "hint") == 1
    })
    .await;
    assert_eq!(w.c.results("com-s1", "dispute_rate_limited"), 1);
}

#[tokio::test]
async fn promotion_waits_for_a_delivered_canary_observation() {
    let w = world(
        &three(),
        |c| c.canary_period = Duration::from_secs(1),
        plain_sub,
    )
    .await;
    let _ = await_decision(&w).await;
    // Without canary peer the decision stays in observation (and raises an alarm).
    w.pump_for(2_500).await;
    assert_eq!(only_decision(&w.c).await.state, CommunityState::Canary);
    assert!(audit_count(&w.c, "peer.community_no_canary_peers").await >= 1);
    // A canary peer receives the observe version; then the observation period runs.
    w.c.state
        .update_peer(
            "com-s1",
            PeerUpdate {
                canary: Some(true),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    w.wait("observed by canary", || async {
        w.s("com-s1").results("com-c", "observed") == 1
    })
    .await;
    w.wait("promoted", || async {
        only_decision(&w.c).await.state == CommunityState::Distributed
    })
    .await;
    let rec = only_decision(&w.c).await;
    let delivered = w.c.store.community_deliveries(rec.id).await.unwrap();
    assert!(delivered
        .iter()
        .any(|d| d.peer_id == "com-s1" && d.kind == "observe"));
    assert!(rec.promoted_at.unwrap() >= delivered[0].at + 1_000);
}

#[tokio::test]
async fn community_decision_takes_minimum_score_and_scenario_intersection() {
    let w = world(&three(), plain, plain_sub).await;
    for (n, id, score) in [
        (1u8, "com-s1", 3.0f32),
        (2, "com-s2", 9.0),
        (3, "com-s3", 5.0),
    ] {
        w.s(id)
            .contribute_full(n, IP, false, score, "ssh-bruteforce")
            .await;
    }
    w.wait("quorum", || async { w.quorums() == 1 }).await;
    let d = only_decision(&w.c).await;
    assert!((d.score - 3.0).abs() < f32::EPSILON);
    assert_eq!(d.scenarios, vec!["ssh-bruteforce".to_owned()]);
    // Without a common scenario no decision arises.
    let ip2 = [45, 67, 90, 9];
    for (n, id, scenario) in [
        (4u8, "com-s1", "ssh-bruteforce"),
        (5, "com-s2", "http-scan"),
        (6, "com-s3", "ssh-bruteforce"),
    ] {
        w.s(id).contribute_full(n, ip2, false, 3.0, scenario).await;
    }
    w.wait("disagreement", || async {
        ["com-s1", "com-s2", "com-s3"]
            .iter()
            .map(|id| w.c.results(id, "scenario_disagreement"))
            .sum::<u64>()
            == 1
    })
    .await;
    assert_eq!(w.c.decisions().await.len(), 1);
}

/// Sub-master `s1`/`s2` (contributors), `s3`/`s4` (canary, disputers), `s5`/`s6`
/// (late confirmers) with the given trust values.
fn dispute_specs(confirmer_trust: [f64; 3]) -> Vec<Sub> {
    let mut specs = vec![
        sub("com-s1", Some("op-a")),
        sub("com-s2", Some("op-b")),
        sub("com-s3", Some("op-c")),
        sub("com-s4", Some("op-d")),
        sub("com-s5", Some("op-e")),
        sub("com-s6", Some("op-f")),
    ];
    specs[2].canary = true;
    specs[3].canary = true;
    for (s, t) in specs[3..].iter_mut().zip(confirmer_trust) {
        s.trust = t;
    }
    specs
}

fn small_quorum(c: &mut CommunityConfig) {
    c.k_c = 2;
    c.k_dispute = 2;
    c.t_c = 0.8;
    c.dispute_pause = Duration::from_secs(120);
}

#[tokio::test]
async fn confirmations_need_weight_and_zero_trust_confirmers_do_not_count() {
    // s4 is canary with trust 0.5 (disputer); s5/s6 are weak confirmers.
    let mut specs = dispute_specs([0.5, 0.05, 0.0]);
    specs[3].canary = false;
    let w = world(&specs, small_quorum, plain_sub).await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    let d = only_decision(&w.c).await;
    w.wait("s3 observed", || async {
        w.s("com-s3").results("com-c", "observed") == 1
    })
    .await;
    dispute(&w, "com-s3", &d, &d.observe_id).await;
    w.wait("paused", || async { w.c.results("com-s3", "paused") == 1 })
        .await;
    // s4 (trust 0.5) and s5 (0.05) confirm: two confirmations, but weight sum
    // 0.55 < t_dispute 0.8. s6 (trust 0) does not count.
    w.s("com-s4").contribute(3, IP, false).await;
    w.s("com-s5").contribute(4, IP, false).await;
    w.s("com-s6").contribute(5, IP, false).await;
    w.wait("covered", || async {
        ["com-s4", "com-s5", "com-s6"]
            .iter()
            .all(|id| w.c.results(id, "covered") == 1)
    })
    .await;
    let status = w.c.state.community_status(10).await.unwrap();
    assert_eq!(status.decisions[0].confirmations, 2);
    assert!(status.decisions[0].record.confirmed_at.is_none());
    assert!((w.c.trust("com-s3").await - 0.5).abs() < 1e-9);
}

#[tokio::test]
async fn automatic_hint_costs_no_trust_while_a_manual_false_dispute_is_penalized() {
    let w = world(&dispute_specs([0.5, 0.5, 0.5]), small_quorum, |id, cfg| {
        if id == "com-s3" {
            cfg.allowlist.global = vec!["45.67.89.0/24".into()];
        }
    })
    .await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    let d = only_decision(&w.c).await;
    // s3 (canary) disputes automatically (hint); s4 (canary) disputes manually.
    w.wait("auto hint", || async { w.c.results("com-s3", "hint") == 1 })
        .await;
    w.wait("s4 observed", || async {
        w.s("com-s4").results("com-c", "observed") == 1
    })
    .await;
    dispute(&w, "com-s4", &d, &d.observe_id).await;
    w.wait("manual paused", || async {
        w.c.results("com-s4", "paused") == 1
    })
    .await;
    // Two independent confirmers make the manual dispute false.
    w.s("com-s5").contribute(3, IP, false).await;
    w.s("com-s6").contribute(4, IP, false).await;
    w.wait("confirmed", || async {
        only_decision(&w.c).await.confirmed_at.is_some()
    })
    .await;
    w.wait("manual penalty", || async {
        (w.c.trust("com-s4").await - 0.4).abs() < 1e-9
    })
    .await;
    // The hint costs nothing, the manual dispute exactly once.
    assert!((w.c.trust("com-s3").await - 0.5).abs() < 1e-9);
    let status = w.c.state.community_status(10).await.unwrap();
    let auto = status.decisions[0]
        .disputes
        .iter()
        .find(|x| x.operator_id == "op-c")
        .unwrap();
    assert!(auto.automatic);
    assert!(!auto.penalized);
    let manual = status.decisions[0]
        .disputes
        .iter()
        .find(|x| x.operator_id == "op-d")
        .unwrap();
    assert!(!manual.automatic);
    assert!(manual.penalized);
}

#[tokio::test]
async fn withdrawn_target_is_locked_and_contributors_lose_trust() {
    let w = world(&dispute_specs([0.5, 0.5, 0.5]), small_quorum, plain_sub).await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    let d = only_decision(&w.c).await;
    w.wait("canaries observed", || async {
        w.s("com-s3").results("com-c", "observed") == 1
            && w.s("com-s4").results("com-c", "observed") == 1
    })
    .await;
    dispute(&w, "com-s3", &d, &d.observe_id).await;
    dispute(&w, "com-s4", &d, &d.observe_id).await;
    w.wait("withdrawn", || async {
        only_decision(&w.c).await.state == CommunityState::Withdrawn
    })
    .await;
    // The contributors lose trust (throttled), the disputers do not.
    w.wait("penalty", || async {
        (w.c.trust("com-s1").await - 0.4).abs() < 1e-9
            && (w.c.trust("com-s2").await - 0.4).abs() < 1e-9
    })
    .await;
    assert!((w.c.trust("com-s3").await - 0.5).abs() < 1e-9);
    assert!((w.c.trust("com-s4").await - 0.5).abs() < 1e-9);
    // New candidates for the target are rejected during the block period.
    w.s("com-s1").contribute(3, IP, false).await;
    w.s("com-s2").contribute(4, IP, false).await;
    w.wait("cooldown", || async {
        w.c.results("com-s1", "cooldown") == 1 && w.c.results("com-s2", "cooldown") == 1
    })
    .await;
    assert_eq!(w.c.decisions().await.len(), 1);
}

#[tokio::test]
async fn three_automatic_hints_from_high_trust_operators_do_not_withdraw() {
    let mut specs = vec![
        sub("com-s1", Some("op-a")),
        sub("com-s2", Some("op-b")),
        sub("com-s3", Some("op-c")),
        sub("com-s4", Some("op-d")),
        sub("com-s5", Some("op-e")),
    ];
    for s in &mut specs[2..] {
        s.canary = true;
        s.trust = 0.9;
    }
    let w = world(&specs, small_quorum, |id, cfg| {
        if matches!(id, "com-s3" | "com-s4" | "com-s5") {
            cfg.allowlist.global = vec!["45.67.89.0/24".into()];
        }
    })
    .await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    // Three independent operators with high trust report local allowlist hits.
    w.wait("three hints", || async {
        ["com-s3", "com-s4", "com-s5"]
            .iter()
            .all(|id| w.c.results(id, "hint") == 1)
    })
    .await;
    w.pump_for(1_000).await;
    let rec = only_decision(&w.c).await;
    assert_eq!(rec.state, CommunityState::Canary);
    assert!(rec.withdrawn_reason.is_none());
    assert!(rec.disputed_at.is_none());
    assert_eq!(rec.paused_until, 0);
    let status = w.c.state.community_status(10).await.unwrap();
    assert_eq!(status.decisions[0].disputes.len(), 3);
    assert!(status.decisions[0].disputes.iter().all(|x| x.automatic));
    assert!((w.c.trust("com-s3").await - 0.9).abs() < 1e-9);
}

#[tokio::test]
async fn manual_dispute_with_an_automatic_reason_text_counts_as_manual() {
    let w = world(&dispute_specs([0.5, 0.5, 0.5]), small_quorum, plain_sub).await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    let d = only_decision(&w.c).await;
    w.wait("s3 observed", || async {
        w.s("com-s3").results("com-c", "observed") == 1
    })
    .await;
    // Manual (automatic = false), but with the reason of an automatic dispute.
    w.s("com-s3")
        .state
        .send_dispute("com-c", net(IP), d.observe_id.clone(), "allowlisted")
        .await
        .unwrap();
    w.wait("manual paused", || async {
        w.c.results("com-s3", "paused") == 1
    })
    .await;
    assert!(only_decision(&w.c).await.disputed_at.is_some());
    // Independent confirmers make the dispute false: trust deduction.
    w.s("com-s5").contribute(3, IP, false).await;
    w.s("com-s6").contribute(4, IP, false).await;
    w.wait("confirmed", || async {
        only_decision(&w.c).await.confirmed_at.is_some()
    })
    .await;
    w.wait("penalty", || async {
        (w.c.trust("com-s3").await - 0.4).abs() < 1e-9
    })
    .await;
    let status = w.c.state.community_status(10).await.unwrap();
    assert!(!status.decisions[0].disputes[0].automatic);
    assert!(status.decisions[0].disputes[0].penalized);
}

#[tokio::test]
async fn manual_quorum_on_a_confirmed_decision_marks_review_and_admin_withdraw_penalizes_nobody() {
    let mut specs = vec![
        sub("com-s1", Some("op-a")),
        sub("com-s2", Some("op-b")),
        sub("com-s3", Some("op-c")),
        sub("com-s4", Some("op-d")),
        sub("com-s5", Some("op-e")),
        sub("com-s6", Some("op-f")),
        sub("com-s7", Some("op-g")),
    ];
    for s in &mut specs[2..5] {
        s.canary = true;
    }
    let w = world(&specs, small_quorum, plain_sub).await;
    w.s("com-s1").contribute(1, IP, false).await;
    w.s("com-s2").contribute(2, IP, false).await;
    w.wait("decision", || async { !w.c.decisions().await.is_empty() })
        .await;
    let d = only_decision(&w.c).await;
    w.wait("canaries observed", || async {
        ["com-s3", "com-s4", "com-s5"]
            .iter()
            .all(|id| w.s(id).results("com-c", "observed") == 1)
    })
    .await;
    // A manual dispute, after which two independent operators confirm.
    dispute(&w, "com-s3", &d, &d.observe_id).await;
    w.wait("first paused", || async {
        w.c.results("com-s3", "paused") == 1
    })
    .await;
    w.s("com-s6").contribute(3, IP, false).await;
    w.s("com-s7").contribute(4, IP, false).await;
    w.wait("confirmed", || async {
        only_decision(&w.c).await.confirmed_at.is_some()
    })
    .await;
    // Second manual dispute reaches the quorum on a confirmed decision.
    dispute(&w, "com-s4", &d, &d.observe_id).await;
    w.wait("review", || async {
        w.c.results("com-s4", "review_needed") == 1
    })
    .await;
    let rec = only_decision(&w.c).await;
    assert_eq!(rec.state, CommunityState::Canary);
    assert!(rec.review_needed);
    assert!(rec.withdrawn_at.is_none());
    assert_eq!(audit_count(&w.c, "community.dispute_review").await, 1);
    // A third dispute stays without a second alarm or audit entry.
    dispute(&w, "com-s5", &d, &d.observe_id).await;
    w.wait("second quorum dispute", || async {
        w.c.results("com-s5", "review_needed") == 1
    })
    .await;
    assert_eq!(audit_count(&w.c, "community.dispute_review").await, 1);
    assert_eq!(audit_count(&w.c, "peer.community_dispute_review").await, 1);
    assert_eq!(audit_count(&w.c, "community.decision_withdrawn").await, 0);
    // The admin withdraws: without trust deduction for the contributors.
    let trust_before = w.c.trust("com-s1").await;
    assert!(w.c.state.withdraw_community_by_admin(rec.id).await.unwrap());
    let rec = only_decision(&w.c).await;
    assert_eq!(rec.state, CommunityState::Withdrawn);
    assert_eq!(rec.withdrawn_reason.as_deref(), Some("admin_withdraw"));
    assert!((w.c.trust("com-s1").await - trust_before).abs() < 1e-9);
    assert!((w.c.trust("com-s2").await - trust_before).abs() < 1e-9);
    assert!(!w.c.state.withdraw_community_by_admin(rec.id).await.unwrap());
}

#[tokio::test]
async fn dispute_reason_is_sanitized_in_the_audit_log() {
    let mut specs = three();
    specs[0].canary = true;
    let w = world(&specs, plain, plain_sub).await;
    let d = await_decision(&w).await;
    w.wait("s1 observed", || async {
        w.s("com-s1").results("com-c", "observed") == 1
    })
    .await;
    let s1 = w.s("com-s1");
    let forged = swarmblock_proto::v1::Dispute {
        target: Some(IpPrefix {
            addr: IP.to_vec(),
            prefix_len: 32,
        }),
        community_decision_id: d.observe_id.clone(),
        reason: "bad\n\u{1b}[31mreason".into(),
        observed_at_ms: now_ms(),
        origin_master_id: "com-s1".into(),
        automatic: false,
    };
    let signed =
        swarmblock_core::provenance::sign_dispute(&s1.state.identity.signing_key, &forged).unwrap();
    s1.state
        .peers
        .send(s1.store.as_ref(), "com-c", PeerBody::Dispute(signed))
        .await
        .unwrap();
    w.wait("paused", || async { w.c.results("com-s1", "paused") == 1 })
        .await;
    let events =
        w.c.store
            .list_filtered(
                &AuditFilter {
                    action: Some("community.dispute".into()),
                    ..AuditFilter::default()
                },
                10,
                None,
            )
            .await
            .unwrap();
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].details["reason"], "bad[31mreason");
}

// ------------------------------------------------------------ Configuration

#[test]
fn shipped_example_allowlist_parses_and_protects_resolvers() {
    let cfg = CommunityConfig {
        allowlist_file: Some(
            PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("examples/community-allowlist.txt"),
        ),
        ..CommunityConfig::default()
    };
    let nets = cfg.allowlist_nets().unwrap();
    assert!(nets.len() >= 10);
    assert!(nets.contains(&"8.8.8.8/32".parse().unwrap()));
}

// ------------------------------------------------------------ Migration 0019

/// Contents of a migration file from the repository.
fn migration_sql(name: &str) -> String {
    std::fs::read_to_string(format!(
        "{}/migrations/sqlite/{name}",
        env!("CARGO_MANIFEST_DIR")
    ))
    .unwrap()
}

/// `0019_community_review` rebuilds `community_events`. Existing rows (votes and
/// disputes) keep all columns and values, `automatic` is 0, and the decision gets
/// `review_needed = 0`.
#[tokio::test]
async fn migration_0019_preserves_community_rows_and_marks_only_automatic_disputes() {
    use sqlx::sqlite::{SqliteConnectOptions, SqlitePoolOptions};
    use sqlx::AssertSqlSafe;

    type Event = (i64, i64, String, String, String, i64, String, f64, i64);
    // Two queries per decision (tuples up to arity 12).
    type DecisionA = (Vec<u8>, Vec<u8>, String, String, i64, i64, f64, f64);
    type DecisionB = (
        String,
        String,
        Option<i64>,
        Option<i64>,
        i64,
        Vec<u8>,
        String,
        i64,
    );
    const EVENTS: &str =
        "SELECT id, decision_id, kind, operator_id, peer_id, at, reason, weight, penalized \
         FROM community_events ORDER BY id";
    const DECISIONS_A: &str =
        "SELECT observe_id, block_id, target, state, created_at, expires_at, score, \
         confidence FROM community_decisions ORDER BY id";
    const DECISIONS_B: &str =
        "SELECT scenarios_json, contributors_json, disputed_at, confirmed_at, \
         paused_until, signed_observe, votes_json, covered FROM community_decisions ORDER BY id";

    let pool = SqlitePoolOptions::new()
        .max_connections(1)
        .connect_with(SqliteConnectOptions::new().in_memory(true))
        .await
        .unwrap();

    // Apply all migrations before 0019, in order.
    let dir = format!("{}/migrations/sqlite", env!("CARGO_MANIFEST_DIR"));
    let mut names: Vec<String> = std::fs::read_dir(&dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| n.ends_with(".sql"))
        .collect();
    names.sort();
    for name in names.iter().filter(|n| n.as_str() < "0019") {
        let sql = migration_sql(name);
        sqlx::query(AssertSqlSafe(sql.as_str()))
            .execute(&pool)
            .await
            .unwrap();
    }

    // One confirmed, disputed decision with confirm and dispute events.
    sqlx::query(
        "INSERT INTO community_decisions (id, observe_id, block_id, target, state, created_at, \
         canary_until, promoted_at, expires_at, score, confidence, scenarios_json, contributors_json, \
         disputed_at, paused_until, confirmed_at, signed_observe, signed_block) VALUES \
         (1, X'00000000000000000000000000000001', X'00000000000000000000000000000002', \
         '198.51.100.7/32', 'distributed', 1000, 2000, 2500, 9000000000000, 0.9, 0.8, '[\"ssh\"]', \
         '[\"op-a\",\"op-b\",\"op-c\"]', 3000, 0, 4000, X'AA', NULL)",
    )
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO community_events (decision_id, kind, operator_id, peer_id, at, reason, weight, penalized) \
         VALUES (1, 'confirm', 'op-a', 'peer-a', 1500, '', 1.0, 0), \
         (1, 'dispute', 'op-b', 'peer-b', 3000, 'false positive', 0.5, 1), \
         (1, 'dispute', 'op-c', 'peer-c', 3100, '', 0.5, 0), \
         (1, 'dispute', 'op-d', 'peer-d', 3200, 'local_allow', 0.5, 0), \
         (1, 'confirm', 'op-e', 'peer-e', 3300, 'own_client', 1.0, 0)",
    )
    .execute(&pool)
    .await
    .unwrap();

    let events_before: Vec<Event> = sqlx::query_as(AssertSqlSafe(EVENTS))
        .fetch_all(&pool)
        .await
        .unwrap();
    let a_before: Vec<DecisionA> = sqlx::query_as(AssertSqlSafe(DECISIONS_A))
        .fetch_all(&pool)
        .await
        .unwrap();
    let b_before: Vec<DecisionB> = sqlx::query_as(AssertSqlSafe(DECISIONS_B))
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(events_before.len(), 5);
    assert_eq!(a_before.len(), 1);

    // Apply 0019.
    let sql = migration_sql("0019_community_review.sql");
    sqlx::query(AssertSqlSafe(sql.as_str()))
        .execute(&pool)
        .await
        .unwrap();

    let events_after: Vec<Event> = sqlx::query_as(AssertSqlSafe(EVENTS))
        .fetch_all(&pool)
        .await
        .unwrap();
    let a_after: Vec<DecisionA> = sqlx::query_as(AssertSqlSafe(DECISIONS_A))
        .fetch_all(&pool)
        .await
        .unwrap();
    let b_after: Vec<DecisionB> = sqlx::query_as(AssertSqlSafe(DECISIONS_B))
        .fetch_all(&pool)
        .await
        .unwrap();
    assert_eq!(events_after, events_before, "community_events rows changed");
    assert_eq!(a_after, a_before, "community_decisions rows changed");
    assert_eq!(b_after, b_before, "community_decisions rows changed");

    // Disputes with an automatic reason text are marked automatic; all other rows stay manual
    // (confirmations with such a reason included).
    let automatic_by_operator: Vec<(String, i64)> =
        sqlx::query_as("SELECT operator_id, automatic FROM community_events ORDER BY id")
            .fetch_all(&pool)
            .await
            .unwrap();
    assert_eq!(
        automatic_by_operator,
        vec![
            ("op-a".to_owned(), 0),
            ("op-b".to_owned(), 0),
            ("op-c".to_owned(), 0),
            ("op-d".to_owned(), 1),
            ("op-e".to_owned(), 0),
        ]
    );
    let review: i64 =
        sqlx::query_scalar("SELECT review_needed FROM community_decisions WHERE id = 1")
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(review, 0);
}
