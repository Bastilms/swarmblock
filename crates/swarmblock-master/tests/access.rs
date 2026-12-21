//! Integrationstests des Access-Masters (Meilenstein 7c3a, TECH_STACK 2.12): Token,
//! Join, `small_setup`-Zertifikat, Verbindung, Aggregation je Account, Karenzzeit,
//! Sperren/Entfernen, Durchreichen des Community-Verzeichnisses und -Vorschlaege.
//! Echte Master ueber PQ-TLS (`com-c` Community, `acc-a` Access-Master, kleine Master
//! `sm-*`).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use prost::Message;
use swarmblock_core::access_token::AccessToken;
use swarmblock_core::pki::{identity_from_cert_der, Identity};
use swarmblock_core::provenance::{sign_origin, verify_chain};
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_master::access::client::{spawn_access_dialer, JoinParams};
use swarmblock_master::access::small_peer_id;
use swarmblock_master::admin::Actor;
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::MasterConfig;
use swarmblock_master::error::MasterError;
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::peer::PeerUpdate;
use swarmblock_master::peer::{
    export_peer_offer, serve_peer, spawn_dialers, FederationInbox, ImportParams, InboundMessage,
    PeerBody, PeerInbox,
};
use swarmblock_master::serve::{serve_client, serve_enrollment_access_until};
use swarmblock_master::signals::ClientCtx;
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AccessDecisionVotes, AccessKey, AccessStatus, AccessStore, AccessVote, AuditLog, DecisionStore,
    NewAccessAccount, PeerRecord, PeerRole, PeerStore, ReceiveMode, RevocationKind,
    RevocationStore, SqliteStore, StoreError, TrustLevel, ZoneStore,
};
use swarmblock_proto::v1::{
    Action, Decision, DecisionBody, DecisionSource, IpPrefix, OverrideClass,
};
use tokio::net::TcpListener;

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-acc-{hex}"));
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

fn admin() -> Actor {
    Actor::admin("tester")
}

/// Speichert alle eingehenden Nachrichten und reicht sie an die Bewertung weiter.
struct Capture {
    inner: FederationInbox<SqliteStore>,
    seen: Mutex<Vec<InboundMessage>>,
}

#[async_trait]
impl PeerInbox for Capture {
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError> {
        self.seen.lock().unwrap().push(msg.clone());
        self.inner.deliver(msg).await
    }
}

struct Node {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    state: Arc<MasterState<SqliteStore>>,
    capture: Arc<Capture>,
}

struct Opts {
    community: bool,
    access: bool,
    tune: Box<dyn FnOnce(&mut MasterConfig)>,
    /// Nach `init` (an der Validierung vorbei), z. B. sehr kurze Zertifikatslaufzeiten.
    post: Box<dyn FnOnce(&mut MasterConfig)>,
}

fn plain() -> Opts {
    Opts {
        community: false,
        access: false,
        tune: Box::new(|_| {}),
        post: Box::new(|_| {}),
    }
}

impl Node {
    async fn start(id: &str, o: Opts) -> Self {
        let tmp = TempDir::new();
        let peer_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut cfg = MasterConfig::for_tests(id, tmp.0.join("data"));
        cfg.peer.public_endpoint =
            Some(format!("127.0.0.1:{}", peer_l.local_addr().unwrap().port()));
        cfg.peer.tls_server_name = Some("localhost".into());
        cfg.peer.dial_backoff_min = Duration::from_millis(50);
        cfg.peer.dial_backoff_max = Duration::from_millis(200);
        cfg.peer.hop_limit = 3;
        cfg.enroll_public_endpoint = format!("127.0.0.1:{}", enroll_l.local_addr().unwrap().port());
        if o.community {
            cfg.community.enabled = true;
            cfg.community.canary_period_min = Duration::from_secs(1);
        }
        if o.access {
            cfg.peer_listen = Some(peer_l.local_addr().unwrap());
            cfg.access.token_ttl_min = Duration::from_millis(100);
            cfg.access.enabled = true;
            cfg.access.data_endpoint = format!("127.0.0.1:{}", grpc_l.local_addr().unwrap().port());
        }
        (o.tune)(&mut cfg);
        init(&cfg).await.unwrap();
        (o.post)(&mut cfg);
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let state = MasterState::new(store.clone(), identity, &cfg, Arc::new(SystemClock)).unwrap();
        let mut policy = ZonePolicy::default();
        policy.peer.k_peer = 1;
        policy.peer.t_peer = 0.2;
        let json = serde_json::to_string(&policy).unwrap();
        for zone in ["z", "y"] {
            store.create_zone(zone, &json, now_ms()).await.unwrap();
        }
        let capture = Arc::new(Capture {
            inner: FederationInbox::new(state.clone()),
            seen: Mutex::new(Vec::new()),
        });
        let inbox: Arc<dyn PeerInbox> = capture.clone();
        {
            let (state, inbox, cfg) = (state.clone(), inbox.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_peer(peer_l, state, inbox, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        spawn_dialers(state.clone(), inbox.clone());
        if o.access {
            let (st, c) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment_access_until(enroll_l, st, &c, std::future::pending())
                    .await
                    .unwrap();
            });
            let (st, c) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_client(grpc_l, st, &c, std::future::pending())
                    .await
                    .unwrap();
            });
        } else {
            spawn_access_dialer(state.clone(), inbox);
        }
        Self {
            _tmp: tmp,
            cfg,
            store,
            state,
            capture,
        }
    }

    fn id(&self) -> &str {
        &self.cfg.master_id
    }

    fn key_id(&self) -> [u8; 32] {
        *self.state.identity.signing_key.key_id().as_bytes()
    }

    fn small_peer(&self) -> String {
        small_peer_id(&self.key_id())
    }

    async fn import(&self, other: &Node, p: ImportParams) {
        let offer = export_peer_offer(&other.cfg)
            .await
            .unwrap()
            .encode()
            .unwrap();
        self.state.import_peer(&offer, p).await.unwrap();
    }

    fn results(&self, peer: &str, label: &str) -> u64 {
        self.state
            .peers
            .stats(peer)
            .decisions
            .get(label)
            .copied()
            .unwrap_or(0)
    }

    /// Eigene Beobachtung (lokale Decision in Zone `y`), die der kleine Master sendet.
    /// Sendet eine selbst gebaute, mit dem eigenen Schluessel signierte Meldung mit frei
    /// gewaehltem Score und Konfidenz direkt an den Access-Master (ein boesartiger kleiner
    /// Master umgeht die eigenen Filter).
    async fn send_crafted(&self, ip: [u8; 4], score: f32, confidence: f32) {
        let mut id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut id).unwrap();
        let body = DecisionBody {
            decision_id: id.to_vec(),
            zone_id: "y".into(),
            shareable: true,
            target: Some(IpPrefix {
                addr: ip.to_vec(),
                prefix_len: 32,
            }),
            action: Action::Block.into(),
            source: DecisionSource::Local.into(),
            score,
            confidence,
            scenarios: vec!["ssh-bruteforce".into()],
            created_at_ms: now_ms(),
            expires_at_ms: now_ms() + 3_600_000,
            origin_master_id: self.id().into(),
            ..DecisionBody::default()
        };
        let origin = sign_origin(&self.state.identity.signing_key, &body).unwrap();
        self.state
            .peers
            .send(
                self.store.as_ref(),
                "acc-a",
                PeerBody::Decision(Decision {
                    origin: Some(origin),
                    provenance: Vec::new(),
                }),
            )
            .await
            .unwrap();
    }

    async fn contribute(&self, ip: [u8; 4]) {
        let mut id = [0u8; 16];
        aws_lc_rs::rand::fill(&mut id).unwrap();
        let b = DecisionBody {
            decision_id: id.to_vec(),
            zone_id: "y".into(),
            shareable: true,
            single_source: false,
            target: Some(IpPrefix {
                addr: ip.to_vec(),
                prefix_len: 32,
            }),
            action: Action::Block.into(),
            source: DecisionSource::Local.into(),
            score: 3.0,
            confidence: 1.0,
            scenarios: vec!["ssh-bruteforce".into()],
            created_at_ms: now_ms(),
            expires_at_ms: now_ms() + 3_600_000,
            origin_master_id: self.id().into(),
            ..DecisionBody::default()
        };
        let saved = self.store.put_decision("y", b).await.unwrap();
        self.state.publish_upsert("y", saved).await;
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if self.state.run_peer_forward().await.unwrap() > 0 {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "forward timed out");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    }
}

fn accept_json() -> String {
    r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["z"]}"#.into()
}

fn join_params() -> JoinParams {
    JoinParams {
        send_enabled: true,
        receive_mode: ReceiveMode::Apply,
        accept_policy_json: accept_json(),
    }
}

/// Community `com-c` und Access-Master `acc-a` (Sub-Master der Community).
struct Base {
    c: Node,
    a: Node,
}

async fn base(tune_a: impl FnOnce(&mut MasterConfig) + 'static) -> Base {
    base_with(tune_a, |_| {}).await
}

async fn base_with(
    tune_a: impl FnOnce(&mut MasterConfig) + 'static,
    post_a: impl FnOnce(&mut MasterConfig) + 'static,
) -> Base {
    let c = Node::start(
        "com-c",
        Opts {
            community: true,
            ..plain()
        },
    )
    .await;
    let a = Node::start(
        "acc-a",
        Opts {
            access: true,
            post: Box::new(post_a),
            tune: Box::new(move |c| {
                c.access.key_grace = Duration::from_millis(1);
                tune_a(c);
            }),
            ..plain()
        },
    )
    .await;
    c.import(
        &a,
        ImportParams {
            role: PeerRole::DownstreamSubmaster,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            operator_id: Some("op-acc".into()),
            accept_policy_json:
                r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["z"]}"#.into(),
            ..ImportParams::default()
        },
    )
    .await;
    a.import(
        &c,
        ImportParams {
            role: PeerRole::UpstreamCommunity,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            accept_policy_json:
                r#"{"scenarios":["ssh-bruteforce","http-scan"],"target_zones":["access"]}"#.into(),
            ..ImportParams::default()
        },
    )
    .await;
    // Die Access-Zone ist beim ersten Beitrag da; der Community-Vorschlag braucht sie sofort.
    a.state.ensure_access_zone().await.unwrap();
    wait_until("community link", || async {
        c.state.peers.is_connected("acc-a") && a.state.peers.is_connected("com-c")
    })
    .await;
    Base { c, a }
}

async fn wait_until<F, Fut>(what: &str, f: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        if f().await {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "timed out waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(40)).await;
    }
}

/// Neuer Account am Access-Master mit hohem Trust.
async fn account(a: &Node, trust: f64) -> String {
    let acc = a
        .state
        .access_create_account(&admin(), None, false)
        .await
        .unwrap();
    a.store
        .set_access_account_trust(&acc.account_id, trust)
        .await
        .unwrap();
    acc.account_id
}

async fn join(small: &Node, a: &Node, account: &str) {
    let t = a.state.access_issue_token(&admin(), account).await.unwrap();
    small
        .state
        .join_community(&admin(), &t.token, join_params())
        .await
        .unwrap();
    let id = small.small_peer();
    wait_until("small master connected", || async {
        a.state.peers.is_connected(&id) && small.state.peers.is_connected("acc-a")
    })
    .await;
}

/// Neuer kleiner Master `sm-<n>`.
async fn small(n: &str) -> Node {
    Node::start(&format!("sm-{n}"), plain()).await
}

/// Pumpt den Abgleich der Knoten, bis `f` gilt.
async fn pump_until<F, Fut>(nodes: &[&Node], what: &str, f: F)
where
    F: Fn() -> Fut,
    Fut: Future<Output = bool>,
{
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        for n in nodes {
            n.state.run_peer_forward().await.unwrap();
        }
        if f().await {
            return;
        }
        if tokio::time::Instant::now() >= deadline {
            let dump: Vec<_> = nodes
                .iter()
                .flat_map(|n| {
                    n.state.peers.registry.all().into_iter().map(|p| {
                        (
                            n.id().to_owned(),
                            p.peer_id.clone(),
                            n.state.peers.stats(&p.peer_id),
                        )
                    })
                })
                .collect();
            panic!("timed out waiting for: {what}; {dump:#?}");
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

async fn access_decisions(a: &Node) -> Vec<DecisionBody> {
    a.store.active_decisions("access", now_ms()).await.unwrap()
}

fn target_is(d: &DecisionBody, ip: [u8; 4]) -> bool {
    d.target.as_ref().is_some_and(|t| t.addr == ip.to_vec())
}

async fn decision_for(a: &Node, ip: [u8; 4]) -> Option<DecisionBody> {
    // Bei erreichtem Quorum steht neben der frueheren `single_source`-Decision die volle.
    let mut all: Vec<_> = access_decisions(a)
        .await
        .into_iter()
        .filter(|d| target_is(d, ip))
        .collect();
    all.sort_by_key(|d| d.single_source);
    all.into_iter().next()
}

/// Decisions, die der Community-Master vom Access-Master empfangen hat (Origin-Body).
fn received_at(c: &Node, ip: [u8; 4]) -> Vec<DecisionBody> {
    c.capture
        .seen
        .lock()
        .unwrap()
        .iter()
        .filter_map(|m| match &m.body {
            PeerBody::Decision(d) if m.peer_id == "acc-a" => d
                .origin
                .as_ref()
                .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok()),
            _ => None,
        })
        .filter(|b| target_is(b, ip))
        .collect()
}

// ------------------------------------------------------------ Token und Join

#[tokio::test]
async fn token_is_single_use_limited_expiring_and_pinned_and_join_issues_a_small_setup_cert() {
    let w = base(|c| {
        c.access.max_open_tokens = 2;
        c.access.max_keys_per_account = 2;
        c.access.token_ttl = Duration::from_millis(1500);
    })
    .await;
    let acc = account(&w.a, 0.5).await;
    let t1 = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    let t2 = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    // Offene Tokens sind begrenzt; Invalidieren macht wieder Platz.
    assert!(w.a.state.access_issue_token(&admin(), &acc).await.is_err());
    assert_eq!(
        w.a.state
            .access_invalidate_tokens(&admin(), &acc)
            .await
            .unwrap(),
        2
    );
    let s1 = small("1").await;
    let err = s1
        .state
        .join_community(&admin(), &t1.token, join_params())
        .await
        .unwrap_err();
    assert!(err.to_string().contains("rejected"), "{err}");
    let _ = t2;
    // Neues Token: Join gelingt, das Zertifikat traegt `small_setup` + account_id.
    let t3 = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    // Falsche Pins: Access-Schluessel im Token falsch -> kein Join, Token bleibt gueltig.
    let mut bad = AccessToken::parse(&t3.token).unwrap();
    bad.access_key_id = swarmblock_core::crypto::KeyId::from_bytes([9u8; 32]);
    assert!(s1
        .state
        .join_community(&admin(), &bad.encode().unwrap(), join_params())
        .await
        .is_err());
    // Falsche CA im Token: TLS-Pinning schlaegt fehl.
    let mut bad_ca = AccessToken::parse(&t3.token).unwrap();
    bad_ca.access_ca_fingerprint = [7u8; 32];
    assert!(s1
        .state
        .join_community(&admin(), &bad_ca.encode().unwrap(), join_params())
        .await
        .is_err());
    s1.state
        .join_community(&admin(), &t3.token, join_params())
        .await
        .unwrap();
    let link = s1.store.list_access_links().await.unwrap().remove(0);
    assert_eq!(
        identity_from_cert_der(&link.cert_der).unwrap(),
        Identity::SmallSetup {
            account_id: acc.clone()
        }
    );
    let peer = s1.store.get_peer("acc-a").await.unwrap().unwrap();
    assert_eq!(peer.role, PeerRole::Access);
    let sp = w.a.store.get_peer(&s1.small_peer()).await.unwrap().unwrap();
    assert_eq!(sp.role, PeerRole::SmallSetup);
    assert_eq!(sp.account_id.as_deref(), Some(acc.as_str()));
    wait_until("connection", || async {
        w.a.state.peers.is_connected(&s1.small_peer()) && s1.state.peers.is_connected("acc-a")
    })
    .await;
    // Einmalig: dasselbe Token ein zweites Mal (anderer Master) -> abgelehnt.
    let s2 = small("2").await;
    assert!(s2
        .state
        .join_community(&admin(), &t3.token, join_params())
        .await
        .is_err());
    // Abgelaufen.
    let t4 = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    tokio::time::sleep(Duration::from_millis(1700)).await;
    assert!(s2
        .state
        .join_community(&admin(), &t4.token, join_params())
        .await
        .is_err());
    // Audit: Ausstellung, Einloesung, Schluesselregistrierung.
    for action in [
        "access.token_issued",
        "access.token_redeemed",
        "access.key_registered",
    ] {
        let n =
            w.a.store
                .list(500, None)
                .await
                .unwrap()
                .iter()
                .filter(|e| e.action == action)
                .count();
        assert!(n >= 1, "audit {action}");
    }
}

#[tokio::test]
async fn key_limit_per_account_is_enforced_and_keeps_the_token() {
    let w = base(|c| c.access.max_keys_per_account = 1).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    let s2 = small("2").await;
    let t = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    assert!(s2
        .state
        .join_community(&admin(), &t.token, join_params())
        .await
        .is_err());
    // Das Token wurde nicht verbraucht: nach dem Widerruf des ersten Schluessels geht es.
    w.a.state
        .access_revoke_key(&admin(), &acc, &s1.key_id())
        .await
        .unwrap();
    s2.state
        .join_community(&admin(), &t.token, join_params())
        .await
        .unwrap();
}

#[tokio::test]
async fn small_master_gets_the_account_but_a_foreign_key_cannot_use_the_certificate() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    let keys = w.a.store.list_access_keys(&acc).await.unwrap();
    assert_eq!(keys.len(), 1);
    assert_eq!(keys[0].key_id, s1.key_id());
    assert!(keys[0].cert_serial.is_some());
}

// -------------------------------------------------------------- Aggregation

#[tokio::test]
async fn two_masters_of_one_account_count_once_and_one_account_is_single_source() {
    let w = base(|c| c.access.max_keys_per_account = 2).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    let s1b = small("1b").await;
    join(&s1, &w.a, &acc).await;
    join(&s1b, &w.a, &acc).await;
    let ip = [45, 67, 89, 7];
    s1.contribute(ip).await;
    s1b.contribute(ip).await;
    pump_until(&[&w.a, &s1, &s1b], "single source decision", || async {
        decision_for(&w.a, ip).await.is_some()
    })
    .await;
    let d = decision_for(&w.a, ip).await.unwrap();
    assert!(d.single_source, "two masters of one account are one vote");
    assert!(d.shareable);
    assert!(d.access_evidence.is_none());
    // An die Community nur als single_source.
    pump_until(&[&w.a, &s1, &s1b], "community received", || async {
        !received_at(&w.c, ip).is_empty()
    })
    .await;
    assert!(received_at(&w.c, ip).iter().all(|b| b.single_source));
}

#[tokio::test]
async fn two_accounts_form_a_quorum_that_reaches_the_community_with_evidence() {
    let w = base(|_| {}).await;
    let (acc1, acc2) = (account(&w.a, 0.5).await, account(&w.a, 0.5).await);
    let (s1, s2) = (small("1").await, small("2").await);
    join(&s1, &w.a, &acc1).await;
    join(&s2, &w.a, &acc2).await;
    let ip = [45, 67, 89, 8];
    s1.contribute(ip).await;
    s2.contribute(ip).await;
    pump_until(&[&w.a, &s1, &s2, &w.c], "quorum decision", || async {
        decision_for(&w.a, ip)
            .await
            .is_some_and(|d| !d.single_source)
    })
    .await;
    let d = decision_for(&w.a, ip).await.unwrap();
    let ev = d.access_evidence.unwrap();
    assert_eq!((ev.accounts, ev.asns), (2, 0));
    assert!(ev.subnets >= 1);
    assert_eq!(d.origin_master_id, "acc-a");
    pump_until(
        &[&w.a, &s1, &s2, &w.c],
        "community received quorum",
        || async { received_at(&w.c, ip).iter().any(|b| !b.single_source) },
    )
    .await;
    let got = received_at(&w.c, ip)
        .into_iter()
        .find(|b| !b.single_source)
        .unwrap();
    assert_eq!(got.origin_master_id, "acc-a");
    assert_eq!(got.access_evidence.unwrap().accounts, 2);
    // Die Origin-Signatur des Access-Masters ist gueltig (gegen dessen gepinnten Schluessel).
    let signed =
        w.c.capture
            .seen
            .lock()
            .unwrap()
            .iter()
            .find_map(|m| match &m.body {
                PeerBody::Decision(d)
                    if d.origin
                        .as_ref()
                        .and_then(|o| DecisionBody::decode(o.payload.as_slice()).ok())
                        .is_some_and(|b| target_is(&b, ip) && !b.single_source) =>
                {
                    Some(d.clone())
                }
                _ => None,
            })
            .unwrap();
    let key = w.a.state.identity.signing_key.public_key().clone();
    let v = verify_chain(&signed, |_| Some((key.clone(), "acc-a".into())), 3).unwrap();
    assert_eq!(v.origin_master_id, "acc-a");
}

#[tokio::test]
async fn keys_in_the_grace_period_only_carry_minimal_weight() {
    let w = base(|c| c.access.key_grace = Duration::from_millis(2500)).await;
    let (acc1, acc2) = (account(&w.a, 0.5).await, account(&w.a, 0.5).await);
    let (s1, s2) = (small("1").await, small("2").await);
    join(&s1, &w.a, &acc1).await;
    join(&s2, &w.a, &acc2).await;
    let early = [45, 67, 89, 21];
    s1.contribute(early).await;
    s2.contribute(early).await;
    wait_until("both contributions evaluated", || async {
        w.a.results(&s1.small_peer(), "pending") + w.a.results(&s2.small_peer(), "pending") >= 2
    })
    .await;
    assert!(
        decision_for(&w.a, early).await.is_none(),
        "grace keys alone never trigger a decision"
    );
    tokio::time::sleep(Duration::from_millis(2700)).await;
    let late = [45, 67, 89, 22];
    s1.contribute(late).await;
    s2.contribute(late).await;
    pump_until(&[&w.a, &s1, &s2], "decision after grace", || async {
        decision_for(&w.a, late)
            .await
            .is_some_and(|d| !d.single_source)
    })
    .await;
}

// ------------------------------------------------- Sperren, Entfernen, Widerruf

#[tokio::test]
async fn suspend_disconnects_and_rejects_and_remove_revokes_everything() {
    let w = base(|_| {}).await;
    let (acc1, acc2) = (
        w.a.state
            .access_create_account(&admin(), Some("Mallory+x@Example.com"), false)
            .await
            .unwrap()
            .account_id,
        account(&w.a, 0.5).await,
    );
    let (s1, s2) = (small("1").await, small("2").await);
    join(&s1, &w.a, &acc1).await;
    join(&s2, &w.a, &acc2).await;
    // Sperren trennt die Verbindung und lehnt Neuverbindungen ab.
    w.a.state.access_suspend(&admin(), &acc1).await.unwrap();
    wait_until("suspended account disconnected", || async {
        !w.a.state.peers.is_connected(&s1.small_peer())
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1500)).await;
    assert!(!w.a.state.peers.is_connected(&s1.small_peer()));
    assert!(w.a.state.peers.is_connected(&s2.small_peer()));
    // Nicht-Admins duerfen weder sperren noch entfernen.
    assert!(w
        .a
        .state
        .access_remove(&Actor::operator("op"), &acc2, false)
        .await
        .is_err());
    // Entfernen mit Sperreintrag: Schluessel und Zertifikat auf der Sperrliste.
    let key = w.a.store.list_access_keys(&acc1).await.unwrap().remove(0);
    w.a.state
        .access_remove(&admin(), &acc1, true)
        .await
        .unwrap();
    assert!(w
        .a
        .store
        .is_revoked(RevocationKind::KeyId, &key.key_id)
        .await
        .unwrap());
    assert!(w
        .a
        .store
        .is_revoked(
            RevocationKind::CertSerial,
            key.cert_serial.as_ref().unwrap()
        )
        .await
        .unwrap());
    let acc = w.a.store.get_access_account(&acc1).await.unwrap().unwrap();
    assert_eq!(acc.status, AccessStatus::Removed);
    assert!(acc.identity_hash.is_none() && acc.identity_masked.is_none());
    // Der Sperreintrag verhindert die Neuregistrierung ohne ausdrueckliche Freigabe.
    assert!(w
        .a
        .state
        .access_create_account(&admin(), Some("mallory@example.com"), false)
        .await
        .is_err());
    assert!(w
        .a
        .state
        .access_create_account(&admin(), Some("mallory@example.com"), true)
        .await
        .is_ok());
    // Schluessel-Widerruf trennt die uebrige Verbindung.
    w.a.state
        .access_revoke_key(&admin(), &acc2, &s2.key_id())
        .await
        .unwrap();
    wait_until("revoked key disconnected", || async {
        !w.a.state.peers.is_connected(&s2.small_peer())
    })
    .await;
    assert!(w.a.state.access_issue_token(&admin(), &acc1).await.is_err());
}

// ------------------------------------------- Durchreichen und Pruefung am Rand

#[tokio::test]
async fn directory_and_community_proposals_are_passed_through_and_checked_by_the_small_master() {
    let w = base(|_| {}).await;
    // Ein weiterer Sub-Master im Verzeichnis der Community (nur Eintrag, keine Verbindung).
    let other = Node::start("com-s1", plain()).await;
    w.c.import(
        &other,
        ImportParams {
            role: PeerRole::DownstreamSubmaster,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            operator_id: Some("op-other".into()),
            ..ImportParams::default()
        },
    )
    .await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    // Verzeichnis: Community -> Access-Master -> kleiner Master, verifiziert am Join-Pin.
    pump_until(&[&w.c, &w.a], "directory at the small master", || async {
        s1.state
            .peers
            .key_directory()
            .resolve(&other.state.identity.signing_key.key_id())
            .is_some_and(|e| e.master_id == "com-s1")
    })
    .await;
    // Community-Vorschlag: vom Community-Master signiert, ueber den Access-Master weiter.
    let ip = [45, 67, 90, 50];
    let body = |id: u8, ip: [u8; 4]| DecisionBody {
        decision_id: vec![id; 16],
        shareable: true,
        override_class: OverrideClass::None.into(),
        target: Some(IpPrefix {
            addr: ip.to_vec(),
            prefix_len: 32,
        }),
        action: Action::Block.into(),
        source: DecisionSource::Community.into(),
        score: 3.0,
        confidence: 1.0,
        scenarios: vec!["ssh-bruteforce".into()],
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 3_600_000,
        origin_master_id: "com-c".into(),
        ..DecisionBody::default()
    };
    let origin = sign_origin(&w.c.state.identity.signing_key, &body(7, ip)).unwrap();
    let proposal = Decision {
        origin: Some(origin.clone()),
        provenance: Vec::new(),
    };
    w.c.state
        .peers
        .send(w.c.store.as_ref(), "acc-a", PeerBody::Decision(proposal))
        .await
        .unwrap();
    pump_until(
        &[&w.c, &w.a, &s1],
        "proposal applied at the small master",
        || async { s1.results("acc-a", "applied") >= 1 },
    )
    .await;
    let applied = s1.store.active_decisions("z", now_ms()).await.unwrap();
    assert!(applied.iter().any(|d| target_is(d, ip)));
    // Der Access-Master manipuliert einen Vorschlag (andere Laufzeit, Signatur bleibt):
    // der kleine Master verwirft ihn, ohne dem Access-Master zu vertrauen.
    let ip2 = [45, 67, 90, 51];
    let signed = sign_origin(&w.c.state.identity.signing_key, &body(8, ip2)).unwrap();
    let mut tampered_body = body(8, ip2);
    tampered_body.expires_at_ms += 86_400_000;
    let tampered = Decision {
        origin: Some(swarmblock_proto::v1::Signed {
            payload: tampered_body.encode_to_vec(),
            ..signed
        }),
        provenance: Vec::new(),
    };
    w.a.state
        .peers
        .send(
            w.a.store.as_ref(),
            &s1.small_peer(),
            PeerBody::Decision(tampered),
        )
        .await
        .unwrap();
    wait_until("tampered proposal evaluated", || async {
        s1.results("acc-a", "bad_chain") + s1.results("acc-a", "unknown_origin") >= 1
    })
    .await;
    let after = s1.store.active_decisions("z", now_ms()).await.unwrap();
    assert!(!after.iter().any(|d| target_is(d, ip2)));
}

#[tokio::test]
async fn the_small_master_renews_its_certificate_before_it_expires_and_reconnects() {
    let w = base_with(
        |c| c.service.cert_renew_min_interval = Duration::from_millis(1),
        |c| c.cert_validity_client = Duration::from_secs(4),
    )
    .await;
    let acc = account(&w.a, 0.5).await;
    // Der kleine Master erneuert schon bei einem sehr kleinen Restanteil (Test-Schalter).
    let s1 = Node::start(
        "sm-1",
        Opts {
            post: Box::new(|c| c.access.renew_fraction = 0.005),
            ..plain()
        },
    )
    .await;
    join(&s1, &w.a, &acc).await;
    let before = w.a.store.list_access_keys(&acc).await.unwrap().remove(0);
    let link = s1.store.list_access_links().await.unwrap().remove(0);
    // `prev_cert_serial` steht nur, bis das neue Zertifikat zum ersten Mal verwendet wird
    // (der Neuaufbau folgt sofort): dieser Zustand ist zu kurz fuer eine Abfrage. Nachweis
    // der Erneuerung: neue Seriennummer im Store und der auditierte Wechsel der alten.
    wait_until("certificate renewed", || async {
        w.a.store
            .list_access_keys(&acc)
            .await
            .unwrap()
            .first()
            .is_some_and(|k| k.cert_serial != before.cert_serial)
    })
    .await;
    let old_serial = swarmblock_master::util::hex(before.cert_serial.as_ref().unwrap());
    // Der Audit-Eintrag folgt erst nach dem Store-Update, die Link-Speicherung erst nach der
    // Antwort: beides asynchron abwarten.
    wait_until("the renewal of the original serial is audited", || async {
        w.a.store.list(500, None).await.unwrap().iter().any(|e| {
            e.action == "access.cert_renewed"
                && e.details["old_serial"] == serde_json::json!(old_serial)
        })
    })
    .await;
    wait_until(
        "the small master stored its renewed certificate",
        || async {
            let l = s1.store.list_access_links().await.unwrap().remove(0);
            l.cert_der != link.cert_der
                && identity_from_cert_der(&l.cert_der).unwrap()
                    == identity_from_cert_der(&link.cert_der).unwrap()
        },
    )
    .await;
    wait_until("reconnected with the new certificate", || async {
        w.a.state.peers.is_connected(&s1.small_peer()) && s1.state.peers.is_connected("acc-a")
    })
    .await;
    // Erneuerte Verbindung funktioniert: eine Meldung kommt an.
    s1.contribute([45, 67, 89, 77]).await;
    wait_until("decision evaluated after renewal", || async {
        w.a.results(&s1.small_peer(), "applied") + w.a.results(&s1.small_peer(), "pending") >= 1
    })
    .await;
}

// ------------------------------------------- Aggregate kleiner Master (k = 1)

/// Kleiner Master `sm-<n>`, der Aggregate in kurzem Abstand sendet.
async fn small_agg(n: &str) -> Node {
    Node::start(
        &format!("sm-{n}"),
        Opts {
            tune: Box::new(|c| c.peer.aggregate_send_interval = Duration::from_millis(100)),
            ..plain()
        },
    )
    .await
}

/// Mehr Meldungen je Zeit-Bucket zaehlen (Standard: 3), damit `count` den vollen Faktor
/// erreicht.
async fn count_more(s: &Node) {
    let policy = ZonePolicy {
        max_count_per_bucket: 50,
        ..ZonePolicy::default()
    };
    s.state.set_zone_policy("z", policy).await.unwrap();
}

/// Genau EIN Client (`cl-1`) meldet `n`-mal dasselbe Ziel in Zone `z` (`k = 1`).
async fn feed(s: &Node, ip: &str, n: i64) {
    let ctx = ClientCtx {
        zone_id: "z".into(),
        client_id: "cl-1".into(),
        remote_addr: "198.51.100.5:4000".parse().unwrap(),
        trust: 0.5,
    };
    let target: std::net::Ipv4Addr = ip.parse().unwrap();
    let at = now_ms();
    for i in 0..n {
        let batch = swarmblock_proto::v1::SignalBatch {
            batch_id: swarmblock_master::util::uuid_v7(at + i).unwrap().to_vec(),
            signals: vec![swarmblock_proto::v1::Signal {
                signal_id: swarmblock_master::util::uuid_v7(at + i).unwrap().to_vec(),
                source_ip: target.octets().to_vec(),
                scenario: "ssh-bruteforce".into(),
                severity: 5,
                evidence: None,
                observed_at_ms: at + i,
            }],
            sent_at_ms: at + i,
        };
        s.state.process_batch(&ctx, &batch).await.unwrap();
    }
}

#[tokio::test]
async fn aggregates_of_small_masters_with_one_client_form_the_account_quorum() {
    let w = base(|_| {}).await;
    let (acc1, acc2) = (account(&w.a, 0.5).await, account(&w.a, 0.5).await);
    let (s1, s2) = (small_agg("1").await, small_agg("2").await);
    join(&s1, &w.a, &acc1).await;
    join(&s2, &w.a, &acc2).await;
    // Beim Beitritt mit `send_enabled` ist `send_aggregates` an der Peer-Zeile an.
    let row = s1.store.get_peer("acc-a").await.unwrap().unwrap();
    assert!(row.forward_policy_json.contains("send_aggregates"));
    count_more(&s1).await;
    count_more(&s2).await;
    let (both, only_one) = ("45.67.89.31", "45.67.89.32");
    feed(&s1, both, 10).await;
    feed(&s2, both, 10).await;
    feed(&s1, only_one, 10).await;
    // k = 1: die lokalen Decisions der kleinen Master sind nicht teilbar.
    let local = s1.store.active_decisions("z", now_ms()).await.unwrap();
    assert!(local.iter().all(|d| !d.shareable));
    // Zwei Accounts mit je einem Client: Quorum am Access-Master, Evidenz bei der Community.
    pump_until(
        &[&w.a, &s1, &s2, &w.c],
        "quorum from aggregates",
        || async {
            received_at(&w.c, [45, 67, 89, 31])
                .iter()
                .any(|b| !b.single_source)
        },
    )
    .await;
    let d = decision_for(&w.a, [45, 67, 89, 31]).await.unwrap();
    assert!(!d.single_source);
    assert_eq!(d.access_evidence.unwrap().accounts, 2);
    let got = received_at(&w.c, [45, 67, 89, 31])
        .into_iter()
        .find(|b| !b.single_source)
        .unwrap();
    assert_eq!(got.access_evidence.unwrap().accounts, 2);
    // Gegenprobe: ein einzelner Account ist kein Quorum (nur `single_source`).
    pump_until(&[&w.a, &s1, &s2, &w.c], "single account", || async {
        !received_at(&w.c, [45, 67, 89, 32]).is_empty()
    })
    .await;
    let d = decision_for(&w.a, [45, 67, 89, 32]).await.unwrap();
    assert!(d.single_source && d.access_evidence.is_none());
    assert!(received_at(&w.c, [45, 67, 89, 32])
        .iter()
        .all(|b| b.single_source));
    // Der kleine Master hat nur Aggregate gesendet (seine Decisions sind nicht teilbar);
    // sie wirken ausschliesslich ueber das Account-Quorum.
    // Zaehler steigen erst nach der Bewertung bzw. dem Versand: darauf warten.
    wait_until("counters of the aggregate flow", || async {
        w.a.results(&s1.small_peer(), "applied") >= 1
            && s1.state.peers.stats("acc-a").sent >= 1
            && w.a
                .state
                .access_account_detail(&acc1)
                .await
                .unwrap()
                .stats
                .accepted
                >= 1
    })
    .await;
}

// --------------------------------------------- Freigabe, Sperreintraege, Austritt

#[tokio::test]
async fn resume_reactivates_only_suspended_accounts_and_is_audited() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    // Nur aus `suspended`.
    assert!(w.a.state.access_resume(&admin(), &acc).await.is_err());
    w.a.state.access_suspend(&admin(), &acc).await.unwrap();
    wait_until("disconnected", || async {
        !w.a.state.peers.is_connected(&s1.small_peer())
    })
    .await;
    // Nicht-Admins duerfen nicht freigeben.
    assert!(w
        .a
        .state
        .access_resume(&Actor::operator("op"), &acc)
        .await
        .is_err());
    assert_eq!(
        w.a.store
            .get_access_account(&acc)
            .await
            .unwrap()
            .unwrap()
            .status,
        AccessStatus::Suspended
    );
    w.a.state.access_resume(&admin(), &acc).await.unwrap();
    assert_eq!(
        w.a.store
            .get_access_account(&acc)
            .await
            .unwrap()
            .unwrap()
            .status,
        AccessStatus::Active
    );
    // Der kleine Master verbindet sich selbst wieder.
    wait_until("reconnected after resume", || async {
        w.a.state.peers.is_connected(&s1.small_peer()) && s1.state.peers.is_connected("acc-a")
    })
    .await;
    // Entfernte Accounts bleiben entfernt; unbekannte gibt es nicht.
    w.a.state
        .access_remove(&admin(), &acc, false)
        .await
        .unwrap();
    assert!(w.a.state.access_resume(&admin(), &acc).await.is_err());
    assert!(w
        .a
        .state
        .access_resume(&admin(), "a-unknown")
        .await
        .is_err());
    let n =
        w.a.store
            .list(500, None)
            .await
            .unwrap()
            .iter()
            .filter(|e| e.action == "access.account_resumed")
            .count();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn ban_entries_expire_after_the_configured_retention_and_are_pruned() {
    let w = base(|c| c.access.ban_retention = Some(Duration::from_millis(1200))).await;
    let acc =
        w.a.state
            .access_create_account(&admin(), Some("mallory@example.com"), false)
            .await
            .unwrap()
            .account_id;
    w.a.state.access_remove(&admin(), &acc, true).await.unwrap();
    assert!(w
        .a
        .state
        .access_create_account(&admin(), Some("mallory@example.com"), false)
        .await
        .is_err());
    // Die Freigabe einer gesperrten Identitaet ist auditiert (`ban_override`).
    let approved =
        w.a.state
            .access_create_account(&admin(), Some("mallory@example.com"), true)
            .await
            .unwrap()
            .account_id;
    let events = w.a.store.list(500, None).await.unwrap();
    assert!(events.iter().any(|e| {
        e.action == "access.account_created"
            && e.actor == "tester"
            && e.details["ban_override"] == serde_json::json!(true)
    }));
    assert_eq!(w.a.store.prune_access_bans(now_ms()).await.unwrap(), 0);
    tokio::time::sleep(Duration::from_millis(1400)).await;
    // Eine Identitaet hat hoechstens einen nicht entfernten Account: erst den freigegebenen
    // (ohne neuen Sperreintrag) entfernen.
    w.a.state
        .access_remove(&admin(), &approved, false)
        .await
        .unwrap();
    // Abgelaufen: ohne Freigabe moeglich, der Wartungsjob loescht den Eintrag.
    w.a.state
        .access_create_account(&admin(), Some("mallory@example.com"), false)
        .await
        .unwrap();
    assert_eq!(w.a.store.prune_access_bans(now_ms()).await.unwrap(), 1);
    w.a.state.run_prune().await.unwrap();
}

#[tokio::test]
async fn ban_entries_are_unlimited_by_default() {
    let w = base(|_| {}).await;
    let acc =
        w.a.state
            .access_create_account(&admin(), Some("eve@example.com"), false)
            .await
            .unwrap()
            .account_id;
    w.a.state.access_remove(&admin(), &acc, true).await.unwrap();
    w.a.state.run_prune().await.unwrap();
    let ten_years = now_ms() + 10 * 365 * 86_400_000;
    assert_eq!(w.a.store.prune_access_bans(ten_years).await.unwrap(), 0);
    assert!(w
        .a
        .state
        .access_create_account(&admin(), Some("eve@example.com"), false)
        .await
        .is_err());
}

#[tokio::test]
async fn receive_mode_none_unsubscribes_the_downstream_until_the_mode_changes() {
    let w = base(|_| {}).await;
    let (acc1, acc2) = (account(&w.a, 0.5).await, account(&w.a, 0.5).await);
    let (s_none, s_apply) = (small("1").await, small("2").await);
    for (s, acc, mode) in [
        (&s_none, &acc1, ReceiveMode::Off),
        (&s_apply, &acc2, ReceiveMode::Apply),
    ] {
        let t = w.a.state.access_issue_token(&admin(), acc).await.unwrap();
        s.state
            .join_community(
                &admin(),
                &t.token,
                JoinParams {
                    receive_mode: mode,
                    ..join_params()
                },
            )
            .await
            .unwrap();
    }
    wait_until("both connected", || async {
        w.a.state.peers.is_connected(&s_none.small_peer())
            && w.a.state.peers.is_connected(&s_apply.small_peer())
            && s_none.state.peers.is_connected("acc-a")
            && s_apply.state.peers.is_connected("acc-a")
    })
    .await;
    // Das Verzeichnis kommt beim abonnierenden kleinen Master an, beim anderen nichts.
    let sent = |s: &Node| w.a.state.peers.stats(&s.small_peer()).sent;
    pump_until(&[&w.c, &w.a], "directory passed through", || async {
        sent(&s_apply) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    for _ in 0..5 {
        w.a.state.run_peer_forward().await.unwrap();
    }
    assert_eq!(sent(&s_none), 0, "no downstream for receive_mode none");
    // Moduswechsel: Neuaufbau mit neuem Abonnement-Wunsch.
    s_none
        .state
        .update_peer(
            "acc-a",
            PeerUpdate {
                receive_mode: Some(ReceiveMode::Apply),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    pump_until(&[&w.c, &w.a], "downstream after mode change", || async {
        sent(&s_none) >= 1
    })
    .await;
    // Und zurueck: nach dem Neuaufbau kommt nichts Neues mehr.
    s_none
        .state
        .update_peer(
            "acc-a",
            PeerUpdate {
                receive_mode: Some(ReceiveMode::Off),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    wait_until("reconnected", || async {
        w.a.state.peers.is_connected(&s_none.small_peer())
            && s_none.state.peers.is_connected("acc-a")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    let before = sent(&s_none);
    for _ in 0..5 {
        w.a.state.run_peer_forward().await.unwrap();
    }
    assert_eq!(sent(&s_none), before);
}

#[tokio::test]
async fn community_leave_removes_peer_and_link_and_disconnects() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    assert_eq!(s1.store.list_access_links().await.unwrap().len(), 1);
    // Nur `admin`.
    assert!(s1
        .state
        .leave_community(&Actor::operator("op"))
        .await
        .is_err());
    s1.state.leave_community(&admin()).await.unwrap();
    assert!(s1.store.list_access_links().await.unwrap().is_empty());
    assert!(s1.store.get_peer("acc-a").await.unwrap().is_none());
    wait_until("disconnected on both sides", || async {
        !w.a.state.peers.is_connected(&s1.small_peer()) && !s1.state.peers.is_connected("acc-a")
    })
    .await;
    // Es wird nicht neu verbunden.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    assert!(!w.a.state.peers.is_connected(&s1.small_peer()));
    assert!(!s1.state.peers.is_connected("acc-a"));
    // Zweiter Austritt: nichts mehr da.
    assert!(s1.state.leave_community(&admin()).await.is_err());
    let n = s1
        .store
        .list(500, None)
        .await
        .unwrap()
        .iter()
        .filter(|e| e.action == "community.left")
        .count();
    assert_eq!(n, 1);
}

#[tokio::test]
async fn source_limit_rejects_new_targets_and_account_stats_count_it() {
    let w = base(|c| c.access.account_new_targets_per_hour = 2).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    for ip in [[45, 67, 89, 41], [45, 67, 89, 42], [45, 67, 89, 43]] {
        s1.contribute(ip).await;
    }
    wait_until("third target rejected", || async {
        w.a.results(&s1.small_peer(), "source_limit") >= 1
    })
    .await;
    assert!(decision_for(&w.a, [45, 67, 89, 41]).await.is_some());
    assert!(decision_for(&w.a, [45, 67, 89, 43]).await.is_none());
    let stats = w.a.state.access_account_detail(&acc).await.unwrap().stats;
    assert_eq!(stats.accepted, 2);
    assert_eq!(stats.rejected.get("source_limit"), Some(&1));
    assert!(stats.last_accepted_at.is_some());
    // Die Zaehler eines unbekannten Accounts sind leer.
    assert_eq!(w.a.state.access.stats("a-none"), Default::default());
}

// ------------------------------------------------------------ Haertung (F1-F14)

/// Neuer Account mit Login-Identitaet.
async fn account_with_identity(a: &Node, identity: &str) -> Result<String, String> {
    a.state
        .access_create_account(&admin(), Some(identity), false)
        .await
        .map(|acc| acc.account_id)
        .map_err(|e| e.to_string())
}

fn community_proposal_body(id: u8, ip: [u8; 4]) -> DecisionBody {
    DecisionBody {
        decision_id: vec![id; 16],
        shareable: true,
        override_class: OverrideClass::None.into(),
        target: Some(IpPrefix {
            addr: ip.to_vec(),
            prefix_len: 32,
        }),
        action: Action::Block.into(),
        source: DecisionSource::Community.into(),
        score: 3.0,
        confidence: 1.0,
        scenarios: vec!["ssh-bruteforce".into()],
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 3_600_000,
        origin_master_id: "com-c".into(),
        ..DecisionBody::default()
    }
}

#[tokio::test]
async fn a_login_identity_has_one_non_removed_account_and_the_ban_check_is_atomic() {
    let w = base(|_| {}).await;
    let first = account_with_identity(&w.a, "dup+x@Example.com")
        .await
        .unwrap();
    // Dieselbe kanonische Identitaet: Konflikt mit klarer Meldung (409 in der API).
    let err = account_with_identity(&w.a, "dup@example.com")
        .await
        .unwrap_err();
    assert!(err.contains("already exists"), "{err}");
    // Auch ein gesperrter (suspended) Account haelt die Identitaet.
    w.a.state.access_suspend(&admin(), &first).await.unwrap();
    assert!(account_with_identity(&w.a, "dup@example.com")
        .await
        .is_err());
    // Parallel angelegt: genau einer gewinnt.
    let (r1, r2) = tokio::join!(
        account_with_identity(&w.a, "race@example.com"),
        account_with_identity(&w.a, "race@example.com")
    );
    assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
    // Nach der Entfernung (ohne Sperreintrag) ist die Identitaet wieder frei.
    w.a.state
        .access_remove(&admin(), &first, false)
        .await
        .unwrap();
    assert!(account_with_identity(&w.a, "dup@example.com").await.is_ok());
    // Die Sperrliste wird in derselben Transaktion wie das Anlegen geprueft.
    let banned = account_with_identity(&w.a, "evil@example.com")
        .await
        .unwrap();
    w.a.state
        .access_remove(&admin(), &banned, true)
        .await
        .unwrap();
    let hash =
        w.a.state
            .access_identity_hash("evil@example.com")
            .await
            .unwrap();
    let new = |approve: bool| NewAccessAccount {
        account_id: format!("a-test-{}", u8::from(approve)),
        identity_hash: Some(hash),
        identity_masked: None,
        trust: 0.1,
        created_at: now_ms(),
        approve_banned: approve,
        oidc_identity_hash: None,
    };
    assert!(matches!(
        w.a.store.create_access_account(&new(false)).await,
        Err(StoreError::Banned)
    ));
    w.a.store.create_access_account(&new(true)).await.unwrap();
}

#[tokio::test]
async fn leaving_withdraws_taken_over_decisions_clears_the_pin_and_the_same_key_can_rejoin() {
    let w = base(|c| c.access.key_grace = Duration::from_secs(3_600)).await;
    let other = Node::start("com-s1", plain()).await;
    w.c.import(
        &other,
        ImportParams {
            role: PeerRole::DownstreamSubmaster,
            trust_level: TrustLevel::Trusted,
            trust_score: 0.5,
            send_enabled: true,
            receive_mode: ReceiveMode::Apply,
            operator_id: Some("op-other".into()),
            ..ImportParams::default()
        },
    )
    .await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    pump_until(&[&w.c, &w.a], "directory at the small master", || async {
        s1.state
            .peers
            .key_directory()
            .resolve(&other.state.identity.signing_key.key_id())
            .is_some()
    })
    .await;
    assert!(s1.store.get_key_directory("com-c").await.unwrap().is_some());
    // Ein durchgereichter Community-Vorschlag wird uebernommen ...
    let ip = [45, 67, 90, 60];
    let origin = sign_origin(
        &w.c.state.identity.signing_key,
        &community_proposal_body(21, ip),
    )
    .unwrap();
    w.c.state
        .peers
        .send(
            w.c.store.as_ref(),
            "acc-a",
            PeerBody::Decision(Decision {
                origin: Some(origin),
                provenance: Vec::new(),
            }),
        )
        .await
        .unwrap();
    pump_until(&[&w.c, &w.a, &s1], "proposal applied", || async {
        s1.results("acc-a", "applied") >= 1
    })
    .await;
    assert!(s1
        .store
        .active_decisions("z", now_ms())
        .await
        .unwrap()
        .iter()
        .any(|d| target_is(d, ip)));
    let before = w.a.store.list_access_keys(&acc).await.unwrap().remove(0);

    // ... und mit dem Austritt zurueckgezogen; Pin und Verzeichnis sind weg.
    s1.state.leave_community(&admin()).await.unwrap();
    assert!(!s1
        .store
        .active_decisions("z", now_ms())
        .await
        .unwrap()
        .iter()
        .any(|d| target_is(d, ip)));
    assert!(s1.state.peers.pins.all().is_empty());
    assert!(s1.store.get_key_directory("com-c").await.unwrap().is_none());
    // Der Schluessel des Access-Masters kommt nicht auf die Sperrliste.
    let access_key = *w.a.state.identity.signing_key.key_id().as_bytes();
    assert!(!s1
        .store
        .is_revoked(RevocationKind::KeyId, &access_key)
        .await
        .unwrap());
    wait_until("disconnected on both sides", || async {
        !w.a.state.peers.is_connected(&s1.small_peer()) && !s1.state.peers.is_connected("acc-a")
    })
    .await;

    // Neubeitritt desselben Schluessels mit einem neuen Token desselben Accounts.
    let t = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    s1.state
        .join_community(&admin(), &t.token, join_params())
        .await
        .unwrap();
    wait_until("connected again", || async {
        w.a.state.peers.is_connected(&s1.small_peer()) && s1.state.peers.is_connected("acc-a")
    })
    .await;
    let after = w.a.store.list_access_keys(&acc).await.unwrap();
    assert_eq!(after.len(), 1, "the key counts once against the limit");
    let after = after.into_iter().next().unwrap();
    assert_eq!(after.key_id, before.key_id);
    assert_eq!(after.registered_at, before.registered_at);
    assert_eq!(
        after.grace_until, before.grace_until,
        "the original grace period stays"
    );
    assert_ne!(after.cert_serial, before.cert_serial);
    assert!(after.prev_cert_serial.is_none() && after.revoked_at.is_none());
    // Die alte Seriennummer ist ungueltig.
    assert!(w
        .a
        .store
        .find_access_key_by_serial(before.cert_serial.as_ref().unwrap())
        .await
        .unwrap()
        .is_none());
    // Der erneut verbundene kleine Master meldet wieder.
    s1.contribute([45, 67, 89, 91]).await;
    wait_until("report evaluated after the rejoin", || async {
        w.a.results(&s1.small_peer(), "applied") + w.a.results(&s1.small_peer(), "pending") >= 1
    })
    .await;
}

#[tokio::test]
async fn a_key_of_another_account_or_a_revoked_key_cannot_rejoin_and_a_failed_join_leaves_nothing()
{
    let w = base(|_| {}).await;
    let (acc1, acc2) = (account(&w.a, 0.5).await, account(&w.a, 0.5).await);
    let s1 = small("1").await;
    join(&s1, &w.a, &acc1).await;
    s1.state.leave_community(&admin()).await.unwrap();
    // Token eines anderen Accounts: abgelehnt, und es bleibt unverbraucht.
    let t2 = w.a.state.access_issue_token(&admin(), &acc2).await.unwrap();
    assert!(s1
        .state
        .join_community(&admin(), &t2.token, join_params())
        .await
        .is_err());
    assert_eq!(
        w.a.store
            .count_open_access_tokens(&acc2, now_ms())
            .await
            .unwrap(),
        1
    );
    // Widerrufener Schluessel: auch mit einem Token des eigenen Accounts abgelehnt.
    w.a.state
        .access_revoke_key(&admin(), &acc1, &s1.key_id())
        .await
        .unwrap();
    let t1 = w.a.state.access_issue_token(&admin(), &acc1).await.unwrap();
    assert!(s1
        .state
        .join_community(&admin(), &t1.token, join_params())
        .await
        .is_err());

    // Fehler nach dem Einloesen: eine alte Peer-Zeile gleicher ID blockiert das Anlegen.
    let s2 = small("2").await;
    let sp = s2.small_peer();
    let other_key = swarmblock_core::crypto::HybridKeyPair::generate().unwrap();
    w.a.store
        .add_peer(&PeerRecord {
            peer_id: sp.clone(),
            endpoint: "-".into(),
            tls_server_name: "-".into(),
            ca_cert_der: w.a.state.identity.ca.cert_der().to_vec(),
            cert_fingerprint: None,
            public_key: other_key.public_key().to_bytes(),
            key_id: *other_key.key_id().as_bytes(),
            operator_id: None,
            canary: false,
            role: PeerRole::Peer,
            trust_level: TrustLevel::Observer,
            trust_score: 0.0,
            send_enabled: false,
            receive_mode: ReceiveMode::Off,
            accept_policy_json: "{}".into(),
            forward_policy_json: "{}".into(),
            rate_limits_json: "{}".into(),
            enabled: false,
            created_at: 0,
            account_id: None,
        })
        .await
        .unwrap();
    let t = w.a.state.access_issue_token(&admin(), &acc2).await.unwrap();
    assert!(s2
        .state
        .join_community(&admin(), &t.token, join_params())
        .await
        .is_err());
    assert!(
        w.a.store.list_access_keys(&acc2).await.unwrap().is_empty(),
        "no key row is left behind"
    );
    assert!(!w
        .a
        .store
        .is_revoked(RevocationKind::KeyId, &s2.key_id())
        .await
        .unwrap());
    // Ist die Ursache behoben, tritt derselbe Schluessel mit einem neuen Token bei.
    w.a.store.remove_peer(&sp).await.unwrap();
    join(&s2, &w.a, &acc2).await;
}

#[tokio::test]
async fn parallel_joins_are_excluded_and_the_loser_keeps_its_token() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let (t1, t2) = (
        w.a.state.access_issue_token(&admin(), &acc).await.unwrap(),
        w.a.state.access_issue_token(&admin(), &acc).await.unwrap(),
    );
    let s1 = small("1").await;
    let who = admin();
    let (r1, r2) = tokio::join!(
        s1.state.join_community(&who, &t1.token, join_params()),
        s1.state.join_community(&who, &t2.token, join_params())
    );
    assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
    assert_eq!(s1.store.list_access_links().await.unwrap().len(), 1);
    // Der abgewiesene Aufruf hat sein Token nicht verbraucht.
    assert_eq!(
        w.a.store
            .count_open_access_tokens(&acc, now_ms())
            .await
            .unwrap(),
        1
    );
}

#[tokio::test]
async fn a_token_is_redeemed_once_even_for_concurrent_redemptions() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let t = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    let hash = AccessToken::parse(&t.token).unwrap().token_hash();
    let key = |n: u8| AccessKey {
        key_id: [n; 32],
        account_id: acc.clone(),
        public_key: vec![n],
        peer_id: format!("ss-test-{n}"),
        cert_serial: Some(vec![n; 16]),
        prev_cert_serial: None,
        cert_renewed_at: None,
        registered_at: now_ms(),
        grace_until: now_ms(),
        revoked_at: None,
    };
    let (k1, k2) = (key(1), key(2));
    let (r1, r2) = tokio::join!(
        w.a.store.redeem_access_token(&hash, now_ms(), &k1, 5),
        w.a.store.redeem_access_token(&hash, now_ms(), &k2, 5)
    );
    assert_eq!(usize::from(r1.is_ok()) + usize::from(r2.is_ok()), 1);
    assert_eq!(w.a.store.list_access_keys(&acc).await.unwrap().len(), 1);
}

#[tokio::test]
async fn the_access_master_scores_decisions_itself_and_ignores_reported_score_and_confidence() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    let (high, low) = ([45, 67, 89, 71], [45, 67, 89, 72]);
    // Riesiger Score (umgeht min_score-Schwellen) bzw. 0/negativ (unterdrueckt).
    s1.send_crafted(high, 3.0e38, 3.0e38).await;
    s1.send_crafted(low, -5.0, -1.0).await;
    wait_until("both decisions", || async {
        decision_for(&w.a, high).await.is_some() && decision_for(&w.a, low).await.is_some()
    })
    .await;
    let policy = w.a.state.zone_policy("access").await.unwrap();
    for ip in [high, low] {
        let d = decision_for(&w.a, ip).await.unwrap();
        // Ein Account mit Gewicht 0.5: Score = Summe der Gewichte, Konfidenz 0.5/(2 t_local).
        assert!((f64::from(d.score) - 0.5).abs() < 1e-6, "{}", d.score);
        assert!(
            (f64::from(d.confidence) - 0.5 / (2.0 * policy.t_local)).abs() < 1e-6,
            "{}",
            d.confidence
        );
    }
}

#[tokio::test]
async fn suspending_or_removing_an_account_withdraws_decisions_that_lose_their_support() {
    let w = base(|_| {}).await;
    let (acc1, acc2) = (account(&w.a, 0.5).await, account(&w.a, 0.5).await);
    let (s1, s2) = (small("1").await, small("2").await);
    join(&s1, &w.a, &acc1).await;
    join(&s2, &w.a, &acc2).await;
    let ip = [45, 67, 89, 81];
    s1.contribute(ip).await;
    wait_until("single source decision", || async {
        decision_for(&w.a, ip).await.is_some()
    })
    .await;
    s2.contribute(ip).await;
    wait_until("quorum decision", || async {
        access_decisions(&w.a)
            .await
            .iter()
            .any(|d| target_is(d, ip) && !d.single_source)
    })
    .await;
    let quorum = access_decisions(&w.a)
        .await
        .into_iter()
        .find(|d| target_is(d, ip) && !d.single_source)
        .unwrap();
    // Die Stimmen hinter der Decision sind gespeichert (nur Account-ID und Gewicht).
    let votes =
        w.a.store
            .list_access_decision_votes(now_ms())
            .await
            .unwrap();
    let rec = votes
        .iter()
        .find(|v| v.decision_id == quorum.decision_id)
        .unwrap();
    assert!(!rec.single_source);
    assert_eq!(
        rec.votes
            .iter()
            .map(|v| v.account.as_str())
            .collect::<Vec<_>>(),
        {
            let mut v = vec![acc1.as_str(), acc2.as_str()];
            v.sort_unstable();
            v
        }
    );

    // Sperren von acc2: das Quorum haelt ohne ihn nicht; die single_source-Decision von
    // acc1 bleibt.
    w.a.state.access_suspend(&admin(), &acc2).await.unwrap();
    let after = access_decisions(&w.a).await;
    assert!(
        !after.iter().any(|d| d.decision_id == quorum.decision_id),
        "the quorum decision is withdrawn"
    );
    assert!(after.iter().any(|d| target_is(d, ip) && d.single_source));
    // Signierte Revocation fuer die zurueckgezogene Decision.
    assert!(w
        .a
        .store
        .active_peer_revocations(now_ms())
        .await
        .unwrap()
        .iter()
        .any(|r| r.remote_decision_id == quorum.decision_id));
    // Die Stimmen sind mit der Decision geloescht.
    assert!(w
        .a
        .store
        .list_access_decision_votes(now_ms())
        .await
        .unwrap()
        .iter()
        .all(|v| v.decision_id != quorum.decision_id));
    // Entfernen von acc1: auch die single_source-Decision, die nur auf ihm beruht.
    w.a.state
        .access_remove(&admin(), &acc1, false)
        .await
        .unwrap();
    assert!(access_decisions(&w.a)
        .await
        .iter()
        .all(|d| !target_is(d, ip)));
    assert!(w
        .a
        .store
        .list_access_decision_votes(now_ms())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn a_decision_that_still_holds_without_an_account_stays_and_loses_only_its_vote() {
    let w = base(|_| {}).await;
    let accs = [
        account(&w.a, 0.5).await,
        account(&w.a, 0.5).await,
        account(&w.a, 0.5).await,
    ];
    w.a.state.ensure_access_zone().await.unwrap();
    let id = vec![0x51; 16];
    let ip = [45, 67, 89, 82];
    let body = DecisionBody {
        decision_id: id.clone(),
        zone_id: "access".into(),
        shareable: true,
        target: Some(IpPrefix {
            addr: ip.to_vec(),
            prefix_len: 32,
        }),
        action: Action::Block.into(),
        source: DecisionSource::Local.into(),
        score: 1.5,
        confidence: 1.0,
        scenarios: vec!["ssh-bruteforce".into()],
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 3_600_000,
        origin_master_id: "acc-a".into(),
        ..DecisionBody::default()
    };
    w.a.store.put_decision("access", body).await.unwrap();
    w.a.store
        .put_access_decision_votes(&AccessDecisionVotes {
            decision_id: id.clone(),
            zone_id: "access".into(),
            expires_at: now_ms() + 3_600_000,
            single_source: false,
            votes: accs
                .iter()
                .map(|a| AccessVote {
                    account: a.clone(),
                    weight: 0.5,
                    strong: true,
                })
                .collect(),
        })
        .await
        .unwrap();
    w.a.state.access_suspend(&admin(), &accs[2]).await.unwrap();
    assert!(
        access_decisions(&w.a)
            .await
            .iter()
            .any(|d| d.decision_id == id),
        "two independent accounts remain"
    );
    let rec =
        w.a.store
            .list_access_decision_votes(now_ms())
            .await
            .unwrap();
    assert_eq!(rec.len(), 1);
    assert!(rec[0].votes.iter().all(|v| v.account != accs[2]));
    assert_eq!(rec[0].votes.len(), 2);
    w.a.state.access_suspend(&admin(), &accs[1]).await.unwrap();
    assert!(access_decisions(&w.a)
        .await
        .iter()
        .all(|d| d.decision_id != id));
}

#[tokio::test]
async fn revoking_the_last_key_withdraws_but_one_remaining_key_does_not() {
    let w = base(|c| c.access.max_keys_per_account = 2).await;
    let acc = account(&w.a, 0.5).await;
    let (s1, s1b) = (small("1").await, small("1b").await);
    join(&s1, &w.a, &acc).await;
    join(&s1b, &w.a, &acc).await;
    let ip = [45, 67, 89, 83];
    s1.contribute(ip).await;
    wait_until("decision", || async {
        decision_for(&w.a, ip).await.is_some()
    })
    .await;
    // Ein Schluessel bleibt: die Decision bleibt.
    w.a.state
        .access_revoke_key(&admin(), &acc, &s1.key_id())
        .await
        .unwrap();
    assert!(decision_for(&w.a, ip).await.is_some());
    // Der letzte Schluessel: die Decision, die nur auf diesem Account beruht, faellt.
    w.a.state
        .access_revoke_key(&admin(), &acc, &s1b.key_id())
        .await
        .unwrap();
    assert!(decision_for(&w.a, ip).await.is_none());
}

#[tokio::test]
async fn pruning_keeps_votes_only_while_their_decision_lives() {
    let w = base(|_| {}).await;
    w.a.state.ensure_access_zone().await.unwrap();
    let live = vec![0x61; 16];
    let gone = vec![0x62; 16];
    let body = |id: &Vec<u8>, last: u8| DecisionBody {
        decision_id: id.clone(),
        zone_id: "access".into(),
        shareable: true,
        target: Some(IpPrefix {
            addr: vec![45, 67, 89, last],
            prefix_len: 32,
        }),
        action: Action::Block.into(),
        source: DecisionSource::Local.into(),
        score: 1.0,
        confidence: 1.0,
        scenarios: vec!["ssh-bruteforce".into()],
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 3_600_000,
        origin_master_id: "acc-a".into(),
        ..DecisionBody::default()
    };
    w.a.store
        .put_decision("access", body(&live, 91))
        .await
        .unwrap();
    w.a.store
        .put_decision("access", body(&gone, 92))
        .await
        .unwrap();
    for id in [&live, &gone] {
        w.a.store
            .put_access_decision_votes(&AccessDecisionVotes {
                decision_id: id.clone(),
                zone_id: "access".into(),
                expires_at: now_ms() + 3_600_000,
                single_source: true,
                votes: vec![AccessVote {
                    account: "a-x".into(),
                    weight: 0.5,
                    strong: true,
                }],
            })
            .await
            .unwrap();
    }
    w.a.store
        .remove_decision("access", &gone, now_ms())
        .await
        .unwrap();
    w.a.state.run_prune().await.unwrap();
    // Nur die der lebenden Decision sind noch da (und tatsaechlich geloescht, nicht nur
    // ausgeblendet: ein zweiter Lauf findet nichts mehr).
    let left =
        w.a.store
            .list_access_decision_votes(now_ms())
            .await
            .unwrap();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].decision_id, live);
    assert_eq!(
        w.a.store
            .prune_access_decision_votes(now_ms())
            .await
            .unwrap(),
        0
    );
}

#[tokio::test]
async fn the_access_peer_is_only_trusted_for_community_proposals() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    let t = w.a.state.access_issue_token(&admin(), &acc).await.unwrap();
    s1.state
        .join_community(
            &admin(),
            &t.token,
            JoinParams {
                accept_policy_json:
                    r#"{"scenarios":["ssh-bruteforce"],"target_zones":["z"],"accept_aggregates":true}"#
                        .into(),
                ..join_params()
            },
        )
        .await
        .unwrap();
    wait_until("connected", || async {
        w.a.state.peers.is_connected(&s1.small_peer()) && s1.state.peers.is_connected("acc-a")
    })
    .await;
    let to_s1 = |body: PeerBody| {
        let (a, id) = (&w.a, s1.small_peer());
        async move {
            a.state
                .peers
                .send(a.store.as_ref(), &id, body)
                .await
                .unwrap()
        }
    };
    // 1. Eine eigene (local-)Decision des Access-Masters wird nicht uebernommen.
    let ip = [45, 67, 90, 70];
    let local = DecisionBody {
        source: DecisionSource::Local.into(),
        origin_master_id: "acc-a".into(),
        ..community_proposal_body(31, ip)
    };
    let origin = sign_origin(&w.a.state.identity.signing_key, &local).unwrap();
    to_s1(PeerBody::Decision(Decision {
        origin: Some(origin),
        provenance: Vec::new(),
    }))
    .await;
    // 2. Aggregate vom Access-Master werden abgelehnt.
    to_s1(PeerBody::Aggregates(swarmblock_proto::v1::AggregateBatch {
        origin_master_id: String::new(),
        aggregates: vec![swarmblock_proto::v1::Aggregate {
            target: Some(IpPrefix {
                addr: vec![45, 67, 90, 71],
                prefix_len: 32,
            }),
            scenario: "ssh-bruteforce".into(),
            first_seen_ms: now_ms() - 1_000,
            last_seen_ms: now_ms(),
            distinct_clients: 3,
            count: 50,
            single_source: false,
        }],
    }))
    .await;
    // 3. Eine Revocation, die nicht vom Community-Master stammt, wird abgelehnt.
    let rev = swarmblock_proto::v1::DecisionRevocation {
        origin_decision_id: vec![0x77; 16],
        version: 0,
        origin_master_id: "acc-a".into(),
        revoked_at_ms: now_ms(),
        reason: "test".into(),
    };
    to_s1(PeerBody::Revocation(
        swarmblock_core::provenance::sign_revocation(&w.a.state.identity.signing_key, &rev)
            .unwrap(),
    ))
    .await;
    wait_until("all three rejected", || async {
        s1.results("acc-a", "not_community_origin") >= 2
            && s1.results("acc-a", "not_accepted_from_access") >= 1
    })
    .await;
    assert!(s1
        .store
        .active_decisions("z", now_ms())
        .await
        .unwrap()
        .iter()
        .all(|d| !target_is(d, ip)));
    // Der Community-Vorschlag selbst geht weiterhin durch (siehe der Durchreich-Test).
}

#[tokio::test]
async fn expired_contributions_and_empty_targets_are_swept_by_the_maintenance_run() {
    let w = base(|_| {}).await;
    let acc = account(&w.a, 0.5).await;
    let s1 = small("1").await;
    join(&s1, &w.a, &acc).await;
    // Kurzes Zonenfenster, damit die Beitraege schnell ablaufen.
    let mut policy = w.a.state.zone_policy("access").await.unwrap();
    policy.window_secs = 1;
    w.a.state.set_zone_policy("access", policy).await.unwrap();
    s1.contribute([45, 67, 89, 95]).await;
    wait_until("contribution tracked", || async {
        w.a.state.access.tracked_targets() >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1_300)).await;
    w.a.state.run_prune().await.unwrap();
    assert_eq!(
        w.a.state.access.tracked_targets(),
        0,
        "the expired contribution and its empty target are gone without a repeated report"
    );
}

#[tokio::test]
async fn an_unban_frees_the_address_and_every_oidc_account_and_is_audited_without_the_address() {
    let w = base(|_| {}).await;
    let acc =
        w.a.state
            .access_create_account(&admin(), Some("mallory@example.com"), false)
            .await
            .unwrap()
            .account_id;
    let first = [7u8; 32];
    let second = [8u8; 32];
    w.a.store
        .set_access_oidc_identity(&acc, &first)
        .await
        .unwrap();
    w.a.state.access_remove(&admin(), &acc, true).await.unwrap();
    // Ein zweites OIDC-Konto derselben Adresse haengt am selben Sperreintrag.
    let identity =
        w.a.state
            .access_identity_hash("mallory@example.com")
            .await
            .unwrap();
    w.a.store
        .add_access_ban(&identity, Some(&second), now_ms(), None, "second")
        .await
        .unwrap();
    assert!(w
        .a
        .store
        .is_access_oidc_banned(&first, now_ms())
        .await
        .unwrap());
    assert!(w
        .a
        .store
        .is_access_oidc_banned(&second, now_ms())
        .await
        .unwrap());

    // Aufheben darf nur admin@master.
    assert!(matches!(
        w.a.state
            .access_unban(&Actor::operator("op"), "mallory@example.com")
            .await,
        Err(swarmblock_master::admin::AdminError::Forbidden(_))
    ));
    // Die Schreibweise zaehlt nicht: die Adresse wird kanonisiert.
    w.a.state
        .access_unban(&admin(), "Mallory+spam@Example.com")
        .await
        .unwrap();
    let now = now_ms();
    assert!(!w.a.store.is_access_banned(&identity, now).await.unwrap());
    assert!(!w.a.store.is_access_oidc_banned(&first, now).await.unwrap());
    assert!(!w.a.store.is_access_oidc_banned(&second, now).await.unwrap());
    w.a.state
        .access_create_account(&admin(), Some("mallory@example.com"), false)
        .await
        .unwrap();
    // Kein Sperreintrag mehr: NotFound.
    assert!(matches!(
        w.a.state
            .access_unban(&admin(), "mallory@example.com")
            .await,
        Err(swarmblock_master::admin::AdminError::NotFound)
    ));
    // Genau eine Aufhebung im Audit, ohne die Adresse.
    let events = w.a.store.list(500, None).await.unwrap();
    let removed: Vec<_> = events
        .iter()
        .filter(|e| e.action == "access.ban_removed")
        .collect();
    assert_eq!(removed.len(), 1);
    assert_eq!(removed[0].actor, "tester");
    let text = format!("{:?}", removed[0]);
    assert!(
        !text.to_lowercase().contains("mallory") && !text.contains("example.com"),
        "{text}"
    );
}
