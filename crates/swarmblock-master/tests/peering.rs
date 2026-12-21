//! Integration tests of peering (milestone 7a): peer import via offers,
//! secured master-to-master channel (real TCP connections, PQ-TLS, pinned
//! CAs and keys), envelope check, peer management.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::future::Future;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use prost::Message;
use swarmblock_core::crypto::{HybridKeyPair, HybridPublicKey, KeyId, CTX_PEER_ENVELOPE};
use swarmblock_core::pki::{cert_matches_key, cert_supports_mutual_tls};
use swarmblock_core::provenance::{add_hop, sign_origin, verify_chain};
use swarmblock_core::transport::connect;
use swarmblock_master::admin::AdminError;
use swarmblock_master::clock::{Clock, ManualClock, SystemClock};
use swarmblock_master::config::{MasterConfig, PeerConfig};
use swarmblock_master::error::MasterError;
use swarmblock_master::identity::{ensure_peer_capable_cert, MasterIdentity, STATE_SERVER_CERT};
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::keystore::KeyStore;
use swarmblock_master::peer::{
    export_peer_offer, serve_peer, spawn_dialers, ImportParams, InboundMessage, PeerBody,
    PeerInbox, PeerOffer, PeerUpdate, SendError, StoreInbox,
};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AuditLog, InboxKind, NewInboxEntry, PeerRecord, PeerRole, PeerStore, ReceiveMode,
    RevocationKind, RevocationStore, SqliteOptions, SqliteStore, StateStore, StoreError,
    TrustLevel,
};
use swarmblock_proto::v1::peer_service_client::PeerServiceClient;
use swarmblock_proto::v1::{
    peer_envelope, AggregateBatch, Decision, DecisionBody, PeerEnvelope, Signed,
};
use tokio::net::TcpListener;
use tokio::sync::mpsc;
use tokio_stream::wrappers::ReceiverStream;
use tonic::{Request, Streaming};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-peer-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Records every delivered message and additionally stores it in `peer_inbox`.
struct CaptureInbox {
    inner: StoreInbox<SqliteStore>,
    messages: Mutex<Vec<InboundMessage>>,
}

#[async_trait]
impl PeerInbox for CaptureInbox {
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError> {
        self.messages.lock().unwrap().push(msg.clone());
        self.inner.deliver(msg).await
    }
}

struct Node {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    identity: Arc<MasterIdentity>,
    state: Arc<MasterState<SqliteStore>>,
    addr: SocketAddr,
    inbox: Arc<CaptureInbox>,
}

impl Node {
    async fn start(id: &str, dial: bool) -> Self {
        Self::start_with(id, dial, |_| {}).await
    }

    async fn start_with(id: &str, dial: bool, tune: impl FnOnce(&mut PeerConfig)) -> Self {
        Self::start_clocked(id, dial, tune, Arc::new(SystemClock)).await
    }

    async fn start_clocked(
        id: &str,
        dial: bool,
        tune: impl FnOnce(&mut PeerConfig),
        clock: Arc<dyn Clock>,
    ) -> Self {
        let tmp = TempDir::new();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let mut peer = PeerConfig {
            public_endpoint: Some(format!("127.0.0.1:{}", addr.port())),
            tls_server_name: Some("localhost".into()),
            dial_backoff_min: Duration::from_millis(50),
            dial_backoff_max: Duration::from_millis(200),
            hop_limit: 2,
            ..PeerConfig::default()
        };
        tune(&mut peer);
        let cfg = MasterConfig {
            peer,
            ..MasterConfig::for_tests(id, tmp.0.join("data"))
        };
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let state = MasterState::new(store.clone(), identity.clone(), &cfg, clock).unwrap();
        let inbox = Arc::new(CaptureInbox {
            inner: StoreInbox::new(store.clone()).with_max_rows(cfg.peer.inbox_max_rows_per_peer),
            messages: Mutex::new(Vec::new()),
        });
        let dyn_inbox: Arc<dyn PeerInbox> = inbox.clone();
        {
            let (state, inbox, cfg) = (state.clone(), dyn_inbox.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_peer(listener, state, inbox, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        if dial {
            spawn_dialers(state.clone(), dyn_inbox);
        }
        Self {
            _tmp: tmp,
            cfg,
            store,
            identity,
            state,
            addr,
            inbox,
        }
    }

    async fn offer(&self) -> String {
        export_peer_offer(&self.cfg)
            .await
            .unwrap()
            .encode()
            .unwrap()
    }

    /// This master imports the offer of `other`.
    async fn import(&self, other: &Node, params: ImportParams) -> PeerRecord {
        self.state
            .import_peer(&other.offer().await, params)
            .await
            .unwrap()
    }

    fn id(&self) -> &str {
        &self.cfg.master_id
    }

    fn connected(&self, peer: &str) -> bool {
        self.state.peers.is_connected(peer)
    }
}

fn params(send: bool, rx: ReceiveMode) -> ImportParams {
    ImportParams {
        send_enabled: send,
        receive_mode: rx,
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

fn now_ms() -> i64 {
    swarmblock_master::util::now_millis()
}

fn decision_body(origin: &str) -> DecisionBody {
    DecisionBody {
        decision_id: vec![9; 16],
        zone_id: "z".into(),
        origin_master_id: origin.into(),
        scenarios: vec!["ssh-bf".into()],
        created_at_ms: now_ms(),
        expires_at_ms: now_ms() + 60_000,
        ..DecisionBody::default()
    }
}

/// Decision of the master `node` with `hops` set-up hops (structure only).
fn decision(node: &Node, hops: usize) -> Decision {
    let key = &node.identity.signing_key;
    let mut d = Decision {
        origin: Some(sign_origin(key, &decision_body(node.id())).unwrap()),
        provenance: Vec::new(),
    };
    for _ in 0..hops {
        d = add_hop(key, node.id(), &d).unwrap();
    }
    d
}

fn envelope(seq: u64, body: peer_envelope::Body) -> PeerEnvelope {
    PeerEnvelope {
        sequence: seq,
        valid_from_ms: now_ms() - 1_000,
        valid_until_ms: now_ms() + 300_000,
        body: Some(body),
    }
}

fn sign_env(key: &HybridKeyPair, env: &PeerEnvelope) -> Signed {
    let payload = env.encode_to_vec();
    Signed {
        signature: key.sign(CTX_PEER_ENVELOPE, &payload).unwrap().to_bytes(),
        key_id: key.key_id().as_bytes().to_vec(),
        payload,
    }
}

/// Harmless decision of the master `node` as envelope body.
fn body_of(node: &Node) -> peer_envelope::Body {
    peer_envelope::Body::Decision(decision(node, 0))
}

fn aggregates(origin: &str) -> peer_envelope::Body {
    peer_envelope::Body::Aggregates(AggregateBatch {
        origin_master_id: origin.into(),
        aggregates: Vec::new(),
    })
}

/// Raw client with the identity of `me` against the peer listener of `target`.
struct Raw {
    tx: mpsc::Sender<Signed>,
    _inbound: Streaming<Signed>,
}

async fn raw_connect(me: &Node, target: &Node) -> Result<Raw, String> {
    let cfg = me
        .identity
        .peer_client_config(target.identity.ca.cert_der())
        .unwrap();
    let channel = connect(
        &format!("http://localhost:{}", target.addr.port()),
        target.addr,
        cfg,
        me.identity.signing_key.clone(),
        &me.identity.server_cert_der(),
        target.identity.public_key().clone(),
    )
    .await
    .map_err(|e| e.to_string())?;
    let mut client = PeerServiceClient::new(channel);
    let (tx, rx) = mpsc::channel(16);
    let resp = client
        .exchange(Request::new(ReceiverStream::new(rx)))
        .await
        .map_err(|e| e.to_string())?;
    Ok(Raw {
        tx,
        _inbound: resp.into_inner(),
    })
}

/// `a` (smaller ID, used only as sender) and `b` (accepts) with a raw stream from `a` to
/// `b`. `b` imports `a` with `rx` as receive mode.
async fn raw_setup(
    rx: ReceiveMode,
    tune_b: impl FnOnce(&mut PeerConfig),
    role: PeerRole,
) -> (Node, Node, Raw) {
    let a = Node::start("node-a", false).await;
    let b = Node::start_with("node-b", false, tune_b).await;
    b.import(
        &a,
        ImportParams {
            role,
            ..params(false, rx)
        },
    )
    .await;
    let raw = raw_connect(&a, &b).await.unwrap();
    eventually("session on b", || async { b.connected("node-a") }).await;
    (a, b, raw)
}

async fn settle(b: &Node, expected_total: u64) {
    eventually("message processed", || async {
        let s = b.state.peers.stats("node-a");
        s.received + s.dropped_total() >= expected_total
    })
    .await;
}

// ------------------------------------------------------------ Connection

#[tokio::test]
async fn two_masters_connect_with_one_stream_and_exchange_messages() {
    // Both start dialers; only the side with the smaller ID sets up the connection.
    let a = Node::start("node-a", true).await;
    let b = Node::start("node-b", true).await;
    a.import(&b, params(true, ReceiveMode::Apply)).await;
    b.import(
        &a,
        ImportParams {
            role: PeerRole::UpstreamCommunity,
            ..params(true, ReceiveMode::Apply)
        },
    )
    .await;
    eventually("both sides connected", || async {
        a.connected("node-b") && b.connected("node-a")
    })
    .await;
    // Exactly one stream per side, also after a while (no second setup).
    tokio::time::sleep(Duration::from_millis(700)).await;
    assert_eq!(a.state.peers.session_count("node-b"), 1);
    assert_eq!(b.state.peers.session_count("node-a"), 1);

    // A -> B: decision (A is the origin).
    let d = decision(&a, 0);
    let seq = a
        .state
        .peers
        .send(a.store.as_ref(), "node-b", PeerBody::Decision(d.clone()))
        .await
        .unwrap();
    assert_eq!(seq, 1);
    eventually("decision in inbox of b", || async {
        b.store.count_peer_inbox("node-a").await.unwrap() == 1
    })
    .await;
    let rows = b.store.list_peer_inbox(Some("node-a"), 10).await.unwrap();
    assert_eq!(rows[0].kind, "decision");
    assert_eq!(rows[0].origin_claimed, "node-a");
    assert_eq!(rows[0].sequence, 1);
    assert_eq!(rows[0].hops, 0);
    assert_eq!(rows[0].receive_mode, "apply");
    // Metadata only: size and BLAKE3 hash instead of the full payload.
    assert!(rows[0].payload.is_empty());
    assert_eq!(rows[0].payload_size, d.encode_to_vec().len() as u64);
    assert_eq!(
        rows[0].payload_hash.as_deref(),
        Some(blake3::hash(&d.encode_to_vec()).as_bytes().as_slice())
    );
    // The role of the sender comes from B's table, not from the message.
    let captured = b.inbox.messages.lock().unwrap().clone();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].peer_id, "node-a");
    assert_eq!(captured[0].role, PeerRole::UpstreamCommunity);
    // The stored decision can be checked with B's pin table (preparation 7b).
    let a_key = a.identity.public_key().clone();
    let verified = verify_chain(
        &d,
        |id: &KeyId| (*id == a_key.key_id()).then(|| (a_key.clone(), "node-a".to_owned())),
        2,
    )
    .unwrap();
    assert_eq!(verified.origin_master_id, "node-a");
    // Sequence numbers are persisted.
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 1);
    assert_eq!(a.store.get_peer_seq("node-b").await.unwrap().out_seq, 1);
    assert_eq!(a.state.peers.stats("node-b").sent, 1);
    assert_eq!(b.state.peers.stats("node-a").received, 1);

    // B -> A over the same stream: aggregates; sequence separated per direction.
    for _ in 0..3 {
        b.state
            .peers
            .send(
                b.store.as_ref(),
                "node-a",
                PeerBody::Decision(decision(&b, 0)),
            )
            .await
            .unwrap();
    }
    eventually("decisions in inbox of a", || async {
        a.store.count_peer_inbox("node-b").await.unwrap() == 3
    })
    .await;
    let seqs: Vec<u64> = a
        .store
        .list_peer_inbox(Some("node-b"), 10)
        .await
        .unwrap()
        .iter()
        .map(|r| r.sequence)
        .collect();
    assert_eq!(seqs, vec![1, 2, 3]);
    assert_eq!(a.state.peers.session_count("node-b"), 1);
}

#[tokio::test]
async fn sending_requires_send_enabled_and_a_session() {
    let a = Node::start("node-a", true).await;
    let b = Node::start("node-b", true).await;
    // send_enabled off: do not send.
    a.import(&b, params(false, ReceiveMode::Off)).await;
    b.import(&a, params(false, ReceiveMode::Apply)).await;
    eventually("connected", || async { a.connected("node-b") }).await;
    let body = || PeerBody::Decision(decision(&a, 0));
    assert!(matches!(
        a.state.peers.send(a.store.as_ref(), "node-b", body()).await,
        Err(SendError::SendDisabled)
    ));
    assert!(matches!(
        a.state.peers.send(a.store.as_ref(), "nobody", body()).await,
        Err(SendError::UnknownPeer)
    ));
    // Nothing went out: sequence unchanged.
    assert_eq!(a.store.get_peer_seq("node-b").await.unwrap().out_seq, 0);
    // Switching on takes effect immediately (without reconnect).
    a.state
        .update_peer(
            "node-b",
            PeerUpdate {
                send_enabled: Some(true),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(
        a.state
            .peers
            .send(a.store.as_ref(), "node-b", body())
            .await
            .unwrap(),
        1
    );
    // Without session: NotConnected.
    let lone = Node::start("node-z", false).await;
    lone.import(&b, params(true, ReceiveMode::Off)).await;
    assert!(matches!(
        lone.state
            .peers
            .send(
                lone.store.as_ref(),
                "node-b",
                PeerBody::Decision(decision(&lone, 0))
            )
            .await,
        Err(SendError::NotConnected)
    ));
}

#[tokio::test]
async fn unknown_master_cannot_connect() {
    let a = Node::start("node-a", false).await;
    let b = Node::start("node-b", false).await;
    b.import(&a, params(false, ReceiveMode::Apply)).await;
    // C knows B's CA, but is not imported at B.
    let c = Node::start("node-c", false).await;
    assert!(raw_connect(&c, &b).await.is_err());
    assert_eq!(b.state.peers.session_count("node-c"), 0);
    // Counter-check: the imported master gets through.
    assert!(raw_connect(&a, &b).await.is_ok());
}

#[tokio::test]
async fn imposter_with_same_master_id_but_foreign_ca_is_rejected() {
    let a = Node::start("node-a", false).await;
    let b = Node::start("node-b", false).await;
    b.import(&a, params(false, ReceiveMode::Apply)).await;
    // A second master with the same ID, but its own CA and own key.
    let imposter = Node::start("node-a", false).await;
    assert!(raw_connect(&imposter, &b).await.is_err());
    assert!(raw_connect(&a, &b).await.is_ok());
}

#[tokio::test]
async fn larger_master_id_cannot_dial_the_smaller_one() {
    let a = Node::start("node-a", false).await;
    let b = Node::start("node-b", false).await;
    a.import(&b, params(false, ReceiveMode::Apply)).await;
    b.import(&a, params(false, ReceiveMode::Apply)).await;
    // B (larger) does not set up: A refuses.
    assert!(raw_connect(&b, &a).await.is_err());
    assert_eq!(a.state.peers.session_count("node-b"), 0);
    // A (smaller) may set up.
    assert!(raw_connect(&a, &b).await.is_ok());
}

#[tokio::test]
async fn disabled_peer_is_disconnected_and_can_return() {
    let a = Node::start("node-a", true).await;
    let b = Node::start("node-b", true).await;
    a.import(&b, params(true, ReceiveMode::Apply)).await;
    b.import(&a, params(true, ReceiveMode::Apply)).await;
    eventually("connected", || async {
        a.connected("node-b") && b.connected("node-a")
    })
    .await;
    b.state
        .update_peer(
            "node-a",
            PeerUpdate {
                enabled: Some(false),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    eventually("disconnected", || async {
        !a.connected("node-b") && !b.connected("node-a")
    })
    .await;
    // A keeps trying (backoff), but does not get through.
    tokio::time::sleep(Duration::from_millis(800)).await;
    assert!(!a.connected("node-b") && !b.connected("node-a"));
    assert_eq!(b.state.peers.session_count("node-a"), 0);

    b.state
        .update_peer(
            "node-a",
            PeerUpdate {
                enabled: Some(true),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    eventually("reconnected", || async {
        a.connected("node-b") && b.connected("node-a")
    })
    .await;
}

#[tokio::test]
async fn removed_peer_is_disconnected_and_key_is_revoked() {
    let a = Node::start("node-a", true).await;
    let b = Node::start("node-b", true).await;
    a.import(&b, params(true, ReceiveMode::Apply)).await;
    let rec = b.import(&a, params(true, ReceiveMode::Apply)).await;
    eventually("connected", || async { b.connected("node-a") }).await;
    b.state.remove_peer("node-a").await.unwrap();
    eventually("disconnected", || async { !b.connected("node-a") }).await;
    assert!(b.store.get_peer("node-a").await.unwrap().is_none());
    assert!(b
        .store
        .is_revoked(RevocationKind::KeyId, &rec.key_id)
        .await
        .unwrap());
    // Re-import of the same key is refused.
    let err = b
        .state
        .import_peer(&a.offer().await, params(true, ReceiveMode::Apply))
        .await
        .unwrap_err();
    assert!(matches!(err, AdminError::InvalidState(_)), "{err:?}");
    // And A does not get through any more.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(!b.connected("node-a"));
}

#[tokio::test]
async fn keep_key_removal_allows_reimport_of_the_same_peer() {
    let a = Node::start("node-a", true).await;
    let b = Node::start("node-b", true).await;
    a.import(&b, params(true, ReceiveMode::Apply)).await;
    let rec = b.import(&a, params(true, ReceiveMode::Apply)).await;
    eventually("connected", || async { b.connected("node-a") }).await;
    b.state.remove_peer_with("node-a", true).await.unwrap();
    eventually("disconnected", || async { !b.connected("node-a") }).await;
    assert!(b.store.get_peer("node-a").await.unwrap().is_none());
    assert!(!b
        .store
        .is_revoked(RevocationKind::KeyId, &rec.key_id)
        .await
        .unwrap());
    // The same key may be imported again; the connection comes back.
    b.import(&a, params(true, ReceiveMode::Apply)).await;
    eventually("reconnected", || async { b.connected("node-a") }).await;
}

/// Raw stream from `a` to `b`, `b` with ManualClock (for the block time).
async fn raw_setup_clocked(clock: Arc<ManualClock>) -> (Node, Node, Raw) {
    let a = Node::start("node-a", false).await;
    let b = Node::start_clocked("node-b", false, |_| {}, clock).await;
    b.import(
        &a,
        ImportParams {
            trust_score: 0.5,
            ..params(false, ReceiveMode::Apply)
        },
    )
    .await;
    let raw = raw_connect(&a, &b).await.unwrap();
    eventually("session on b", || async { b.connected("node-a") }).await;
    (a, b, raw)
}

#[tokio::test]
async fn invalid_message_flood_disconnects_penalizes_once_and_cools_down() {
    let clock = Arc::new(ManualClock::new(now_ms()));
    let (a, b, raw) = raw_setup_clocked(clock.clone()).await;
    let before = b
        .store
        .get_peer("node-a")
        .await
        .unwrap()
        .unwrap()
        .trust_score;
    let good = sign_env(&a.identity.signing_key, &envelope(5, body_of(&a)));
    let mut bad = good.clone();
    bad.signature[3] ^= 0x01;
    // 49 invalid messages within the window: no disconnect yet.
    for _ in 0..49 {
        raw.tx.send(bad.clone()).await.unwrap();
    }
    settle(&b, 49).await;
    assert!(b.connected("node-a"));
    assert_eq!(
        b.state.peers.stats("node-a").dropped.get("bad_signature"),
        Some(&49)
    );
    // The 50th invalid message disconnects the connection.
    raw.tx.send(bad.clone()).await.unwrap();
    eventually("disconnected", || async { !b.connected("node-a") }).await;
    // Exactly one trust deduction, exactly one audit entry.
    let after = b
        .store
        .get_peer("node-a")
        .await
        .unwrap()
        .unwrap()
        .trust_score;
    assert!(
        (before - after - b.cfg.peer.trust_penalty).abs() < 1e-9,
        "before {before}, after {after}"
    );
    let audit = b.store.list(200, None).await.unwrap();
    assert_eq!(
        audit
            .iter()
            .filter(|e| e.action == "peer.abuse_disconnect")
            .count(),
        1
    );
    // Reconnection within the 30-minute block time is refused.
    assert!(raw_connect(&a, &b).await.is_err());
    clock.advance(20 * 60 * 1000);
    assert!(raw_connect(&a, &b).await.is_err());
    // After the block time the connection is allowed again.
    clock.advance(11 * 60 * 1000);
    let _again = raw_connect(&a, &b).await.unwrap();
    eventually("reconnected", || async { b.connected("node-a") }).await;
    let final_trust = b
        .store
        .get_peer("node-a")
        .await
        .unwrap()
        .unwrap()
        .trust_score;
    assert!((final_trust - after).abs() < 1e-9, "no second penalty");
}

#[tokio::test]
async fn threshold_reached_by_the_last_message_of_a_session_is_executed_once() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    let good = sign_env(&a.identity.signing_key, &envelope(1, body_of(&a)));
    let mut bad = good.clone();
    bad.signature[3] ^= 0x01;
    // 50 invalid messages, then the stream ends.
    for _ in 0..50 {
        raw.tx.send(bad.clone()).await.unwrap();
    }
    settle(&b, 50).await;
    drop(raw);
    eventually("disconnected", || async { !b.connected("node-a") }).await;
    // Exactly one disconnect, one trust deduction and one alarm, also after a later reconnect
    // attempt (block time, no new penalty).
    let _again = raw_connect(&a, &b).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let audit = b.store.list(200, None).await.unwrap();
    let count = |action: &str| audit.iter().filter(|e| e.action == action).count();
    assert_eq!(count("peer.abuse_disconnect"), 1);
    assert_eq!(count("peer.trust_adjusted"), 1);
}

// -------------------------------------------------------- Envelope check

#[tokio::test]
async fn valid_envelope_is_accepted_and_replay_is_dropped() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    let msg = sign_env(
        &a.identity.signing_key,
        &envelope(1, peer_envelope::Body::Decision(decision(&a, 1))),
    );
    raw.tx.send(msg.clone()).await.unwrap();
    settle(&b, 1).await;
    assert_eq!(b.state.peers.stats("node-a").received, 1);
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 1);
    // The same message again: replay, nothing additionally stored.
    raw.tx.send(msg).await.unwrap();
    settle(&b, 2).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.dropped.get("replay"), Some(&1));
    assert!(s.sequence_errors >= 1);
    assert_eq!(b.store.count_peer_inbox("node-a").await.unwrap(), 1);
    // Older sequence likewise.
    raw.tx
        .send(sign_env(&a.identity.signing_key, &envelope(0, body_of(&a))))
        .await
        .unwrap();
    settle(&b, 3).await;
    assert_eq!(
        b.state.peers.stats("node-a").dropped.get("replay"),
        Some(&2)
    );
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 1);
    // Higher sequence works again (gaps are allowed).
    raw.tx
        .send(sign_env(
            &a.identity.signing_key,
            &envelope(10, body_of(&a)),
        ))
        .await
        .unwrap();
    settle(&b, 4).await;
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 10);
    assert_eq!(b.store.count_peer_inbox("node-a").await.unwrap(), 2);
}

#[tokio::test]
async fn tampered_signature_is_dropped_and_sequence_stays() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    let good = sign_env(&a.identity.signing_key, &envelope(5, body_of(&a)));
    // Flip one bit each in the Ed25519 and ML-DSA part: both cases are discarded.
    for flip in [3usize, 500] {
        let mut bad = good.clone();
        bad.signature[flip] ^= 0x01;
        raw.tx.send(bad).await.unwrap();
    }
    // Manipulated payload (other sequence with old signature).
    let mut bad = good.clone();
    bad.payload = envelope(6, body_of(&a)).encode_to_vec();
    raw.tx.send(bad).await.unwrap();
    settle(&b, 3).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.dropped.get("bad_signature"), Some(&3));
    assert_eq!(s.received, 0);
    // Sequence unchanged and inbox empty: the same sequence 5 is still free.
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 0);
    assert_eq!(b.store.count_peer_inbox("node-a").await.unwrap(), 0);
    raw.tx.send(good).await.unwrap();
    settle(&b, 4).await;
    assert_eq!(b.state.peers.stats("node-a").received, 1);
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 5);
}

#[tokio::test]
async fn message_signed_by_a_different_key_is_dropped() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    let stranger = HybridKeyPair::generate().unwrap();
    // Foreign key with its own key_id: key_mismatch.
    raw.tx
        .send(sign_env(&stranger, &envelope(1, body_of(&a))))
        .await
        .unwrap();
    settle(&b, 1).await;
    assert_eq!(
        b.state.peers.stats("node-a").dropped.get("key_mismatch"),
        Some(&1)
    );
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 0);
}

#[tokio::test]
async fn receive_mode_none_drops_everything_and_is_counted_and_audited() {
    let (a, b, raw) = raw_setup(ReceiveMode::Off, |_| {}, PeerRole::Peer).await;
    for seq in 1..=3 {
        raw.tx
            .send(sign_env(
                &a.identity.signing_key,
                &envelope(seq, body_of(&a)),
            ))
            .await
            .unwrap();
    }
    settle(&b, 3).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.dropped.get("receive_mode_none"), Some(&3));
    assert_eq!(s.received, 0);
    assert_eq!(b.store.count_peer_inbox("node-a").await.unwrap(), 0);
    // Without further check: sequence not touched.
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 0);
    // Audit throttled: one entry for three messages.
    let audit = b.store.list(100, None).await.unwrap();
    let drops: Vec<_> = audit
        .iter()
        .filter(|e| e.action == "peer.message_dropped")
        .collect();
    assert_eq!(drops.len(), 1);
    assert_eq!(drops[0].target.as_deref(), Some("node-a"));
    assert_eq!(drops[0].details["reason"], "receive_mode_none");

    // Switching to observe takes effect immediately: afterwards it is stored.
    b.state
        .update_peer(
            "node-a",
            PeerUpdate {
                receive_mode: Some(ReceiveMode::Observe),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    raw.tx
        .send(sign_env(&a.identity.signing_key, &envelope(4, body_of(&a))))
        .await
        .unwrap();
    settle(&b, 4).await;
    let rows = b.store.list_peer_inbox(Some("node-a"), 10).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].receive_mode, "observe");
}

#[tokio::test]
async fn hop_limit_is_enforced() {
    // hop_limit of the receiver = 2 (test standard).
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    raw.tx
        .send(sign_env(
            &a.identity.signing_key,
            &envelope(1, peer_envelope::Body::Decision(decision(&a, 3))),
        ))
        .await
        .unwrap();
    settle(&b, 1).await;
    assert_eq!(
        b.state.peers.stats("node-a").dropped.get("hop_limit"),
        Some(&1)
    );
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 0);
    // Exactly at the limit: accepted.
    raw.tx
        .send(sign_env(
            &a.identity.signing_key,
            &envelope(2, peer_envelope::Body::Decision(decision(&a, 2))),
        ))
        .await
        .unwrap();
    settle(&b, 2).await;
    assert_eq!(b.state.peers.stats("node-a").received, 1);
    let rows = b.store.list_peer_inbox(Some("node-a"), 10).await.unwrap();
    assert_eq!(rows[0].hops, 2);
}

#[tokio::test]
async fn validity_window_size_and_rate_limits() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    let key = &a.identity.signing_key;
    // Expired.
    let mut expired = envelope(1, body_of(&a));
    expired.valid_from_ms = now_ms() - 20_000;
    expired.valid_until_ms = now_ms() - 10_000;
    raw.tx.send(sign_env(key, &expired)).await.unwrap();
    // Too early (beyond the tolerance).
    let mut early = envelope(2, body_of(&a));
    early.valid_from_ms = now_ms() + 3_600_000;
    early.valid_until_ms = now_ms() + 7_200_000;
    raw.tx.send(sign_env(key, &early)).await.unwrap();
    // Structure: no body.
    let mut empty = envelope(3, body_of(&a));
    empty.body = None;
    raw.tx.send(sign_env(key, &empty)).await.unwrap();
    // Broken payload.
    raw.tx
        .send(Signed {
            payload: vec![0xff, 0xff, 0xff],
            key_id: key.key_id().as_bytes().to_vec(),
            signature: vec![0; 10],
        })
        .await
        .unwrap();
    settle(&b, 4).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.dropped.get("expired"), Some(&1));
    assert_eq!(s.dropped.get("not_yet_valid"), Some(&1));
    assert_eq!(s.dropped.get("malformed"), Some(&2));
    assert_eq!(s.sequence_errors, 2);
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 0);

    // Too large and rate limit: adjustable per peer via rate_limits.
    b.state
        .update_peer(
            "node-a",
            PeerUpdate {
                rate_limits_json: Some(
                    r#"{"max_message_bytes": 16000, "messages_per_minute": 1, "message_burst": 3}"#
                        .into(),
                ),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    // The change ends the session (new limits apply from the next one).
    eventually("session ended", || async { !b.connected("node-a") }).await;
    let raw = raw_connect(&a, &b).await.unwrap();
    eventually("new session", || async { b.connected("node-a") }).await;
    let big = peer_envelope::Body::Aggregates(AggregateBatch {
        origin_master_id: "x".repeat(20_000),
        aggregates: Vec::new(),
    });
    let before = b.state.peers.stats("node-a").dropped_total();
    raw.tx.send(sign_env(key, &envelope(1, big))).await.unwrap();
    // Burst 3: message 1 (large) counts; two small ones pass, the third small one does not.
    for seq in 2..=5 {
        raw.tx
            .send(sign_env(key, &envelope(seq, body_of(&a))))
            .await
            .unwrap();
    }
    settle(&b, before + 5 + s.received).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.dropped.get("too_large"), Some(&1));
    assert_eq!(s.dropped.get("rate_limited"), Some(&2));
    assert_eq!(s.received, 2);
}

#[tokio::test]
async fn oversized_aggregate_batches_are_dropped_before_signature_check() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    let max = b.state.peers.cfg.aggregate_max_batch;
    let big = peer_envelope::Body::Aggregates(AggregateBatch {
        origin_master_id: "node-a".into(),
        aggregates: vec![swarmblock_proto::v1::Aggregate::default(); max + 1],
    });
    raw.tx
        .send(sign_env(&a.identity.signing_key, &envelope(1, big)))
        .await
        .unwrap();
    settle(&b, 1).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.dropped.get("too_many_entries"), Some(&1));
    assert_eq!(s.received, 0);
    assert_eq!(b.store.count_peer_inbox("node-a").await.unwrap(), 0);
    // The sequence was not consumed.
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 0);
}

#[tokio::test]
async fn aggregate_batches_within_limit_are_accepted_as_messages() {
    let (a, b, raw) = raw_setup(ReceiveMode::Apply, |_| {}, PeerRole::Peer).await;
    raw.tx
        .send(sign_env(
            &a.identity.signing_key,
            &envelope(1, aggregates("node-a")),
        ))
        .await
        .unwrap();
    settle(&b, 1).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.received, 1);
    assert_eq!(s.dropped_total(), 0);
    assert_eq!(b.store.get_peer_seq("node-a").await.unwrap().in_seq, 1);
}

#[tokio::test]
async fn inbox_rows_per_peer_are_capped_and_oldest_are_evicted() {
    let (a, b, raw) = raw_setup(
        ReceiveMode::Apply,
        |c| c.inbox_max_rows_per_peer = 3,
        PeerRole::Peer,
    )
    .await;
    for seq in 1..=5 {
        raw.tx
            .send(sign_env(
                &a.identity.signing_key,
                &envelope(seq, body_of(&a)),
            ))
            .await
            .unwrap();
        settle(&b, seq).await;
    }
    let rows = b.store.list_peer_inbox(Some("node-a"), 10).await.unwrap();
    assert_eq!(
        rows.iter().map(|r| r.sequence).collect::<Vec<_>>(),
        vec![3, 4, 5]
    );
    // Metadata only, no full payload.
    assert!(rows
        .iter()
        .all(|r| r.payload.is_empty() && r.payload_size > 0));
}

#[tokio::test]
async fn chain_signatures_are_charged_to_the_verification_budget() {
    // Burst 5: a decision with 2 hops costs 1 (envelope) + 1 (origin) + 2 = 4.
    let (a, b, raw) = raw_setup(
        ReceiveMode::Apply,
        |c| {
            c.verify_per_minute = 1;
            c.verify_burst = 5;
        },
        PeerRole::Peer,
    )
    .await;
    let key = &a.identity.signing_key;
    for seq in 1..=2 {
        raw.tx
            .send(sign_env(
                key,
                &envelope(seq, peer_envelope::Body::Decision(decision(&a, 2))),
            ))
            .await
            .unwrap();
    }
    settle(&b, 2).await;
    let s = b.state.peers.stats("node-a");
    assert_eq!(s.received, 1);
    assert_eq!(s.dropped.get("verify_budget"), Some(&1));
}

// ----------------------------------------------------------- Management

#[tokio::test]
async fn import_validates_offers() {
    let a = Node::start("node-a", false).await;
    let b = Node::start("node-b", false).await;
    let offer_text = b.offer().await;
    let offer = PeerOffer::decode(&offer_text).unwrap();
    let p = || params(false, ReceiveMode::Off);

    // Good offer, restrictive default values, fingerprints match the export.
    let rec = a.state.import_peer(&offer_text, p()).await.unwrap();
    assert_eq!(rec.peer_id, "node-b");
    assert_eq!(rec.role, PeerRole::Peer);
    assert_eq!(rec.trust_level, TrustLevel::Untrusted);
    assert!(!rec.send_enabled);
    assert_eq!(rec.receive_mode, ReceiveMode::Off);
    assert_eq!(swarmblock_master::util::hex(&rec.key_id), offer.key_id);
    assert_eq!(rec.endpoint, offer.endpoint);
    assert!(rec.cert_fingerprint.is_some());
    // Duplicate.
    assert!(matches!(
        a.state.import_peer(&offer_text, p()).await,
        Err(AdminError::InvalidState(_))
    ));

    // Own offer, garbage, wrong fingerprints, wrong key/CA, wrong version.
    let own = a.offer().await;
    assert!(matches!(
        a.state.import_peer(&own, p()).await,
        Err(AdminError::Invalid(_))
    ));
    for bad in ["", "garbage", "e30="] {
        assert!(matches!(
            a.state.import_peer(bad, p()).await,
            Err(AdminError::Invalid(_))
        ));
    }
    let c = Node::start("node-c", false).await;
    let offer_c = PeerOffer::decode(&c.offer().await).unwrap();
    let variants: Vec<PeerOffer> = vec![
        PeerOffer {
            ca_fingerprint: "00".repeat(32),
            ..offer_c.clone()
        },
        PeerOffer {
            key_id: "00".repeat(32),
            ..offer_c.clone()
        },
        // CA of another master under the fingerprints of C.
        PeerOffer {
            ca_cert_der_b64: offer.ca_cert_der_b64.clone(),
            ..offer_c.clone()
        },
        PeerOffer {
            public_key_b64: offer.public_key_b64.clone(),
            ..offer_c.clone()
        },
        PeerOffer {
            endpoint: "no-port".into(),
            ..offer_c.clone()
        },
        PeerOffer {
            tls_server_name: "bad_name!".into(),
            ..offer_c.clone()
        },
        PeerOffer {
            master_id: "Bad ID".into(),
            ..offer_c.clone()
        },
        PeerOffer {
            cert_fingerprint: Some("zz".into()),
            ..offer_c.clone()
        },
    ];
    for v in variants {
        let text = v.encode().unwrap();
        assert!(
            matches!(
                a.state.import_peer(&text, p()).await,
                Err(AdminError::Invalid(_))
            ),
            "{v:?}"
        );
    }
    // Invalid policies/limits.
    for bad in [
        ImportParams {
            accept_policy_json: "[]".into(),
            ..p()
        },
        ImportParams {
            rate_limits_json: r#"{"messages_per_minute":0}"#.into(),
            ..p()
        },
        ImportParams {
            rate_limits_json: r#"{"nope":1}"#.into(),
            ..p()
        },
        ImportParams {
            trust_score: f64::NAN,
            ..p()
        },
    ] {
        assert!(matches!(
            a.state.import_peer(&offer_c_text(&offer_c), bad).await,
            Err(AdminError::Invalid(_))
        ));
    }
    // None of this did C create.
    assert!(a.store.get_peer("node-c").await.unwrap().is_none());
    assert_eq!(a.store.list_peers().await.unwrap().len(), 1);
}

fn offer_c_text(o: &PeerOffer) -> String {
    o.encode().unwrap()
}

#[tokio::test]
async fn update_keeps_pins_and_applies_changes() {
    let a = Node::start("node-a", false).await;
    let b = Node::start("node-b", false).await;
    let before = a.import(&b, params(false, ReceiveMode::Off)).await;
    let after = a
        .state
        .update_peer(
            "node-b",
            PeerUpdate {
                role: Some(PeerRole::DownstreamSubmaster),
                trust_level: Some(TrustLevel::Trusted),
                trust_score: Some(0.7),
                send_enabled: Some(true),
                receive_mode: Some(ReceiveMode::Observe),
                operator_id: Some(Some("op-1".into())),
                accept_policy_json: Some(r#"{"max_ttl_secs": 60}"#.into()),
                endpoint: Some("example.org:7445".into()),
                ..PeerUpdate::default()
            },
        )
        .await
        .unwrap();
    assert_eq!(after.role, PeerRole::DownstreamSubmaster);
    assert_eq!(after.operator_id.as_deref(), Some("op-1"));
    assert_eq!(after.endpoint, "example.org:7445");
    assert_eq!(after.accept_policy_json, r#"{"max_ttl_secs": 60}"#);
    // Pins unchanged.
    assert_eq!(after.ca_cert_der, before.ca_cert_der);
    assert_eq!(after.public_key, before.public_key);
    assert_eq!(after.key_id, before.key_id);
    // Registry (memory image) follows.
    let reg = a.state.peers.registry.get("node-b").unwrap();
    assert_eq!(reg.role, PeerRole::DownstreamSubmaster);
    // Invalid / unknown.
    assert!(matches!(
        a.state
            .update_peer(
                "node-b",
                PeerUpdate {
                    endpoint: Some("nope".into()),
                    ..PeerUpdate::default()
                }
            )
            .await,
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        a.state.update_peer("unknown", PeerUpdate::default()).await,
        Err(AdminError::NotFound)
    ));
    assert!(matches!(
        a.state.remove_peer("unknown").await,
        Err(AdminError::NotFound)
    ));
}

#[tokio::test]
async fn export_requires_public_endpoint_and_matches_identity() {
    let a = Node::start("node-a", false).await;
    let offer = export_peer_offer(&a.cfg).await.unwrap();
    assert_eq!(offer.master_id, "node-a");
    assert_eq!(offer.endpoint, format!("127.0.0.1:{}", a.addr.port()));
    assert_eq!(offer.tls_server_name, "localhost");
    assert_eq!(offer.key_id, a.identity.signing_key.key_id().to_string());
    assert_eq!(
        offer.ca_fingerprint,
        swarmblock_master::util::hex(&swarmblock_core::channel_binding::cert_fingerprint(
            a.identity.ca.cert_der()
        ))
    );
    let pk = HybridPublicKey::from_bytes(&base64_decode(&offer.public_key_b64)).unwrap();
    assert_eq!(&pk, a.identity.public_key());
    let mut no_endpoint = a.cfg.clone();
    no_endpoint.peer.public_endpoint = None;
    assert!(export_peer_offer(&no_endpoint).await.is_err());
}

fn base64_decode(s: &str) -> Vec<u8> {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.decode(s).unwrap()
}

// ------------------------------------------------------------- Migration

#[tokio::test]
async fn server_cert_is_migrated_to_server_and_client_auth() {
    let a = Node::start("node-a", false).await;
    let keystore = open_keystore(&a.cfg);
    // Freshly initialized masters are already migrated.
    assert!(
        !ensure_peer_capable_cert(&a.cfg, &keystore, a.store.as_ref())
            .await
            .unwrap()
    );
    assert!(cert_supports_mutual_tls(&a.identity.server_cert_der()));

    // Simulate existing data: certificate that does not match the stored TLS key.
    let (stale_cert, _other_key) = a
        .identity
        .ca
        .issue_server_cert(
            &swarmblock_core::pki::Identity::Master {
                master_id: "node-a".into(),
            },
            &["localhost".into()],
            &[],
            Duration::from_secs(3600),
        )
        .unwrap();
    {
        use base64::Engine;
        a.store
            .set_state(
                STATE_SERVER_CERT,
                &base64::engine::general_purpose::STANDARD.encode(&stale_cert),
            )
            .await
            .unwrap();
    }
    assert!(
        ensure_peer_capable_cert(&a.cfg, &keystore, a.store.as_ref())
            .await
            .unwrap()
    );
    let migrated = MasterIdentity::load(&keystore, a.store.as_ref())
        .await
        .unwrap();
    assert_ne!(migrated.server_cert_der(), stale_cert);
    assert!(cert_supports_mutual_tls(&migrated.server_cert_der()));
    assert!(cert_matches_key(
        &migrated.server_cert_der(),
        &migrated.tls_key()
    ));
    assert_eq!(
        keystore.load_tls_key().await.unwrap().unwrap().as_slice(),
        migrated.tls_key().as_slice()
    );
    // Idempotent, with audit entry.
    assert!(
        !ensure_peer_capable_cert(&a.cfg, &keystore, a.store.as_ref())
            .await
            .unwrap()
    );
    assert!(a
        .store
        .list(100, None)
        .await
        .unwrap()
        .iter()
        .any(|e| e.action == "master.server_cert_reissued"));
}

// ---------------------------------------------------------------- Store

fn peer_record(id: &str, key: &HybridKeyPair) -> PeerRecord {
    PeerRecord {
        peer_id: id.into(),
        endpoint: "h:1".into(),
        tls_server_name: "h".into(),
        ca_cert_der: vec![1, 2, 3],
        cert_fingerprint: None,
        public_key: key.public_key().to_bytes(),
        key_id: *key.key_id().as_bytes(),
        operator_id: None,
        canary: false,
        role: PeerRole::Peer,
        trust_level: TrustLevel::Untrusted,
        trust_score: 0.0,
        send_enabled: false,
        receive_mode: ReceiveMode::Off,
        accept_policy_json: "{}".into(),
        forward_policy_json: "{}".into(),
        rate_limits_json: "{}".into(),
        enabled: true,
        created_at: 1,
        account_id: None,
    }
}

#[tokio::test]
async fn peer_store_crud_sequences_and_inbox() {
    let s = SqliteStore::open_in_memory(SqliteOptions::default())
        .await
        .unwrap();
    let k1 = HybridKeyPair::generate().unwrap();
    let k2 = HybridKeyPair::generate().unwrap();
    s.add_peer(&peer_record("p1", &k1)).await.unwrap();
    // Duplicate ID and duplicate key.
    assert!(matches!(
        s.add_peer(&peer_record("p1", &k2)).await,
        Err(StoreError::AlreadyExists)
    ));
    assert!(matches!(
        s.add_peer(&peer_record("p2", &k1)).await,
        Err(StoreError::AlreadyExists)
    ));
    // Invalid ID, key ID does not match the key, policy not an object.
    assert!(s.add_peer(&peer_record("Bad ID", &k2)).await.is_err());
    let mut bad = peer_record("p2", &k2);
    bad.key_id = [0; 32];
    assert!(s.add_peer(&bad).await.is_err());
    let mut bad = peer_record("p2", &k2);
    bad.rate_limits_json = "[1]".into();
    assert!(s.add_peer(&bad).await.is_err());
    s.add_peer(&peer_record("p2", &k2)).await.unwrap();
    assert_eq!(s.list_peers().await.unwrap().len(), 2);

    let mut p = s.get_peer("p1").await.unwrap().unwrap();
    p.role = PeerRole::UpstreamCommunity;
    p.receive_mode = ReceiveMode::Apply;
    p.enabled = false;
    s.update_peer(&p).await.unwrap();
    assert_eq!(s.get_peer("p1").await.unwrap().unwrap(), p);
    assert!(matches!(
        s.update_peer(&peer_record("nope", &k1)).await,
        Err(StoreError::NotFound)
    ));

    // Outgoing sequence: monotonic from 1, separate per peer.
    assert_eq!(s.next_out_seq("p1").await.unwrap(), 1);
    assert_eq!(s.next_out_seq("p1").await.unwrap(), 2);
    assert_eq!(s.next_out_seq("p2").await.unwrap(), 1);
    assert!(matches!(
        s.next_out_seq("nope").await,
        Err(StoreError::NotFound)
    ));
    // Incoming sequence: only upwards (compare-and-set).
    assert!(s.advance_in_seq("p1", 5).await.unwrap());
    assert!(!s.advance_in_seq("p1", 5).await.unwrap());
    assert!(!s.advance_in_seq("p1", 4).await.unwrap());
    assert!(s.advance_in_seq("p1", 9).await.unwrap());
    let seq = s.get_peer_seq("p1").await.unwrap();
    assert_eq!((seq.out_seq, seq.in_seq), (2, 9));

    // Incoming queue.
    for (n, at) in [(1u64, 100i64), (2, 200)] {
        s.add_peer_inbox(&NewInboxEntry {
            peer_id: "p1".into(),
            received_at: at,
            sequence: n,
            kind: InboxKind::Aggregates,
            origin_claimed: "o".into(),
            hops: 0,
            receive_mode: ReceiveMode::Observe,
            payload_size: 3,
            payload_hash: [7; 32],
            payload: None,
        })
        .await
        .unwrap();
    }
    assert_eq!(s.count_peer_inbox("p1").await.unwrap(), 2);
    assert_eq!(s.list_peer_inbox(None, 10).await.unwrap().len(), 2);
    assert_eq!(s.prune_peer_inbox(150).await.unwrap(), 1);
    assert_eq!(s.count_peer_inbox("p1").await.unwrap(), 1);

    // Removal also clears the sequence row.
    s.remove_peer("p1").await.unwrap();
    assert!(matches!(
        s.get_peer_seq("p1").await,
        Err(StoreError::NotFound)
    ));
    assert!(matches!(
        s.remove_peer("p1").await,
        Err(StoreError::NotFound)
    ));
}

#[tokio::test]
async fn peer_store_trims_inbox_and_aggregates_source_usage_in_sql() {
    use swarmblock_master::store::{
        NewPeerDecision, PeerDecisionStore, PeerSourceUsage, ZoneStore,
    };
    let s = SqliteStore::open_in_memory(SqliteOptions::default())
        .await
        .unwrap();
    s.add_peer(&peer_record("p1", &HybridKeyPair::generate().unwrap()))
        .await
        .unwrap();
    s.add_peer(&peer_record("p2", &HybridKeyPair::generate().unwrap()))
        .await
        .unwrap();
    s.create_zone("z", "{}", 1).await.unwrap();
    for (peer, n) in [("p1", 1u64), ("p1", 2), ("p1", 3), ("p2", 1)] {
        s.add_peer_inbox(&NewInboxEntry {
            peer_id: peer.into(),
            received_at: 100,
            sequence: n,
            kind: InboxKind::Decision,
            origin_claimed: "o".into(),
            hops: 0,
            receive_mode: ReceiveMode::Observe,
            payload_size: 1,
            payload_hash: [1; 32],
            payload: None,
        })
        .await
        .unwrap();
    }
    assert_eq!(s.trim_peer_inbox("p1", 2).await.unwrap(), 1);
    let seqs: Vec<u64> = s
        .list_peer_inbox(Some("p1"), 10)
        .await
        .unwrap()
        .iter()
        .map(|r| r.sequence)
        .collect();
    assert_eq!(seqs, vec![2, 3]);
    assert_eq!(s.trim_peer_inbox("p1", 5).await.unwrap(), 0);
    assert_eq!(
        s.count_peer_inbox("p2").await.unwrap(),
        1,
        "other peers untouched"
    );

    let row = |n: u8, covered: u64, created: i64, expires: i64, peer: &str, contrib: &[&str]| {
        NewPeerDecision {
            zone_id: "z".into(),
            origin_master_id: "origin".into(),
            remote_decision_id: vec![n; 16],
            peer_id: peer.into(),
            contributors: contrib.iter().map(|c| (*c).to_owned()).collect(),
            local_decision_id: None,
            enforced: false,
            target: "192.0.2.1/32".into(),
            covered,
            created_at: created,
            expires_at: expires,
            foreign_decision: vec![0; 4],
            body: vec![0; 4],
        }
    };
    assert!(s
        .add_peer_decision(&row(1, 1, 1000, 9000, "p1", &["p1"]))
        .await
        .unwrap());
    assert!(s
        .add_peer_decision(&row(2, 256, 2000, 9000, "p1", &["p1", "p2"]))
        .await
        .unwrap());
    assert!(s
        .add_peer_decision(&row(3, 5, 500, 900, "p1", &["p1"]))
        .await
        .unwrap());
    assert!(s
        .add_peer_decision(&row(4, 7, 2000, 9000, "p2", &["p2"]))
        .await
        .unwrap());
    // since = 1500: two new ones (2 and 4 belong to p2); active at now = 1000: the expired
    // row 3 (expires 900) does not count.
    assert_eq!(
        s.peer_source_usage("p1", 1500, 1000).await.unwrap(),
        PeerSourceUsage {
            new_since: 1,
            active_units: 257
        }
    );
    assert_eq!(
        s.peer_source_usage("p2", 0, 1000).await.unwrap(),
        PeerSourceUsage {
            new_since: 1,
            active_units: 7
        }
    );
    assert_eq!(
        s.peer_source_usage("p1", 0, 100_000).await.unwrap(),
        PeerSourceUsage {
            new_since: 3,
            active_units: 0
        }
    );
    // Involvement as sender, origin or contributor.
    assert!(s
        .has_active_peer_decisions_involving("p1", 1000)
        .await
        .unwrap());
    assert!(s
        .has_active_peer_decisions_involving("origin", 1000)
        .await
        .unwrap());
    assert!(!s
        .has_active_peer_decisions_involving("p3", 1000)
        .await
        .unwrap());
    assert!(!s
        .has_active_peer_decisions_involving("p1", 100_000)
        .await
        .unwrap());
}

#[tokio::test]
async fn overlapping_decisions_query_returns_only_candidates_that_overlap() {
    use swarmblock_master::store::{DecisionStore, ZoneStore};
    use swarmblock_proto::v1::{Action, IpPrefix};
    let s = SqliteStore::open_in_memory(SqliteOptions::default())
        .await
        .unwrap();
    s.create_zone("z", "{}", 1).await.unwrap();
    let put = |n: u8, addr: Vec<u8>, len: u32, action: Action| {
        let s = &s;
        async move {
            s.put_decision(
                "z",
                DecisionBody {
                    decision_id: vec![n; 16],
                    target: Some(IpPrefix {
                        addr,
                        prefix_len: len,
                    }),
                    action: action as i32,
                    expires_at_ms: 10_000,
                    created_at_ms: 1,
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        }
    };
    put(1, vec![192, 0, 2, 5], 32, Action::Block).await;
    put(2, vec![192, 0, 2, 0], 24, Action::Block).await;
    put(3, vec![198, 51, 100, 7], 32, Action::Block).await;
    put(4, vec![10, 0, 0, 0], 8, Action::Block).await;
    put(5, vec![203, 0, 113, 0], 24, Action::Allow).await;
    let v6 = |last: u8| {
        let mut a = vec![0x20, 0x01, 0x0d, 0xb8];
        a.extend([0; 11]);
        a.push(last);
        a
    };
    put(6, v6(1), 128, Action::Block).await;
    let ids = |v: Vec<DecisionBody>| {
        let mut ids: Vec<u8> = v.iter().map(|d| d.decision_id[0]).collect();
        ids.sort_unstable();
        ids
    };
    let q = |net: &str| {
        let s = &s;
        let net: ipnet::IpNet = net.parse().unwrap();
        async move {
            s.active_decisions_overlapping("z", 100, &net)
                .await
                .unwrap()
        }
    };
    // Equal and supernet; allow decisions always included; foreign targets not.
    assert_eq!(ids(q("192.0.2.5/32").await), vec![1, 2, 5]);
    // Subnetworks of a /24.
    assert_eq!(ids(q("192.0.2.0/24").await), vec![1, 2, 5]);
    assert_eq!(ids(q("198.51.100.0/24").await), vec![3, 5]);
    // Wide supernet /8 contains nothing foreign.
    assert_eq!(ids(q("10.1.2.3/32").await), vec![4, 5]);
    // IPv6.
    assert_eq!(ids(q("2001:db8::1/128").await), vec![5, 6]);
    // Expired ones are not delivered.
    assert!(s
        .active_decisions_overlapping("z", 20_000, &"192.0.2.5/32".parse().unwrap())
        .await
        .unwrap()
        .is_empty());
}
