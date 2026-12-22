//! Integration tests: client service, evaluation, distribution, management
//! (real TCP connections, mTLS, temp directory).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use prost::Message;
use swarmblock_core::blocklist::{
    BlocklistReceiver, ControlReceiver, DecisionLimits, DryRunSource, LocalDryRun, TargetRef,
};
use swarmblock_core::crypto::{HybridKeyPair, CTX_ENROLL, CTX_SIGNAL_BATCH};
use swarmblock_core::net::ProtectedSet;
use swarmblock_core::pki::{generate_csr, identity_from_cert_der, Identity};
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_core::tls;
use swarmblock_core::transport::{connect, connect_enrollment};
use swarmblock_master::admin::{Actor, Admin, AdminError, DryRunScope};
use swarmblock_master::clock::{Clock, ManualClock};
use swarmblock_master::config::{AllowlistConfig, MasterConfig, ServiceConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::serve::{serve_client, serve_enrollment};
use swarmblock_master::signals::ClientCtx;
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{
    AuditLog, ClientKind, ClientStore, DecisionStore, ReplayStore, SqliteStore, ZoneStore,
};
use swarmblock_master::token::create_enrollment_token;
use swarmblock_master::util::uuid_v7;
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use swarmblock_proto::v1::{
    delta_op, sync_message, Action, BlocklistDelta, CaseKind, EnforcerCase, EnforcerCounters,
    EnforcerReport, EnforcerState, EnrollRequest, Evidence, HeartbeatRequest, IpPrefix,
    OverrideClass, Signal, SignalBatch, Signed, SubscribeRequest, SyncMessage,
};
use tokio::net::TcpListener;
use tonic::transport::Channel;
use tonic::{Code, Streaming};

const ZONE: &str = "test";
/// Non-reserved test address.
const BAD_IP: &str = "45.33.32.156";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-svc-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write_private(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

#[allow(clippy::field_reassign_with_default)]
fn test_policy() -> ZonePolicy {
    let mut p = ZonePolicy::default();
    p.t_local = 0.5;
    p.k_tiers = vec![(0, 2)];
    p.min_span_secs = 2;
    p.trust.initial_trust = 0.5;
    p.new_client_trust_threshold = 0.3;
    // Validation: peer.aggregate_max_score + max_trust * per_client_cap < t_local.
    p.per_client_cap = 0.5;
    p.peer.aggregate_max_score = 0.04;
    p
}

fn test_config(tmp: &TempDir, service: ServiceConfig, allowlist: AllowlistConfig) -> MasterConfig {
    MasterConfig {
        service,
        allowlist,
        ..MasterConfig::for_tests("m1", tmp.0.join("data"))
    }
}

struct Env {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    identity: Arc<MasterIdentity>,
    state: Arc<MasterState<SqliteStore>>,
    clock: Arc<ManualClock>,
    admin: Admin<SqliteStore>,
    enroll_addr: SocketAddr,
    grpc_addr: SocketAddr,
}

impl Env {
    async fn start() -> Self {
        Self::start_with(
            test_policy(),
            ServiceConfig::default(),
            AllowlistConfig::default(),
        )
        .await
    }

    async fn start_with(
        policy: ZonePolicy,
        service: ServiceConfig,
        allowlist: AllowlistConfig,
    ) -> Self {
        Self::start_tuned(policy, service, allowlist, |_| {}).await
    }

    /// As [`Self::start_with`]; `tune` adjusts the master configuration (e.g. admin networks).
    async fn start_tuned(
        policy: ZonePolicy,
        service: ServiceConfig,
        allowlist: AllowlistConfig,
        tune: impl FnOnce(&mut MasterConfig),
    ) -> Self {
        let tmp = TempDir::new();
        let mut cfg = test_config(&tmp, service, allowlist);
        tune(&mut cfg);
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let clock = Arc::new(ManualClock::new(swarmblock_master::util::now_millis()));
        store
            .create_zone(
                ZONE,
                &serde_json::to_string(&policy).unwrap(),
                clock.now_millis(),
            )
            .await
            .unwrap();
        let state = MasterState::new(store.clone(), identity.clone(), &cfg, clock.clone()).unwrap();
        let enroll_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_addr = enroll_listener.local_addr().unwrap();
        {
            let (identity, store, cfg) = (identity.clone(), store.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment(enroll_listener, &identity, store, &cfg)
                    .await
                    .unwrap();
            });
        }
        let grpc_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc_listener.local_addr().unwrap();
        {
            let (state, cfg) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_client(grpc_listener, state, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        Self {
            _tmp: tmp,
            cfg,
            store,
            identity,
            admin: Admin::new(state.clone()),
            state,
            clock,
            enroll_addr,
            grpc_addr,
        }
    }

    fn now(&self) -> i64 {
        self.clock.now_millis()
    }

    /// Enrolls a participant (`pending`).
    async fn enroll(&self, kind: ClientKind) -> TestClient {
        let text = create_enrollment_token(&self.cfg, ZONE, kind, Duration::from_secs(600))
            .await
            .unwrap();
        let token = swarmblock_core::enroll_token::EnrollmentToken::parse(&text).unwrap();
        let key = Arc::new(HybridKeyPair::generate().unwrap());
        let (csr, cert_key) = generate_csr(&Identity::Client {
            zone_id: "hint".into(),
            client_id: "hint".into(),
        })
        .unwrap();
        let cfg = tls::enrollment_client_config_pinned(token.master_ca_fingerprint).unwrap();
        let (channel, master_key, exporter) = connect_enrollment(
            &format!("http://localhost:{}", self.enroll_addr.port()),
            self.enroll_addr,
            cfg,
            key.clone(),
            token.master_key_id,
        )
        .await
        .unwrap();
        assert_eq!(master_key, *self.identity.public_key());
        let pk = key.public_key().to_bytes();
        let mut msg = Vec::new();
        msg.extend_from_slice(blake3::hash(&*token.secret).as_bytes());
        msg.extend_from_slice(blake3::hash(&csr).as_bytes());
        msg.extend_from_slice(&pk);
        msg.extend_from_slice(&exporter);
        let proof = key.sign(CTX_ENROLL, &msg).unwrap().to_bytes();
        let resp = EnrollmentServiceClient::new(channel)
            .enroll(EnrollRequest {
                token: token.secret.to_vec(),
                csr_der: csr,
                proof,
                hybrid_public_key: pk,
            })
            .await
            .unwrap()
            .into_inner();
        let ident = identity_from_cert_der(&resp.client_cert_der).unwrap();
        let (zone_id, client_id) = match ident {
            Identity::Client { zone_id, client_id } => (zone_id, client_id),
            Identity::Bouncer {
                zone_id,
                bouncer_id,
            } => (zone_id, bouncer_id),
            _ => panic!("unexpected identity"),
        };
        TestClient {
            key,
            cert: resp.client_cert_der,
            cert_key: cert_key.to_vec(),
            zone_id,
            client_id,
        }
    }

    /// Enrolls and approves.
    async fn active(&self, kind: ClientKind) -> TestClient {
        let c = self.enroll(kind).await;
        self.admin
            .approve_client(&c.zone_id, &c.client_id, &Actor::operator("op"))
            .await
            .unwrap();
        c
    }

    async fn channel(&self, c: &TestClient) -> Channel {
        let cfg = tls::client_config(
            self.identity.ca.cert_der(),
            std::slice::from_ref(&c.cert),
            &c.cert_key,
        )
        .unwrap();
        connect(
            &format!("http://localhost:{}", self.grpc_addr.port()),
            self.grpc_addr,
            cfg,
            c.key.clone(),
            &c.cert,
            self.identity.public_key().clone(),
        )
        .await
        .unwrap()
    }

    async fn api(&self, c: &TestClient) -> ClientServiceClient<Channel> {
        ClientServiceClient::new(self.channel(c).await)
    }

    async fn subscribe(&self, c: &TestClient, kind: ClientKind) -> Sub {
        let mut api = self.api(c).await;
        let stream = api
            .subscribe(SubscribeRequest { from_version: 0 })
            .await
            .unwrap()
            .into_inner();
        let own = match kind {
            ClientKind::Client => TargetRef::Client(c.client_id.clone()),
            ClientKind::Bouncer => TargetRef::Bouncer(c.client_id.clone()),
        };
        Sub {
            stream,
            bl: BlocklistReceiver::new(
                self.identity.public_key().clone(),
                ZONE,
                DecisionLimits::default(),
                10_000,
            ),
            ctl: ControlReceiver::new(self.identity.public_key().clone(), ZONE, own),
            clock: self.clock.clone(),
            snapshots: 0,
            deltas: 0,
            controls: 0,
        }
    }
}

struct TestClient {
    key: Arc<HybridKeyPair>,
    cert: Vec<u8>,
    cert_key: Vec<u8>,
    zone_id: String,
    client_id: String,
}

impl TestClient {
    fn sign(&self, batch: &SignalBatch) -> Signed {
        let payload = batch.encode_to_vec();
        let sig = self.key.sign(CTX_SIGNAL_BATCH, &payload).unwrap();
        Signed {
            payload,
            key_id: self.key.key_id().as_bytes().to_vec(),
            signature: sig.to_bytes(),
        }
    }
}

struct Sub {
    stream: Streaming<SyncMessage>,
    bl: BlocklistReceiver,
    ctl: ControlReceiver,
    clock: Arc<ManualClock>,
    snapshots: u32,
    deltas: u32,
    controls: u32,
}

impl Sub {
    /// Reads the next message and applies it.
    async fn step(&mut self) -> bool {
        let msg = match tokio::time::timeout(Duration::from_secs(10), self.stream.message()).await {
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) | Ok(Err(_)) => return false,
            Err(_) => panic!("timeout waiting for stream message"),
        };
        let now = self.clock.now_millis();
        match msg.message.unwrap() {
            sync_message::Message::Snapshot(s) => {
                self.bl.apply_snapshot(&s, now).unwrap();
                self.snapshots += 1;
            }
            sync_message::Message::Delta(d) => {
                self.bl.apply_delta(&d, now).unwrap();
                self.deltas += 1;
            }
            sync_message::Message::Control(c) => {
                self.ctl.apply_control(&c, now, Instant::now()).unwrap();
                self.controls += 1;
            }
        }
        true
    }

    /// Reads until `pred` holds.
    async fn until(&mut self, pred: impl Fn(&Self) -> bool) {
        while !pred(self) {
            assert!(self.step().await, "stream ended before condition was met");
        }
    }

    fn blocks(&self) -> Vec<IpNet> {
        let now = self.clock.now_millis();
        self.bl
            .desired_blocks(now, &ProtectedSet::new(), 1_000)
            .blocks
            .into_iter()
            .map(|b| b.0)
            .collect()
    }
}

fn sig(ip: &str, scenario: &str, observed_at_ms: i64) -> Signal {
    let ip: std::net::IpAddr = ip.parse().unwrap();
    Signal {
        signal_id: uuid_v7(observed_at_ms).unwrap().to_vec(),
        source_ip: match ip {
            std::net::IpAddr::V4(v) => v.octets().to_vec(),
            std::net::IpAddr::V6(v) => v.octets().to_vec(),
        },
        scenario: scenario.into(),
        severity: 5,
        evidence: Some(Evidence {
            count: 3,
            first_seen_ms: observed_at_ms - 1000,
            last_seen_ms: observed_at_ms,
            protocol: "ssh".into(),
            tcp_established: true,
            distinct_accounts: 2,
            distinct_paths: 0,
        }),
        observed_at_ms,
    }
}

fn batch(now: i64, signals: Vec<Signal>) -> SignalBatch {
    SignalBatch {
        batch_id: uuid_v7(now).unwrap().to_vec(),
        signals,
        sent_at_ms: now,
    }
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn op() -> Actor {
    Actor::operator("operator-1")
}

fn adm() -> Actor {
    Actor::admin("admin-1")
}

// ------------------------------------------------------------ Main flow

#[tokio::test]
async fn two_clients_create_decision_and_subscriber_gets_signed_list() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let sub_c = env.active(ClientKind::Bouncer).await;

    let mut sub = env.subscribe(&sub_c, ClientKind::Bouncer).await;
    sub.until(|s| s.snapshots == 1 && s.controls == 1).await;
    assert!(sub.blocks().is_empty());

    let now = env.now();
    let mut api_a = env.api(&a).await;
    let mut api_b = env.api(&b).await;
    let ack = api_a
        .push_signals(a.sign(&batch(
            now,
            vec![sig(BAD_IP, "ssh-bruteforce", now - 5_000)],
        )))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 0));
    // A single client does not reach k = 2.
    assert!(env
        .store
        .active_decisions(ZONE, now)
        .await
        .unwrap()
        .is_empty());
    let ack = api_b
        .push_signals(b.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 0));

    let decisions = env.store.active_decisions(ZONE, now).await.unwrap();
    assert_eq!(decisions.len(), 1);
    let d = &decisions[0];
    assert_eq!(d.action, i32::from(Action::Block));
    assert_eq!(d.origin_master_id, "m1");
    assert_eq!(d.zone_id, ZONE);
    assert_eq!(d.strike, 0);
    assert_eq!(d.decision_id.len(), 16);

    // The subscriber receives a signed delta that the receiver accepts with the
    // pinned master key.
    sub.until(|s| s.deltas >= 1).await;
    assert_eq!(sub.blocks(), vec![net(&format!("{BAD_IP}/32"))]);

    // A client connected later gets the decision via snapshot.
    let late = env.active(ClientKind::Client).await;
    let mut sub2 = env.subscribe(&late, ClientKind::Client).await;
    sub2.until(|s| s.snapshots == 1).await;
    assert_eq!(sub2.blocks(), vec![net(&format!("{BAD_IP}/32"))]);

    // Further signals do not create a second decision for the same target.
    api_b
        .push_signals(b.sign(&batch(
            now,
            vec![sig(BAD_IP, "ssh-bruteforce", now + 1_000)],
        )))
        .await
        .unwrap();
    assert_eq!(
        env.store.active_decisions(ZONE, now).await.unwrap().len(),
        1
    );

    // Heartbeat sets last_seen.
    let hb = api_a
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap()
        .into_inner();
    assert_eq!(hb.server_time_ms, now);
    let rec = env
        .store
        .get_client(ZONE, &a.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.last_seen, Some(now));
}

// ------------------------------------------------------- Single-client mode

/// Zone with `k = 1`; without the switch a single client cannot reach the threshold.
#[allow(clippy::field_reassign_with_default)]
fn single_client_policy(allow: bool) -> ZonePolicy {
    let mut p = test_policy();
    p.k_tiers = vec![(0, 1)];
    p.allow_single_client = allow;
    if allow {
        // max_trust * per_client_cap = 0.9 * 1.0 >= t_local = 0.5.
        p.per_client_cap = 1.0;
        p.trust.initial_trust = 0.9;
    }
    p
}

async fn push_two_signals(env: &Env, c: &TestClient) {
    let now = env.now();
    let mut api = env.api(c).await;
    for sg in [
        sig(BAD_IP, "ssh-bruteforce", now - 5_000),
        sig(BAD_IP, "ssh-bruteforce", now),
    ] {
        let ack = api
            .push_signals(c.sign(&batch(now, vec![sg])))
            .await
            .unwrap()
            .into_inner();
        assert_eq!((ack.accepted, ack.rejected), (1, 0));
    }
}

#[tokio::test]
async fn single_client_zone_without_switch_creates_no_decision() {
    let env = Env::start_with(
        single_client_policy(false),
        ServiceConfig::default(),
        AllowlistConfig::default(),
    )
    .await;
    let a = env.active(ClientKind::Client).await;
    push_two_signals(&env, &a).await;
    assert!(env
        .store
        .active_decisions(ZONE, env.now())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn single_client_zone_with_switch_blocks_alone_and_stays_in_zone() {
    let env = Env::start_with(
        single_client_policy(true),
        ServiceConfig::default(),
        AllowlistConfig::default(),
    )
    .await;
    let a = env.active(ClientKind::Client).await;
    let sub_c = env.active(ClientKind::Bouncer).await;
    let mut sub = env.subscribe(&sub_c, ClientKind::Bouncer).await;
    sub.until(|s| s.snapshots == 1 && s.controls == 1).await;

    push_two_signals(&env, &a).await;
    let decisions = env.store.active_decisions(ZONE, env.now()).await.unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].action, i32::from(Action::Block));
    assert!(!decisions[0].shareable, "k = 1 verlaesst die Zone nie");
    sub.until(|s| s.deltas >= 1).await;
    assert_eq!(sub.blocks(), vec![net(&format!("{BAD_IP}/32"))]);
}

#[tokio::test]
async fn policy_without_single_client_field_still_loads() {
    let p: ZonePolicy = serde_json::from_str("{}").unwrap();
    assert!(!p.allow_single_client);
    p.validate().unwrap();
}

// --------------------------------------------------------- Check order

#[tokio::test]
async fn bouncer_cannot_push_signals() {
    let env = Env::start().await;
    let bouncer = env.active(ClientKind::Bouncer).await;
    let now = env.now();
    let err = env
        .api(&bouncer)
        .await
        .push_signals(bouncer.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::PermissionDenied);
    // Heartbeat is allowed.
    env.api(&bouncer)
        .await
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap();
}

#[tokio::test]
async fn replayed_batch_is_rejected() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let now = env.now();
    let signed = a.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)]));
    let mut api = env.api(&a).await;
    api.push_signals(signed.clone()).await.unwrap();
    let err = api.push_signals(signed).await.unwrap_err();
    assert_eq!(err.code(), Code::AlreadyExists);
}

/// Executes SQL directly against the database of the test master (fault injection).
async fn raw_sql(env: &Env, sql: &str) {
    use sqlx::sqlite::SqliteConnectOptions;
    use sqlx::{ConnectOptions, Connection};
    let mut conn = SqliteConnectOptions::new()
        .filename(env.cfg.db_path())
        .connect()
        .await
        .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(sql))
        .execute(&mut conn)
        .await
        .unwrap();
    conn.close().await.unwrap();
}

#[tokio::test]
async fn internal_failure_forgets_batch_id_so_retry_is_processed() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let now = env.now();
    let mut api_a = env.api(&a).await;
    let mut api_b = env.api(&b).await;
    api_a
        .push_signals(a.sign(&batch(
            now,
            vec![sig(BAD_IP, "ssh-bruteforce", now - 5_000)],
        )))
        .await
        .unwrap();

    // Writing the decision fails (injected database error).
    raw_sql(
        &env,
        "CREATE TRIGGER inject_failure BEFORE INSERT ON decisions \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .await;
    let b_batch = batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)]);
    let err = api_b.push_signals(b.sign(&b_batch)).await.unwrap_err();
    assert_eq!(err.code(), Code::Internal);
    assert!(!env
        .store
        .has_seen_batch(&b.client_id, &b_batch.batch_id)
        .await
        .unwrap());
    assert!(env
        .store
        .active_decisions(ZONE, now)
        .await
        .unwrap()
        .is_empty());

    // Repetition of the same batch: no AlreadyExists, the decision arises;
    // the already recorded signal is not counted twice (duplicate).
    raw_sql(&env, "DROP TRIGGER inject_failure").await;
    let ack = api_b
        .push_signals(b.sign(&b_batch))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (0, 1));
    assert_eq!(
        env.store.active_decisions(ZONE, now).await.unwrap().len(),
        1
    );
    assert!(env
        .store
        .has_seen_batch(&b.client_id, &b_batch.batch_id)
        .await
        .unwrap());
}

#[tokio::test]
async fn duplicate_signal_id_is_dropped_per_client() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let now = env.now();
    let mut api_a = env.api(&a).await;
    let mut api_b = env.api(&b).await;
    let s = sig(BAD_IP, "ssh-bruteforce", now);

    let ack = api_a
        .push_signals(a.sign(&batch(now, vec![s.clone()])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 0));
    // Same signal_id in a new batch of the same client and twice in the same batch.
    let ack = api_a
        .push_signals(a.sign(&batch(now + 1, vec![s.clone(), s.clone()])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (0, 2));
    // The same signal_id of another client is not a duplicate.
    let ack = api_b
        .push_signals(b.sign(&batch(now + 2, vec![s])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 0));
}

#[tokio::test]
async fn bad_signature_and_foreign_key_id_are_rejected_without_touching_replay_state() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let other = env.active(ClientKind::Client).await;
    let now = env.now();
    let b = batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)]);
    let mut api = env.api(&a).await;

    // Signature of a foreign key, key_id of the client.
    let mut forged = other.sign(&b);
    forged.key_id = a.key.key_id().as_bytes().to_vec();
    let err = api.push_signals(forged).await.unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert!(!env
        .store
        .has_seen_batch(&a.client_id, &b.batch_id)
        .await
        .unwrap());

    // Foreign key_id (valid signature of the other client).
    let err = api.push_signals(other.sign(&b)).await.unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert!(!env
        .store
        .has_seen_batch(&a.client_id, &b.batch_id)
        .await
        .unwrap());

    // Manipulated payload with valid signature.
    let mut tampered = a.sign(&b);
    tampered.payload.push(0);
    assert!(api.push_signals(tampered).await.is_err());
    assert!(!env
        .store
        .has_seen_batch(&a.client_id, &b.batch_id)
        .await
        .unwrap());

    // The same batch with a valid signature is accepted afterwards.
    let ack = api.push_signals(a.sign(&b)).await.unwrap().into_inner();
    assert_eq!(ack.accepted, 1);
    assert!(env
        .store
        .has_seen_batch(&a.client_id, &b.batch_id)
        .await
        .unwrap());

    // The abuse is recorded in the audit log.
    let audit = env.store.list(50, None).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "client.abuse"));
}

#[tokio::test]
async fn limits_are_enforced() {
    let svc = ServiceConfig {
        push_per_minute: 1,
        push_burst: 2,
        max_signals_per_batch: 3,
        max_push_bytes: 4096,
        ..ServiceConfig::default()
    };
    let env = Env::start_with(test_policy(), svc, AllowlistConfig::default()).await;
    let a = env.active(ClientKind::Client).await;
    let now = env.now();
    let mut api = env.api(&a).await;

    // too many signals
    let many: Vec<Signal> = (0..4)
        .map(|i| sig(BAD_IP, "ssh-bruteforce", now + i))
        .collect();
    let err = api
        .push_signals(a.sign(&batch(now, many)))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::InvalidArgument);

    // too large a payload (counts as a second call in the burst)
    let big = Signed {
        payload: vec![0; 5000],
        key_id: a.key.key_id().as_bytes().to_vec(),
        signature: vec![0; 10],
    };
    let err = api.push_signals(big).await.unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);

    // burst used up
    let err = api
        .push_signals(a.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
}

// ------------------------------------------------------ Signal validation

#[tokio::test]
async fn reserved_addresses_and_unknown_scenarios_are_dropped() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let now = env.now();
    let signals = vec![
        sig("10.1.2.3", "ssh-bruteforce", now),
        sig("192.168.0.5", "ssh-bruteforce", now),
        sig("127.0.0.1", "ssh-bruteforce", now),
        sig("::ffff:10.0.0.1", "ssh-bruteforce", now),
        sig("fd00::1", "ssh-bruteforce", now),
        sig(BAD_IP, "no-such-scenario", now),
        sig(BAD_IP, "ssh-bruteforce", now),
    ];
    let ack = env
        .api(&a)
        .await
        .push_signals(a.sign(&batch(now, signals)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 6));
}

#[tokio::test]
async fn observed_at_outside_window_is_dropped() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let now = env.now();
    let min = 60_000;
    let signals = vec![
        sig(BAD_IP, "ssh-bruteforce", now - 11 * min),
        sig(BAD_IP, "ssh-bruteforce", now + 11 * min),
        sig(BAD_IP, "ssh-bruteforce", now - 9 * min),
        sig(BAD_IP, "ssh-bruteforce", now + 9 * min),
    ];
    let ack = env
        .api(&a)
        .await
        .push_signals(a.sign(&batch(now, signals)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (2, 2));
}

#[tokio::test]
async fn many_allowlist_hits_cost_trust_and_are_audited() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let before = env
        .store
        .get_client(ZONE, &a.client_id)
        .await
        .unwrap()
        .unwrap()
        .trust;
    assert!(
        (before - 0.5).abs() < 1e-9,
        "approve sets the initial trust"
    );
    let now = env.now();
    let signals: Vec<Signal> = (0..12)
        .map(|i| sig(&format!("10.0.0.{}", i + 1), "ssh-bruteforce", now))
        .collect();
    let ack = env
        .api(&a)
        .await
        .push_signals(a.sign(&batch(now, signals)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (0, 12));
    assert_eq!(env.state.run_trust_flush().await.unwrap(), 1);
    let after = env
        .store
        .get_client(ZONE, &a.client_id)
        .await
        .unwrap()
        .unwrap()
        .trust;
    assert!(after < before, "{after} < {before}");
    let audit = env.store.list(50, None).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "client.abuse"));
}

#[tokio::test]
async fn failed_trust_write_back_is_retried_by_the_next_flush() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let trust_of = |env: &Env| {
        let store = env.store.clone();
        let client_id = a.client_id.clone();
        async move {
            store
                .get_client(ZONE, &client_id)
                .await
                .unwrap()
                .unwrap()
                .trust
        }
    };
    let before = trust_of(&env).await;
    let now = env.now();
    let signals: Vec<Signal> = (0..12)
        .map(|i| sig(&format!("10.0.0.{}", i + 1), "ssh-bruteforce", now))
        .collect();
    let ack = env
        .api(&a)
        .await
        .push_signals(a.sign(&batch(now, signals)))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (0, 12));

    // The write fails (injected database error): nothing is written, the client stays marked.
    raw_sql(
        &env,
        "CREATE TRIGGER fail_trust BEFORE UPDATE OF trust ON clients \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .await;
    assert_eq!(env.state.run_trust_flush().await.unwrap(), 0);
    assert_eq!(trust_of(&env).await, before);

    // The next flush, with the database working again, writes the changed trust.
    raw_sql(&env, "DROP TRIGGER fail_trust").await;
    assert_eq!(env.state.run_trust_flush().await.unwrap(), 1);
    let after = trust_of(&env).await;
    assert!(after < before, "{after} < {before}");
}

#[tokio::test]
async fn independent_confirmation_raises_trust_of_earlier_reporter() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let now = env.now();
    let ctx = |c: &TestClient, addr: &str| ClientCtx {
        zone_id: ZONE.into(),
        client_id: c.client_id.clone(),
        remote_addr: addr.parse().unwrap(),
        trust: 0.5,
    };
    // Independent subnetworks: the later reporter confirms the earlier one.
    env.state
        .process_batch(
            &ctx(&a, "198.18.1.1:1"),
            &batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now - 3_000)]),
        )
        .await
        .unwrap();
    env.state
        .process_batch(
            &ctx(&b, "198.18.2.2:1"),
            &batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)]),
        )
        .await
        .unwrap();
    env.state.run_trust_flush().await.unwrap();
    let ta = env
        .store
        .get_client(ZONE, &a.client_id)
        .await
        .unwrap()
        .unwrap()
        .trust;
    assert!(ta > 0.5, "earlier reporter gained trust: {ta}");
}

#[tokio::test]
async fn decision_for_address_of_own_active_client_is_suppressed() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let victim = env.active(ClientKind::Client).await;
    // The address of an own active client (in practice from its connection).
    env.state
        .note_client_ip(ZONE, &victim.client_id, BAD_IP.parse().unwrap());
    let now = env.now();
    let ctx = |c: &TestClient, addr: &str| ClientCtx {
        zone_id: ZONE.into(),
        client_id: c.client_id.clone(),
        remote_addr: addr.parse().unwrap(),
        trust: 0.5,
    };
    env.state
        .process_batch(
            &ctx(&a, "198.18.1.1:1"),
            &batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now - 5_000)]),
        )
        .await
        .unwrap();
    env.state
        .process_batch(
            &ctx(&b, "198.18.2.2:1"),
            &batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)]),
        )
        .await
        .unwrap();
    assert!(env
        .store
        .active_decisions(ZONE, now)
        .await
        .unwrap()
        .is_empty());
    let audit = env.store.list(50, None).await.unwrap();
    assert!(audit
        .iter()
        .any(|e| e.action == "decision.suppressed_own_client"));
    assert!(audit.iter().any(|e| e.action == "signal.own_client_ip"));
}

#[tokio::test]
async fn manual_block_cuts_out_addresses_of_own_active_clients() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    env.state
        .note_client_ip(ZONE, &a.client_id, "46.33.8.9".parse().unwrap());
    let r = env
        .admin
        .add_manual_block(
            ZONE,
            net("46.33.8.0/24"),
            Duration::from_secs(3600),
            &op(),
            "x",
        )
        .await
        .unwrap();
    assert_eq!(r.cut_out, vec![net("46.33.8.9/32")]);
    assert!(!r.decisions.is_empty());
    for d in &r.decisions {
        let n = swarmblock_core::blocklist::ip_prefix_to_net(d.target.as_ref().unwrap()).unwrap();
        assert!(!n.contains(&net("46.33.8.9/32")));
    }
}

#[tokio::test]
async fn admin_wide_block_cut_by_client_ip_keeps_all_parts_admin_wide_and_unshareable() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    env.state
        .note_client_ip(ZONE, &a.client_id, "46.33.8.9".parse().unwrap());
    let r = env
        .admin
        .add_manual_block(
            ZONE,
            net("46.33.0.0/16"),
            Duration::from_secs(3600),
            &adm(),
            "x",
        )
        .await
        .unwrap();
    assert_eq!(r.cut_out, vec![net("46.33.8.9/32")]);
    assert!(r.decisions.len() > 1);
    for d in &r.decisions {
        // Also narrow parts of a broad block remain broad admin blocks and
        // never leave the master.
        assert_eq!(d.override_class, i32::from(OverrideClass::AdminWide));
        assert!(!d.shareable);
        assert_eq!(d.audit_id, r.audit_id.to_string());
    }
}

#[tokio::test]
async fn manual_block_on_admin_network_is_fully_protected() {
    let env = Env::start_tuned(
        test_policy(),
        ServiceConfig::default(),
        AllowlistConfig::default(),
        |c| c.admin_allowed_networks = vec!["46.44.0.0/16".into()],
    )
    .await;
    match env
        .admin
        .add_manual_block(
            ZONE,
            net("46.44.0.0/16"),
            Duration::from_secs(3600),
            &adm(),
            "x",
        )
        .await
    {
        Err(AdminError::FullyProtected(cut)) => assert_eq!(cut, vec![net("46.44.0.0/16")]),
        other => panic!("unexpected: {other:?}"),
    }
}

#[tokio::test]
async fn automatic_decision_on_admin_network_is_suppressed() {
    let env = Env::start_tuned(
        test_policy(),
        ServiceConfig::default(),
        AllowlistConfig::default(),
        |c| c.admin_allowed_networks = vec!["46.44.0.0/16".into()],
    )
    .await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let now = env.now();
    let ctx = |c: &TestClient, addr: &str| ClientCtx {
        zone_id: ZONE.into(),
        client_id: c.client_id.clone(),
        remote_addr: addr.parse().unwrap(),
        trust: 0.5,
    };
    env.state
        .process_batch(
            &ctx(&a, "198.18.1.1:1"),
            &batch(now, vec![sig("46.44.1.1", "ssh-bruteforce", now - 5_000)]),
        )
        .await
        .unwrap();
    env.state
        .process_batch(
            &ctx(&b, "198.18.2.2:1"),
            &batch(now, vec![sig("46.44.1.1", "ssh-bruteforce", now)]),
        )
        .await
        .unwrap();
    assert!(env
        .store
        .active_decisions(ZONE, now)
        .await
        .unwrap()
        .is_empty());
    let audit = env.store.list(50, None).await.unwrap();
    assert!(audit
        .iter()
        .any(|e| e.action == "decision.suppressed_never_block"));
}

#[tokio::test]
async fn client_ip_table_overflow_is_reported_once_per_minute() {
    let env = Env::start().await;
    let ip: std::net::IpAddr = "46.55.1.1".parse().unwrap();
    for i in 0..100_000 {
        env.state.note_client_ip(ZONE, &format!("c{i}"), ip);
    }
    // The table is full: the new client is not remembered.
    assert!(!env.state.note_client_ip(ZONE, "overflow-1", ip));
    env.state.report_client_ip_overflow().await;
    let overflow_count = |entries: &[swarmblock_master::store::AuditEvent]| {
        entries
            .iter()
            .filter(|e| e.action == "alarm.client_ip_overflow")
            .count()
    };
    assert_eq!(overflow_count(&env.store.list(200, None).await.unwrap()), 1);
    // Further discard within the minute: no second report.
    env.state.note_client_ip(ZONE, "overflow-2", ip);
    env.state.report_client_ip_overflow().await;
    assert_eq!(overflow_count(&env.store.list(200, None).await.unwrap()), 1);
    env.clock.advance(60_000);
    env.state.note_client_ip(ZONE, "overflow-3", ip);
    env.state.report_client_ip_overflow().await;
    assert_eq!(overflow_count(&env.store.list(200, None).await.unwrap()), 2);
}

#[tokio::test]
async fn last_addr_is_persisted_restored_and_signals_are_counted() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let mut api = env.api(&a).await;
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    let rec = env
        .store
        .get_client(ZONE, &a.client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.last_addr.as_deref(), Some("127.0.0.1"));

    let fresh = MasterState::new(
        env.store.clone(),
        env.identity.clone(),
        &env.cfg,
        env.clock.clone(),
    )
    .unwrap();
    fresh.restore_runtime().await.unwrap();
    // After loading the address is known: remembering it again reports no change.
    assert!(!fresh.note_client_ip(ZONE, &a.client_id, "127.0.0.1".parse().unwrap()));

    let now = env.now();
    api.push_signals(a.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap();
    let counts = env.state.signal_counts(ZONE, now - 3_600_000);
    assert_eq!(
        counts,
        vec![(a.client_id.clone(), "ssh-bruteforce".to_owned(), 1)]
    );
}

// ------------------------------------------------------------ Sessions

#[tokio::test]
async fn unsuspended_client_is_approved_again_and_its_session_works() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    env.admin
        .suspend_client(&c.zone_id, &c.client_id, &op())
        .await
        .unwrap();
    env.admin
        .unsuspend_client(&c.zone_id, &c.client_id, &op())
        .await
        .unwrap();
    // Pending again: unsuspending once more is refused, and the client has no session yet.
    assert!(env
        .admin
        .unsuspend_client(&c.zone_id, &c.client_id, &op())
        .await
        .is_err());
    env.admin
        .approve_client(&c.zone_id, &c.client_id, &op())
        .await
        .unwrap();
    let mut api = env.api(&c).await;
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
}

#[tokio::test]
async fn suspend_ends_running_subscribe_stream() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    let mut sub = env.subscribe(&c, ClientKind::Client).await;
    sub.until(|s| s.snapshots == 1).await;
    assert_eq!(env.state.sessions.active(ZONE, &c.client_id), 1);

    env.admin
        .suspend_client(&c.zone_id, &c.client_id, &op())
        .await
        .unwrap();
    // The stream ends (error or end) without the client doing anything.
    let ended =
        tokio::time::timeout(Duration::from_secs(10), async { while sub.step().await {} }).await;
    assert!(ended.is_ok(), "stream must end after suspend");
    // New calls on the existing connection are rejected as well.
    let err = api
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
}

#[tokio::test]
async fn removed_client_is_revoked_and_loses_access() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    env.admin
        .remove_client(&c.zone_id, &c.client_id, &adm())
        .await
        .unwrap();
    // existing connection: record gone -> rejected
    assert_eq!(
        api.heartbeat(HeartbeatRequest::default())
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    // Key ID is on the revocation list
    use swarmblock_master::store::{RevocationKind, RevocationStore};
    assert!(env
        .store
        .is_revoked(RevocationKind::KeyId, c.key.key_id().as_bytes())
        .await
        .unwrap());
}

// ------------------------------------------------------------ Manual blocks

#[tokio::test]
async fn manual_block_prefix_rules() {
    let env = Env::start().await;
    // Operator: /24 ok, /16 rejected
    let ok = env
        .admin
        .add_manual_block(
            ZONE,
            net("45.33.32.0/24"),
            Duration::from_secs(3600),
            &op(),
            "",
        )
        .await
        .unwrap();
    assert_eq!(ok.decisions.len(), 1);
    assert_eq!(
        ok.decisions[0].override_class,
        i32::from(OverrideClass::None)
    );
    // Narrow manual blocks are divisible and go to peers as a single source.
    assert!(ok.decisions[0].shareable);
    assert!(ok.decisions[0].single_source);
    assert!(matches!(
        env.admin
            .add_manual_block(
                ZONE,
                net("46.33.0.0/16"),
                Duration::from_secs(3600),
                &op(),
                "why"
            )
            .await,
        Err(AdminError::Prefix(_))
    ));
    // Admin: /16 with reason and TTL ok
    let wide = env
        .admin
        .add_manual_block(
            ZONE,
            net("46.33.0.0/16"),
            Duration::from_secs(3600),
            &adm(),
            "scanner farm",
        )
        .await
        .unwrap();
    let d = &wide.decisions[0];
    assert_eq!(d.override_class, i32::from(OverrideClass::AdminWide));
    assert!(!d.shareable);
    assert_eq!(d.audit_id, wide.audit_id.to_string());
    assert_eq!(
        d.source,
        i32::from(swarmblock_proto::v1::DecisionSource::Manual)
    );
    // /15 rejected, also for admin
    assert!(matches!(
        env.admin
            .add_manual_block(
                ZONE,
                net("46.34.0.0/15"),
                Duration::from_secs(3600),
                &adm(),
                "why"
            )
            .await,
        Err(AdminError::Prefix(_))
    ));
    // without reason, with too long a TTL, without TTL
    assert!(matches!(
        env.admin
            .add_manual_block(
                ZONE,
                net("47.33.0.0/16"),
                Duration::from_secs(3600),
                &adm(),
                "  "
            )
            .await,
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        env.admin
            .add_manual_block(
                ZONE,
                net("47.33.0.0/16"),
                Duration::from_secs(8 * 86_400),
                &adm(),
                "x"
            )
            .await,
        Err(AdminError::Invalid(_))
    ));
    assert!(matches!(
        env.admin
            .add_manual_block(ZONE, net("47.33.0.0/16"), Duration::ZERO, &adm(), "x")
            .await,
        Err(AdminError::Invalid(_))
    ));
    // Audit entry exists
    let audit = env.store.list(50, None).await.unwrap();
    assert!(audit
        .iter()
        .any(|e| e.id == wide.audit_id && e.action == "decision.manual_block"));
}

#[tokio::test]
async fn manual_block_respects_wide_block_cap_and_allowlists() {
    let svc = ServiceConfig {
        max_admin_wide_blocks: 1,
        ..ServiceConfig::default()
    };
    let mut allow = AllowlistConfig::default();
    allow.zones.insert(ZONE.into(), vec!["46.33.8.0/24".into()]);
    let env = Env::start_with(test_policy(), svc, allow).await;

    // protected range is cut out and reported
    let r = env
        .admin
        .add_manual_block(
            ZONE,
            net("46.33.0.0/16"),
            Duration::from_secs(3600),
            &adm(),
            "x",
        )
        .await
        .unwrap();
    assert!(r.decisions.len() > 1);
    assert_eq!(r.cut_out, vec![net("46.33.8.0/24")]);
    for d in &r.decisions {
        let n = swarmblock_core::blocklist::ip_prefix_to_net(d.target.as_ref().unwrap()).unwrap();
        assert!(!n.contains(&net("46.33.8.0/24")) && !net("46.33.8.0/24").contains(&n));
    }
    // cap for broad blocks
    assert!(matches!(
        env.admin
            .add_manual_block(
                ZONE,
                net("47.33.0.0/16"),
                Duration::from_secs(3600),
                &adm(),
                "x"
            )
            .await,
        Err(AdminError::TooManyWideBlocks)
    ));
    // completely protected (built-in list)
    match env
        .admin
        .add_manual_block(
            ZONE,
            net("192.168.1.0/24"),
            Duration::from_secs(3600),
            &op(),
            "",
        )
        .await
    {
        Err(AdminError::FullyProtected(cut)) => assert_eq!(cut, vec![net("192.168.1.0/24")]),
        other => panic!("unexpected: {other:?}"),
    }
    // unknown zone
    assert!(matches!(
        env.admin
            .add_manual_block(
                "nope",
                net("45.33.32.0/24"),
                Duration::from_secs(60),
                &op(),
                ""
            )
            .await,
        Err(AdminError::NotFound)
    ));
}

#[tokio::test]
async fn allow_lifts_block_for_subscribers() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let blk = env
        .admin
        .add_manual_block(
            ZONE,
            net(&format!("{BAD_IP}/32")),
            Duration::from_secs(3600),
            &op(),
            "",
        )
        .await
        .unwrap();
    let mut sub = env.subscribe(&c, ClientKind::Client).await;
    sub.until(|s| s.snapshots == 1).await;
    assert_eq!(sub.blocks(), vec![net(&format!("{BAD_IP}/32"))]);

    let allow = env
        .admin
        .add_allow(
            ZONE,
            net(&format!("{BAD_IP}/32")),
            Duration::from_secs(3600),
            &op(),
            "customer",
        )
        .await
        .unwrap();
    assert_eq!(
        allow.removed_blocks,
        vec![blk.decisions[0].decision_id.clone()]
    );
    sub.until(|s| s.deltas >= 1 && s.blocks().is_empty()).await;
    assert!(sub.blocks().is_empty());

    // An allow prevents new automatic decisions for the target.
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let now = env.now();
    env.api(&a)
        .await
        .push_signals(a.sign(&batch(
            now,
            vec![sig(BAD_IP, "ssh-bruteforce", now - 5_000)],
        )))
        .await
        .unwrap();
    env.api(&b)
        .await
        .push_signals(b.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap();
    let active = env.store.active_decisions(ZONE, now).await.unwrap();
    assert!(active.iter().all(|d| d.action == i32::from(Action::Allow)));

    // remove_decision removes the allow decision again.
    assert!(env
        .admin
        .remove_decision(ZONE, &allow.decision.decision_id, &op())
        .await
        .unwrap());
    assert!(!env
        .admin
        .remove_decision(ZONE, &allow.decision.decision_id, &op())
        .await
        .unwrap());
}

// ------------------------------------------------------------ Dry run

#[tokio::test]
async fn dry_run_control_is_signed_and_accepted() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut sub = env.subscribe(&c, ClientKind::Client).await;
    sub.until(|s| s.snapshots == 1 && s.controls == 1).await;
    let status = |s: &Sub| {
        s.ctl.effective_dry_run(
            LocalDryRun {
                enabled: false,
                until: None,
            },
            Instant::now(),
            true,
        )
    };
    assert!(!status(&sub).active);

    // Zone: admin only
    assert!(matches!(
        env.admin
            .set_dry_run(&DryRunScope::Zone(ZONE.into()), true, None, &op())
            .await,
        Err(AdminError::Forbidden(_))
    ));
    env.admin
        .set_dry_run(&DryRunScope::Zone(ZONE.into()), true, None, &adm())
        .await
        .unwrap();
    // After the change the master delivers new control information.
    loop {
        assert!(sub.step().await);
        let st = status(&sub);
        if st.active {
            assert_eq!(st.sources, vec![DryRunSource::Zone]);
            break;
        }
    }

    // Client switch (operator allowed), bound to the client_id.
    env.admin
        .set_dry_run(&DryRunScope::Zone(ZONE.into()), false, None, &adm())
        .await
        .unwrap();
    env.admin
        .set_dry_run(
            &DryRunScope::Client {
                zone_id: c.zone_id.clone(),
                client_id: c.client_id.clone(),
            },
            true,
            Some(env.now() + 3_600_000),
            &op(),
        )
        .await
        .unwrap();
    loop {
        assert!(sub.step().await);
        let st = status(&sub);
        if st.sources == vec![DryRunSource::Target] {
            break;
        }
    }

    // Master-wide
    env.admin
        .set_dry_run(&DryRunScope::Master, true, None, &adm())
        .await
        .unwrap();
    loop {
        assert!(sub.step().await);
        if status(&sub).sources.contains(&DryRunSource::MasterGlobal) {
            break;
        }
    }
    // A deadline in the past is rejected.
    assert!(matches!(
        env.admin
            .set_dry_run(&DryRunScope::Master, true, Some(env.now() - 1), &adm())
            .await,
        Err(AdminError::Invalid(_))
    ));
}

// ------------------------------------------------------------ Expiry, snapshots

#[tokio::test]
async fn expiry_produces_remove_delta() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    env.admin
        .add_manual_block(
            ZONE,
            net(&format!("{BAD_IP}/32")),
            Duration::from_secs(60),
            &op(),
            "",
        )
        .await
        .unwrap();
    let mut sub = env.subscribe(&c, ClientKind::Client).await;
    sub.until(|s| s.snapshots == 1).await;
    assert_eq!(sub.blocks().len(), 1);

    env.clock.advance(61_000);
    assert_eq!(env.state.run_expire().await.unwrap(), 1);
    // Further runs find nothing.
    assert_eq!(env.state.run_expire().await.unwrap(), 0);
    sub.until(|s| s.deltas >= 1).await;
    assert!(sub.blocks().is_empty());
    assert!(env
        .store
        .active_decisions(ZONE, env.now())
        .await
        .unwrap()
        .is_empty());
}

#[tokio::test]
async fn oversized_snapshot_drops_lowest_scores_and_raises_alarm() {
    let svc = ServiceConfig {
        snapshot_max_entries: 2,
        ..ServiceConfig::default()
    };
    let env = Env::start_with(test_policy(), svc, AllowlistConfig::default()).await;
    for ip in ["45.33.32.1/32", "45.33.32.2/32", "45.33.32.3/32"] {
        env.admin
            .add_manual_block(ZONE, net(ip), Duration::from_secs(3600), &op(), "")
            .await
            .unwrap();
    }
    let c = env.active(ClientKind::Client).await;
    let mut sub = env.subscribe(&c, ClientKind::Client).await;
    sub.until(|s| s.snapshots == 1).await;
    assert_eq!(sub.blocks().len(), 2);
    let audit = env.store.list(50, None).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "snapshot.truncated"));
}

#[tokio::test]
async fn subscribe_with_cursor_gets_delta_or_snapshot_when_unchanged() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut sub = env.subscribe(&c, ClientKind::Client).await;
    sub.until(|s| s.snapshots == 1).await;
    drop(sub);
    env.admin
        .add_manual_block(
            ZONE,
            net(&format!("{BAD_IP}/32")),
            Duration::from_secs(3600),
            &op(),
            "",
        )
        .await
        .unwrap();
    let mut api = env.api(&c).await;
    let mut stream = api
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap()
        .into_inner();
    // Cursor 1 is current: snapshot renews the validity.
    let _ = stream.message().await.unwrap();
    let mut stream = api
        .subscribe(SubscribeRequest { from_version: 1 })
        .await
        .unwrap()
        .into_inner();
    let m = stream.message().await.unwrap().unwrap();
    assert!(matches!(
        m.message,
        Some(sync_message::Message::Snapshot(_))
    ));
    // Outdated cursor 0 < current, but > 0 does not exist; cursor 1 + new change -> delta.
    env.admin
        .add_manual_block(
            ZONE,
            net("45.33.32.200/32"),
            Duration::from_secs(3600),
            &op(),
            "",
        )
        .await
        .unwrap();
    let mut stream = api
        .subscribe(SubscribeRequest { from_version: 1 })
        .await
        .unwrap()
        .into_inner();
    let m = stream.message().await.unwrap().unwrap();
    let Some(sync_message::Message::Delta(d)) = m.message else {
        panic!("expected delta");
    };
    let delta = BlocklistDelta::decode(d.payload.as_slice()).unwrap();
    assert_eq!((delta.from_version, delta.to_version), (1, 2));
    assert!(matches!(delta.ops[0].op, Some(delta_op::Op::Upsert(_))));
    // Unknown (too high) cursor -> snapshot
    let mut stream = api
        .subscribe(SubscribeRequest { from_version: 99 })
        .await
        .unwrap()
        .into_inner();
    let m = stream.message().await.unwrap().unwrap();
    assert!(matches!(
        m.message,
        Some(sync_message::Message::Snapshot(_))
    ));
}

// ------------------------------------------------------------ run

#[tokio::test]
async fn run_starts_listeners_and_shuts_down_on_signal() {
    let tmp = TempDir::new();
    let free = || {
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap()
    };
    let mut cfg = test_config(&tmp, ServiceConfig::default(), AllowlistConfig::default());
    cfg.grpc_listen = free();
    cfg.enroll_listen = free();
    cfg.admin_listen = free();
    cfg.metrics_listen = free();
    init(&cfg).await.unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    let grpc = cfg.grpc_listen;
    let enroll = cfg.enroll_listen;
    let admin = cfg.admin_listen;
    let metrics = cfg.metrics_listen;
    let task = tokio::spawn(swarmblock_master::run::run(cfg, async move {
        let _ = rx.await;
    }));
    let mut up = false;
    for _ in 0..100 {
        if tokio::net::TcpStream::connect(grpc).await.is_ok()
            && tokio::net::TcpStream::connect(enroll).await.is_ok()
            && tokio::net::TcpStream::connect(admin).await.is_ok()
            && tokio::net::TcpStream::connect(metrics).await.is_ok()
        {
            up = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(up, "listeners did not come up");
    tx.send(()).unwrap();
    let res = tokio::time::timeout(Duration::from_secs(20), task)
        .await
        .expect("shutdown in time")
        .unwrap();
    assert!(res.is_ok(), "{res:?}");
}

// ------------------------------------------------------------ Metrics and health

fn http_client() -> reqwest::Client {
    // Only http:// is used; the TLS provider must still be set.
    let tls =
        tokio_rustls::rustls::ClientConfig::builder_with_provider(Arc::new(tls::crypto_provider()))
            .with_protocol_versions(&[&tokio_rustls::rustls::version::TLS13])
            .unwrap()
            .with_root_certificates(tokio_rustls::rustls::RootCertStore::empty())
            .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .no_proxy()
        .build()
        .unwrap()
}

#[tokio::test]
async fn metrics_endpoint_exposes_counters_without_ip_addresses_and_enforces_token() {
    let handle = swarmblock_master::metrics::install_recorder().unwrap();
    let env = Env::start().await;
    let jobs = swarmblock_master::jobs::spawn_jobs(env.state.clone());
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let bouncer = env.active(ClientKind::Bouncer).await;
    // Dry-run status for the gauges.
    env.admin
        .set_dry_run(&DryRunScope::Master, true, None, &adm())
        .await
        .unwrap();
    let mut sub = env.subscribe(&bouncer, ClientKind::Bouncer).await;
    sub.until(|s| s.snapshots == 1 && s.controls == 1).await;

    let now = env.now();
    let mut api_a = env.api(&a).await;
    let mut api_b = env.api(&b).await;
    let first = a.sign(&batch(
        now,
        vec![
            sig(BAD_IP, "ssh-bruteforce", now - 5_000),
            sig("45.33.32.157", "no-such-scenario", now),
        ],
    ));
    let ack = api_a
        .push_signals(first.clone())
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 1));
    // Replay of the same batch
    assert_eq!(
        api_a.push_signals(first).await.unwrap_err().code(),
        Code::AlreadyExists
    );
    api_b
        .push_signals(b.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap();
    sub.until(|s| s.deltas >= 1).await;

    let secret = "metrics-token-0123456789";
    let token_file = env._tmp.0.join("metrics-token");
    write_private(&token_file, &format!("{secret}\n"));
    let token = swarmblock_master::metrics::MetricsToken::from_file(&token_file).unwrap();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(swarmblock_master::metrics::serve_metrics(
        listener,
        handle.clone(),
        Some(token),
        env.state.clone(),
        std::future::pending::<()>(),
    ));
    let http = http_client();

    // Token required
    let r = http.get(format!("{base}/metrics")).send().await.unwrap();
    assert_eq!(r.status(), 401);
    let r = http
        .get(format!("{base}/metrics"))
        .bearer_auth("wrong-token-0123456789")
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 401);
    // /healthz without token, only "ok"
    let r = http.get(format!("{base}/healthz")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    assert_eq!(r.text().await.unwrap(), "ok");

    let mut text = String::new();
    for _ in 0..100 {
        let r = http
            .get(format!("{base}/metrics"))
            .bearer_auth(secret)
            .send()
            .await
            .unwrap();
        assert_eq!(r.status(), 200);
        text = r.text().await.unwrap();
        if text.contains("swarmblock_job_duration_seconds") {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for name in [
        "swarmblock_signals_accepted_total",
        "swarmblock_signals_rejected_total",
        "swarmblock_batches_rejected_total",
        "swarmblock_decisions_created_total",
        "swarmblock_decisions_active",
        "swarmblock_snapshots_sent_total",
        "swarmblock_deltas_sent_total",
        "swarmblock_streams_active",
        "swarmblock_enrollments_total",
        "swarmblock_job_duration_seconds",
        "swarmblock_job_runs_total",
        "swarmblock_dry_run_active",
        "swarmblock_dry_run_clients",
        "swarmblock_ca_expires_in_seconds",
        "swarmblock_server_cert_expires_in_seconds",
        "swarmblock_job_runs_total{job=\"server_cert\"",
    ] {
        assert!(text.contains(name), "missing {name} in:\n{text}");
    }
    assert!(text.contains(r#"reason="unknown_scenario""#), "{text}");
    assert!(text.contains(r#"reason="replay""#), "{text}");
    assert!(text.contains(r#"result="success""#), "{text}");
    assert!(
        text.contains(r#"swarmblock_dry_run_active{scope="master"} 1"#),
        "{text}"
    );
    // No IP addresses in the output.
    for ip in [BAD_IP, "45.33.32.157", "127.0.0.1"] {
        assert!(!text.contains(ip), "{ip} leaked in metrics output");
    }

    // Without token file /metrics is open.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let open = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(swarmblock_master::metrics::serve_metrics(
        listener,
        handle,
        None,
        env.state.clone(),
        std::future::pending::<()>(),
    ));
    let r = http.get(format!("{open}/metrics")).send().await.unwrap();
    assert_eq!(r.status(), 200);
    env.state.begin_shutdown();
    let _ = jobs.await;
}

#[tokio::test]
async fn grpc_health_reports_serving_and_not_serving_on_shutdown() {
    use tonic_health::pb::health_check_response::ServingStatus;
    use tonic_health::pb::health_client::HealthClient;
    use tonic_health::pb::HealthCheckRequest;

    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    // Second client listener with controllable shutdown.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, rx) = tokio::sync::oneshot::channel::<()>();
    {
        let (state, cfg) = (env.state.clone(), env.cfg.clone());
        tokio::spawn(async move {
            serve_client(listener, state, &cfg, async move {
                let _ = rx.await;
            })
            .await
            .unwrap();
        });
    }
    let tls_cfg = tls::client_config(
        env.identity.ca.cert_der(),
        std::slice::from_ref(&c.cert),
        &c.cert_key,
    )
    .unwrap();
    let channel = connect(
        &format!("http://localhost:{}", addr.port()),
        addr,
        tls_cfg,
        c.key.clone(),
        &c.cert,
        env.identity.public_key().clone(),
    )
    .await
    .unwrap();
    let mut health = HealthClient::new(channel);
    for service in ["", "swarmblock.v1.ClientService"] {
        let r = health
            .check(HealthCheckRequest {
                service: service.into(),
            })
            .await
            .unwrap()
            .into_inner();
        assert_eq!(r.status, ServingStatus::Serving as i32, "{service}");
    }
    let mut watch = health
        .watch(HealthCheckRequest {
            service: String::new(),
        })
        .await
        .unwrap()
        .into_inner();
    let first = watch.message().await.unwrap().unwrap();
    assert_eq!(first.status, ServingStatus::Serving as i32);
    tx.send(()).unwrap();
    let next = tokio::time::timeout(Duration::from_secs(10), watch.message())
        .await
        .expect("status change in time")
        .unwrap()
        .unwrap();
    assert_eq!(next.status, ServingStatus::NotServing as i32);
}

// ------------------------------------------------ Stream limits, rate limits, races

#[tokio::test]
async fn oldest_stream_of_a_client_is_ended_above_the_per_client_limit() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut first = env.subscribe(&c, ClientKind::Client).await;
    first.until(|s| s.snapshots == 1).await;
    let mut second = env.subscribe(&c, ClientKind::Client).await;
    second.until(|s| s.snapshots == 1).await;
    let mut third = env.subscribe(&c, ClientKind::Client).await;
    third.until(|s| s.snapshots == 1).await;
    // Default: 2 streams per client; the oldest ends.
    let ended = tokio::time::timeout(Duration::from_secs(10), async {
        while first.step().await {}
    })
    .await;
    assert!(ended.is_ok(), "oldest stream must be ended");
    second.step().await;
    assert_eq!(env.state.sessions.active(ZONE, &c.client_id), 2);
}

#[tokio::test]
async fn total_stream_limit_yields_resource_exhausted() {
    let svc = ServiceConfig {
        max_streams_total: 1,
        ..ServiceConfig::default()
    };
    let env = Env::start_with(test_policy(), svc, AllowlistConfig::default()).await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let mut sub_a = env.subscribe(&a, ClientKind::Client).await;
    sub_a.until(|s| s.snapshots == 1).await;
    let err = env
        .api(&b)
        .await
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    // The existing stream remains untouched.
    assert_eq!(env.state.sessions.active(ZONE, &a.client_id), 1);
}

#[tokio::test]
async fn subscribe_and_heartbeat_are_rate_limited_per_client() {
    let svc = ServiceConfig {
        subscribe_per_minute: 1,
        subscribe_burst: 2,
        heartbeat_per_minute: 1,
        heartbeat_burst: 2,
        ..ServiceConfig::default()
    };
    let env = Env::start_with(test_policy(), svc, AllowlistConfig::default()).await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    for _ in 0..2 {
        api.subscribe(SubscribeRequest { from_version: 0 })
            .await
            .unwrap();
        api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    }
    let err = api
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    let err = api
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    // Another client is not affected.
    let other = env.active(ClientKind::Client).await;
    env.api(&other)
        .await
        .heartbeat(HeartbeatRequest::default())
        .await
        .unwrap();
}

#[tokio::test]
async fn heartbeat_writes_last_seen_at_most_every_30_seconds() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    let seen = |env: &Env, c: &TestClient| {
        let store = env.store.clone();
        let (z, id) = (c.zone_id.clone(), c.client_id.clone());
        async move { store.get_client(&z, &id).await.unwrap().unwrap().last_seen }
    };
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    let t1 = seen(&env, &c).await;
    assert!(t1.is_some());
    env.clock.advance(5_000);
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    assert_eq!(seen(&env, &c).await, t1, "no DB write within 30 s");
    env.clock.advance(30_000);
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    assert_eq!(seen(&env, &c).await, Some(env.now()));
}

#[tokio::test]
async fn concurrent_subscribes_of_the_same_version_share_one_signed_snapshot() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let first = |mut s: Streaming<SyncMessage>| async move {
        match s.message().await.unwrap().unwrap().message.unwrap() {
            sync_message::Message::Snapshot(signed) => signed,
            _ => panic!("snapshot expected"),
        }
    };
    let sa = env
        .api(&a)
        .await
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap()
        .into_inner();
    let sb = env
        .api(&b)
        .await
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap()
        .into_inner();
    let (x, y) = (first(sa).await, first(sb).await);
    assert_eq!(x.payload, y.payload);
    assert_eq!(x.signature, y.signature, "signature must be reused");
}

#[tokio::test]
async fn session_is_released_when_client_became_inactive_after_connect() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    api.heartbeat(HeartbeatRequest::default()).await.unwrap();
    // Change status without `terminate` (like a race between check and registration).
    raw_sql(
        &env,
        &format!(
            "UPDATE clients SET status = 'suspended' WHERE client_id = '{}'",
            c.client_id
        ),
    )
    .await;
    let err = api
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap_err();
    assert_eq!(err.code(), Code::Unauthenticated);
    assert_eq!(env.state.sessions.active(ZONE, &c.client_id), 0);
}

#[tokio::test]
async fn oversized_batch_costs_no_verification_budget_and_no_replay_entry() {
    let svc = ServiceConfig {
        max_signals_per_batch: 3,
        verify_per_minute: 1,
        verify_burst: 1,
        ..ServiceConfig::default()
    };
    let env = Env::start_with(test_policy(), svc, AllowlistConfig::default()).await;
    let a = env.active(ClientKind::Client).await;
    let now = env.now();
    let mut api = env.api(&a).await;
    let many: Vec<Signal> = (0..4)
        .map(|i| sig(BAD_IP, "ssh-bruteforce", now + i))
        .collect();
    let big = batch(now, many);
    for _ in 0..3 {
        let err = api.push_signals(a.sign(&big)).await.unwrap_err();
        assert_eq!(err.code(), Code::InvalidArgument);
    }
    assert!(!env
        .store
        .has_seen_batch(&a.client_id, &big.batch_id)
        .await
        .unwrap());
    // The check cost budget (1) is untouched: a valid batch is accepted.
    let ack = api
        .push_signals(a.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!(ack.accepted, 1);
}

#[tokio::test]
async fn client_approved_with_explicit_start_trust_decides_alone_in_single_client_zone() {
    let env = Env::start_with(
        single_client_policy(true),
        ServiceConfig::default(),
        AllowlistConfig::default(),
    )
    .await;
    let c = env.enroll(ClientKind::Client).await;
    env.admin
        .approve_client_with(&c.zone_id, &c.client_id, &Actor::admin("adm"), Some(0.9))
        .await
        .unwrap();
    let rec = env
        .store
        .get_client(ZONE, &c.client_id)
        .await
        .unwrap()
        .unwrap();
    assert!((rec.trust - 0.9).abs() < 1e-12, "trust {}", rec.trust);

    push_two_signals(&env, &c).await;
    let decisions = env.store.active_decisions(ZONE, env.now()).await.unwrap();
    assert_eq!(decisions.len(), 1);
    assert_eq!(decisions[0].action, i32::from(Action::Block));
    assert!(!decisions[0].shareable, "k = 1 verlaesst die Zone nie");
}

// ------------------------------------------------------------ enforcer report

fn enforcer_report(
    report_time_ms: i64,
    dry_run_active: bool,
    unreachable_counters: u64,
) -> swarmblock_proto::v1::EnforcerReport {
    swarmblock_proto::v1::EnforcerReport {
        report_time_ms,
        counters: Some(swarmblock_proto::v1::EnforcerCounters {
            immediate_blocked: unreachable_counters,
            ..Default::default()
        }),
        state: Some(swarmblock_proto::v1::EnforcerState {
            backend: "nftables".into(),
            dry_run_active,
            list_version: 3,
            fallback_active: false,
            list_expired: false,
            dry_run_sources: vec![],
        }),
        cases: vec![swarmblock_proto::v1::EnforcerCase {
            kind: swarmblock_proto::v1::CaseKind::Cut as i32,
            target: Some(swarmblock_proto::v1::IpPrefix {
                addr: vec![192, 0, 2, 0],
                prefix_len: 24,
            }),
            decision_id: vec![9; 16],
            time_ms: report_time_ms,
        }],
    }
}

async fn audit_count(env: &Env, action: &str) -> usize {
    env.store
        .list(500, None)
        .await
        .unwrap()
        .iter()
        .filter(|e| e.action == action)
        .count()
}

#[tokio::test]
async fn heartbeat_stores_valid_enforcer_report_and_drops_invalid_one_with_ok() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    // Valid report: stored.
    let now = env.now();
    api.heartbeat(swarmblock_proto::v1::HeartbeatRequest {
        report: Some(enforcer_report(now, false, 4)),
        enforcer_unreachable: false,
    })
    .await
    .unwrap();
    let snap = env
        .state
        .enforcer_reports
        .snapshot(ZONE, &c.client_id)
        .unwrap();
    assert_eq!(snap.report.unwrap().counters.unwrap().immediate_blocked, 4);
    assert_eq!(snap.received_ms, now);

    // Invalid report (too many cases): the heartbeat is still OK, the old report stays.
    env.clock.advance(60_000);
    let mut bad = enforcer_report(env.now(), false, 99);
    bad.cases = (0..21)
        .map(|_| swarmblock_proto::v1::EnforcerCase {
            kind: swarmblock_proto::v1::CaseKind::Cut as i32,
            target: Some(swarmblock_proto::v1::IpPrefix {
                addr: vec![192, 0, 2, 0],
                prefix_len: 24,
            }),
            decision_id: vec![],
            time_ms: env.now(),
        })
        .collect();
    api.heartbeat(swarmblock_proto::v1::HeartbeatRequest {
        report: Some(bad),
        enforcer_unreachable: false,
    })
    .await
    .expect("heartbeat with invalid report must succeed");
    let snap = env
        .state
        .enforcer_reports
        .snapshot(ZONE, &c.client_id)
        .unwrap();
    assert_eq!(snap.report.unwrap().counters.unwrap().immediate_blocked, 4);
    assert_eq!(snap.received_ms, now);

    // Empty heartbeat (older clients): still OK.
    env.clock.advance(60_000);
    api.heartbeat(swarmblock_proto::v1::HeartbeatRequest::default())
        .await
        .unwrap();
}

#[tokio::test]
async fn enforcer_alarms_are_audited_and_deduplicated_per_hour() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let mut api = env.api(&c).await;
    let unreachable = swarmblock_proto::v1::HeartbeatRequest {
        report: None,
        enforcer_unreachable: true,
    };
    api.heartbeat(unreachable.clone()).await.unwrap();
    env.clock.advance(60_000);
    api.heartbeat(unreachable.clone()).await.unwrap();
    assert_eq!(audit_count(&env, "alarm.enforcer_unreachable").await, 1);
    // After one hour the alarm is raised again.
    env.clock.advance(3_600_000);
    api.heartbeat(unreachable).await.unwrap();
    assert_eq!(audit_count(&env, "alarm.enforcer_unreachable").await, 2);
    // The state itself shows the unreachable enforcer.
    assert!(
        env.state
            .enforcer_reports
            .snapshot(ZONE, &c.client_id)
            .unwrap()
            .unreachable
    );
}

#[tokio::test]
async fn dry_run_alarm_only_when_the_master_did_not_request_it() {
    let env = Env::start().await;
    let unrequested = env.active(ClientKind::Client).await;
    let requested = env.active(ClientKind::Client).await;
    let now = env.now();
    env.api(&unrequested)
        .await
        .heartbeat(swarmblock_proto::v1::HeartbeatRequest {
            report: Some(enforcer_report(now, true, 0)),
            enforcer_unreachable: false,
        })
        .await
        .unwrap();
    assert_eq!(audit_count(&env, "alarm.dry_run_unrequested").await, 1);

    // The master requests dry run for the zone: no alarm for the second client.
    env.admin
        .set_dry_run(&DryRunScope::Zone(ZONE.into()), true, None, &adm())
        .await
        .unwrap();
    env.api(&requested)
        .await
        .heartbeat(swarmblock_proto::v1::HeartbeatRequest {
            report: Some(enforcer_report(now, true, 0)),
            enforcer_unreachable: false,
        })
        .await
        .unwrap();
    assert_eq!(audit_count(&env, "alarm.dry_run_unrequested").await, 1);
}

// ------------------------------------------------------------ Enforcer report (heartbeat)

/// Valid enforcer report with no cases, at master time `now`.
fn report_at(now: i64) -> EnforcerReport {
    EnforcerReport {
        report_time_ms: now,
        counters: Some(EnforcerCounters::default()),
        state: Some(EnforcerState {
            backend: "nftables".into(),
            dry_run_active: false,
            list_version: 1,
            fallback_active: false,
            list_expired: false,
            dry_run_sources: vec![],
        }),
        cases: vec![],
    }
}

#[tokio::test]
async fn oversized_heartbeat_is_rejected_before_decoding_and_normal_traffic_works() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Client).await;
    let now = env.now();
    let mut api = env.api(&c).await;

    // Thousands of small cases: far above the heartbeat limit of 16 KiB.
    let mut big = report_at(now);
    big.cases = (0..3_000)
        .map(|_| EnforcerCase {
            kind: CaseKind::Cut as i32,
            target: Some(IpPrefix {
                addr: vec![192, 0, 2, 0],
                prefix_len: 24,
            }),
            decision_id: vec![0; 16],
            time_ms: now,
        })
        .collect();
    let request = HeartbeatRequest {
        report: Some(big),
        enforcer_unreachable: false,
    };
    assert!(prost::Message::encoded_len(&request) > 16 * 1024);
    let err = api.heartbeat(request).await.unwrap_err();
    assert_eq!(err.code(), Code::ResourceExhausted);
    assert!(env
        .state
        .enforcer_reports
        .snapshot(&c.zone_id, &c.client_id)
        .is_none());

    // A normal heartbeat with a report is accepted and stored.
    api.heartbeat(HeartbeatRequest {
        report: Some(report_at(now)),
        enforcer_unreachable: false,
    })
    .await
    .unwrap();
    assert!(env
        .state
        .enforcer_reports
        .snapshot(&c.zone_id, &c.client_id)
        .is_some());
    // Pushes are unaffected.
    push_two_signals(&env, &c).await;
}

#[tokio::test]
async fn suspended_and_removed_clients_lose_their_enforcer_state() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    for c in [&a, &b] {
        let mut api = env.api(c).await;
        api.heartbeat(HeartbeatRequest {
            report: Some(report_at(env.now())),
            enforcer_unreachable: false,
        })
        .await
        .unwrap();
        assert!(env
            .state
            .enforcer_reports
            .snapshot(&c.zone_id, &c.client_id)
            .is_some());
    }
    env.admin
        .suspend_client(&a.zone_id, &a.client_id, &op())
        .await
        .unwrap();
    env.admin
        .remove_client(&b.zone_id, &b.client_id, &adm())
        .await
        .unwrap();
    for c in [&a, &b] {
        assert!(env
            .state
            .enforcer_reports
            .snapshot(&c.zone_id, &c.client_id)
            .is_none());
    }
}

#[tokio::test]
async fn failed_strike_write_keeps_the_stored_decision_audited_and_published() {
    let env = Env::start().await;
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let sub_c = env.active(ClientKind::Bouncer).await;
    let mut sub = env.subscribe(&sub_c, ClientKind::Bouncer).await;
    sub.until(|s| s.snapshots == 1 && s.controls == 1).await;
    let now = env.now();
    let mut api_a = env.api(&a).await;
    let mut api_b = env.api(&b).await;
    api_a
        .push_signals(a.sign(&batch(
            now,
            vec![sig(BAD_IP, "ssh-bruteforce", now - 5_000)],
        )))
        .await
        .unwrap();

    // Every strike write fails (injected database error) after the decision is stored.
    raw_sql(
        &env,
        "CREATE TRIGGER fail_strikes BEFORE INSERT ON strikes \
         BEGIN SELECT RAISE(ABORT, 'injected failure'); END",
    )
    .await;
    let ack = api_b
        .push_signals(b.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap()
        .into_inner();
    assert_eq!((ack.accepted, ack.rejected), (1, 0));

    // Stored, audited and published: the subscriber receives the block.
    assert_eq!(
        env.store.active_decisions(ZONE, now).await.unwrap().len(),
        1
    );
    let audit = env.store.list(1000, None).await.unwrap();
    assert!(audit.iter().any(|e| e.action == "decision.create"));
    sub.until(|s| !s.blocks().is_empty()).await;
}

/// Signed payload of the first snapshot a new subscriber of `c` receives.
async fn first_snapshot(env: &Env, c: &TestClient) -> Vec<u8> {
    let mut api = env.api(c).await;
    let mut stream = api
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap()
        .into_inner();
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(10), stream.message())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Some(sync_message::Message::Snapshot(s)) = msg.message {
            return s.payload;
        }
    }
}

#[tokio::test]
async fn snapshot_is_reused_until_the_zone_version_or_the_allowlist_changes() {
    let env = Env::start().await;
    let c = env.active(ClientKind::Bouncer).await;
    let first = first_snapshot(&env, &c).await;
    // Same version and allowlist, young: the cached signed snapshot goes out again.
    assert_eq!(first_snapshot(&env, &c).await, first);

    // A new decision changes the zone version: a new snapshot.
    let a = env.active(ClientKind::Client).await;
    let b = env.active(ClientKind::Client).await;
    let now = env.now();
    let mut api_a = env.api(&a).await;
    let mut api_b = env.api(&b).await;
    api_a
        .push_signals(a.sign(&batch(
            now,
            vec![sig(BAD_IP, "ssh-bruteforce", now - 5_000)],
        )))
        .await
        .unwrap();
    api_b
        .push_signals(b.sign(&batch(now, vec![sig(BAD_IP, "ssh-bruteforce", now)])))
        .await
        .unwrap();
    let second = first_snapshot(&env, &c).await;
    assert_ne!(second, first);
    assert_eq!(first_snapshot(&env, &c).await, second);

    // An allowlist change with the same zone version: a new snapshot as well.
    env.state
        .replace_allowlist(None, vec![net("198.51.100.0/24")]);
    env.state.bump_allowlist_versions(None).await.unwrap();
    env.state.bump_control();
    assert_ne!(first_snapshot(&env, &c).await, second);
}
