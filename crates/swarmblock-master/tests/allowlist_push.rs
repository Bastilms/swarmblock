//! Master-Allowlist in der signierten Verteilung (TECH_STACK 2.2/2.10): eine
//! Änderung der Allowlist erreicht laufende Subscriptions als neuer signierter
//! Snapshot mit der neuen Liste (echte TCP-Verbindung, mTLS).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ipnet::IpNet;
use swarmblock_core::blocklist::{
    BlocklistError, BlocklistReceiver, ControlReceiver, DecisionLimits, TargetRef,
};
use swarmblock_core::crypto::{HybridKeyPair, CTX_ENROLL};
use swarmblock_core::pki::{generate_csr, identity_from_cert_der, Identity};
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_core::tls;
use swarmblock_core::transport::{connect, connect_enrollment};
use swarmblock_master::admin::{Actor, Admin};
use swarmblock_master::clock::{Clock, ManualClock};
use swarmblock_master::config::{AllowlistConfig, MasterConfig, ServiceConfig};
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::serve::{serve_client, serve_enrollment};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{ClientKind, DecisionStore, SqliteStore, ZoneStore};
use swarmblock_master::token::create_enrollment_token;
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::enrollment_service_client::EnrollmentServiceClient;
use swarmblock_proto::v1::{sync_message, EnrollRequest, Signed, SubscribeRequest, SyncMessage};
use tokio::net::TcpListener;
use tonic::transport::Channel;
use tonic::Streaming;

const ZONE: &str = "test";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        aws_lc_rs::rand::fill(&mut r).unwrap();
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-allow-{hex}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

#[allow(clippy::field_reassign_with_default)]
fn test_policy() -> ZonePolicy {
    let mut p = ZonePolicy::default();
    p.t_local = 0.5;
    p.k_tiers = vec![(0, 2)];
    p.min_span_secs = 2;
    p.trust.initial_trust = 0.5;
    p.new_client_trust_threshold = 0.3;
    p.per_client_cap = 0.5;
    p.peer.aggregate_max_score = 0.04;
    p
}

struct Env {
    _tmp: TempDir,
    clock: Arc<ManualClock>,
    store: Arc<SqliteStore>,
    state: Arc<MasterState<SqliteStore>>,
    admin: Admin<SqliteStore>,
    identity: Arc<MasterIdentity>,
    enroll_addr: SocketAddr,
    grpc_addr: SocketAddr,
    cfg: MasterConfig,
}

impl Env {
    async fn start() -> Self {
        let tmp = TempDir::new();
        let cfg = MasterConfig {
            service: ServiceConfig::default(),
            allowlist: AllowlistConfig::default(),
            ..MasterConfig::for_tests("m1", tmp.0.join("data"))
        };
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
                &serde_json::to_string(&test_policy()).unwrap(),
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
            clock,
            admin: Admin::new(state.clone()),
            store,
            state,
            identity,
            enroll_addr,
            grpc_addr,
            cfg,
        }
    }

    /// Enrollt und gibt einen Teilnehmer frei.
    async fn active(&self, kind: ClientKind) -> TestClient {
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
        let (zone_id, client_id) = match identity_from_cert_der(&resp.client_cert_der).unwrap() {
            Identity::Client { zone_id, client_id } => (zone_id, client_id),
            Identity::Bouncer {
                zone_id,
                bouncer_id,
            } => (zone_id, bouncer_id),
            _ => panic!("unexpected identity"),
        };
        self.admin
            .approve_client(&zone_id, &client_id, &Actor::operator("op"))
            .await
            .unwrap();
        TestClient {
            key,
            cert: resp.client_cert_der,
            cert_key: cert_key.to_vec(),
            client_id,
        }
    }

    /// Replaces the allowlist of a zone (`zone = None`: global), mirroring `put_allowlist`
    /// in api/handlers.rs: replace the list, bump the version per effective change, signal.
    /// Persisting and the `allowlist_lock` (internal only) are omitted here.
    async fn set_allowlist(&self, zone: Option<&str>, nets: Vec<IpNet>) {
        let before = (*self.state.allow()).clone();
        self.state.replace_allowlist(zone, nets);
        self.state
            .bump_allowlist_versions(&before, zone)
            .await
            .unwrap();
        self.state.bump_control();
    }

    /// Current version of a zone in the store.
    async fn version(&self, zone: &str) -> u64 {
        self.store
            .snapshot(zone, self.clock.now_millis())
            .await
            .unwrap()
            .version
    }

    async fn subscribe(&self, c: &TestClient) -> Sub {
        self.subscribe_from(c, 0).await
    }

    /// Subscribes from a known version (like a reconnecting client).
    async fn subscribe_from(&self, c: &TestClient, from_version: u64) -> Sub {
        let cfg = tls::client_config(
            self.identity.ca.cert_der(),
            std::slice::from_ref(&c.cert),
            &c.cert_key,
        )
        .unwrap();
        let channel: Channel = connect(
            &format!("http://localhost:{}", self.grpc_addr.port()),
            self.grpc_addr,
            cfg,
            c.key.clone(),
            &c.cert,
            self.identity.public_key().clone(),
        )
        .await
        .unwrap();
        let stream = ClientServiceClient::new(channel)
            .subscribe(SubscribeRequest { from_version })
            .await
            .unwrap()
            .into_inner();
        Sub {
            stream,
            bl: BlocklistReceiver::new(
                self.identity.public_key().clone(),
                ZONE,
                DecisionLimits::default(),
                10_000,
            ),
            ctl: ControlReceiver::new(
                self.identity.public_key().clone(),
                ZONE,
                TargetRef::Bouncer(c.client_id.clone()),
            ),
            clock: self.clock.clone(),
            snapshots: 0,
            last_snapshot: None,
        }
    }
}

struct TestClient {
    key: Arc<HybridKeyPair>,
    cert: Vec<u8>,
    cert_key: Vec<u8>,
    client_id: String,
}

struct Sub {
    stream: Streaming<SyncMessage>,
    bl: BlocklistReceiver,
    ctl: ControlReceiver,
    clock: Arc<ManualClock>,
    snapshots: u32,
    /// Last received signed snapshot (kept for replay tests).
    last_snapshot: Option<Signed>,
}

impl Sub {
    /// Liest die nächste Nachricht und wendet sie an.
    async fn step(&mut self) {
        let msg = match tokio::time::timeout(Duration::from_secs(10), self.stream.message()).await {
            Ok(Ok(Some(m))) => m,
            Ok(Ok(None)) | Ok(Err(_)) => panic!("stream ended"),
            Err(_) => panic!("timeout waiting for stream message"),
        };
        let now = self.clock.now_millis();
        match msg.message.unwrap() {
            sync_message::Message::Snapshot(s) => {
                self.bl.apply_snapshot(&s, now).unwrap();
                self.snapshots += 1;
                self.last_snapshot = Some(s);
            }
            sync_message::Message::Delta(d) => self.bl.apply_delta(&d, now).unwrap(),
            sync_message::Message::Control(c) => {
                self.ctl.apply_control(&c, now, Instant::now()).unwrap();
            }
        }
    }

    /// Liest, bis mindestens `n` Snapshots angekommen sind.
    async fn until_snapshots(&mut self, n: u32) {
        while self.snapshots < n {
            self.step().await;
        }
    }
}

#[tokio::test]
async fn allowlist_change_reaches_subscribed_bouncer_as_signed_snapshot() {
    let env = Env::start().await;
    let bouncer = env.active(ClientKind::Bouncer).await;
    let mut sub = env.subscribe(&bouncer).await;
    sub.until_snapshots(1).await;
    assert!(sub.bl.master_allowlist().is_empty());

    // Das, was `PUT /api/v1/allowlist/global` (api/handlers.rs `put_allowlist`) tut:
    // Liste ersetzen und die Steuer-Benachrichtigung auslösen.
    env.set_allowlist(None, vec![net("198.51.100.0/24")]).await;
    sub.until_snapshots(2).await;
    assert_eq!(sub.bl.master_allowlist(), &[net("198.51.100.0/24")]);

    // Zonale Liste wird ebenfalls verteilt (zusätzlich zur globalen).
    env.set_allowlist(Some(ZONE), vec![net("203.0.113.0/24")])
        .await;
    sub.until_snapshots(3).await;
    let mut got = sub.bl.master_allowlist().to_vec();
    got.sort();
    let mut want = vec![net("198.51.100.0/24"), net("203.0.113.0/24")];
    want.sort();
    assert_eq!(got, want);
}

#[tokio::test]
async fn allowlist_versions_strictly_increase_and_old_snapshots_cannot_be_replayed() {
    let env = Env::start().await;
    let bouncer = env.active(ClientKind::Bouncer).await;
    let mut sub = env.subscribe(&bouncer).await;
    sub.until_snapshots(1).await;
    let v0 = sub.bl.current_version().unwrap();
    let empty = sub.last_snapshot.clone().unwrap();
    let now = sub.clock.now_millis();

    // Addition: new version, and the snapshot sent before the change is rejected.
    env.set_allowlist(None, vec![net("198.51.100.0/24")]).await;
    sub.until_snapshots(2).await;
    let v1 = sub.bl.current_version().unwrap();
    assert!(v1 > v0, "version must grow: {v0} -> {v1}");
    assert_eq!(sub.bl.master_allowlist(), &[net("198.51.100.0/24")]);
    let added = sub.last_snapshot.clone().unwrap();
    assert!(matches!(
        sub.bl.apply_snapshot(&empty, now),
        Err(BlocklistError::Rollback { .. })
    ));
    assert_eq!(sub.bl.master_allowlist(), &[net("198.51.100.0/24")]);

    // Removal: also a new version; the snapshot containing the entry must not come back.
    env.set_allowlist(None, vec![]).await;
    sub.until_snapshots(3).await;
    let v2 = sub.bl.current_version().unwrap();
    assert!(v2 > v1, "version must grow: {v1} -> {v2}");
    assert!(sub.bl.master_allowlist().is_empty());
    assert!(matches!(
        sub.bl.apply_snapshot(&added, now),
        Err(BlocklistError::Rollback { .. })
    ));
    assert!(sub.bl.master_allowlist().is_empty());
    assert_eq!(sub.bl.current_version(), Some(v2));
    assert_eq!(env.version(ZONE).await, v2);
}

#[tokio::test]
async fn behind_subscriber_gets_a_snapshot_across_a_bare_version_bump() {
    let env = Env::start().await;
    let bouncer = env.active(ClientKind::Bouncer).await;
    let mut sub = env.subscribe(&bouncer).await;
    sub.until_snapshots(1).await;
    let behind = sub.bl.current_version().unwrap();

    // Only an allowlist change, no decision: the log has no entry for the bump.
    env.set_allowlist(None, vec![net("198.51.100.0/24")]).await;
    let bumped = env.version(ZONE).await;
    assert!(bumped > behind);

    // The resuming client must get a full snapshot (no delta); otherwise `apply_delta` would
    // reject it for lack of a base state and `until_snapshots` would fail.
    let mut resumed = env.subscribe_from(&bouncer, behind).await;
    resumed.until_snapshots(1).await;
    assert_eq!(resumed.bl.current_version(), Some(bumped));
    assert_eq!(resumed.bl.master_allowlist(), &[net("198.51.100.0/24")]);
}
