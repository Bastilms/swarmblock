//! Ende-zu-Ende-Tests: echter Master (TCP auf 127.0.0.1, mTLS), Enrollment des
//! Bouncers, Freigabe, Abgleich eines Mock-Ziels.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use swarmblock_bouncer::config::BouncerConfig;
use swarmblock_bouncer::daemon::{self, Status};
use swarmblock_bouncer::engine::{Engine, EngineConfig, Handled, MsgKind};
use swarmblock_bouncer::enroll::{self, Credentials};
use swarmblock_bouncer::target::mock::MockTarget;
use swarmblock_bouncer::target::Target;
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_core::tls;
use swarmblock_core::transport::connect;
use swarmblock_master::admin::{Actor, Admin, DryRunScope};
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::MasterConfig;
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::serve::{serve_client, serve_enrollment};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{ClientKind, SqliteStore, ZoneStore};
use swarmblock_master::token::create_enrollment_token;
use swarmblock_proto::v1::client_service_client::ClientServiceClient;
use swarmblock_proto::v1::{sync_message, SubscribeRequest};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const ZONE: &str = "test";
const IP_A: &str = "45.33.32.156";
const IP_B: &str = "45.33.32.157";
const IP_ALLOWED: &str = "45.33.32.158";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("swb-bouncer-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Master {
    _tmp: TempDir,
    cfg: MasterConfig,
    admin: Admin<SqliteStore>,
    enroll_port: u16,
    grpc_addr: SocketAddr,
}

impl Master {
    async fn start() -> Self {
        let tmp = TempDir::new();
        let cfg = MasterConfig::for_tests("m1", tmp.0.join("master"));
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        store
            .create_zone(
                ZONE,
                &serde_json::to_string(&ZonePolicy::default()).unwrap(),
                swarmblock_master::util::now_millis(),
            )
            .await
            .unwrap();
        let state =
            MasterState::new(store.clone(), identity.clone(), &cfg, Arc::new(SystemClock)).unwrap();
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_port = l.local_addr().unwrap().port();
        {
            let (identity, store, cfg) = (identity.clone(), store.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment(l, &identity, store, &cfg).await.unwrap();
            });
        }
        let grpc = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let grpc_addr = grpc.local_addr().unwrap();
        {
            let (state, cfg) = (state.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_client(grpc, state, &cfg, std::future::pending())
                    .await
                    .unwrap();
            });
        }
        Self {
            _tmp: tmp,
            cfg,
            admin: Admin::new(state),
            enroll_port,
            grpc_addr,
        }
    }

    async fn token(&self) -> String {
        create_enrollment_token(
            &self.cfg,
            ZONE,
            ClientKind::Bouncer,
            Duration::from_secs(600),
        )
        .await
        .unwrap()
    }

    async fn block(&self, ip: &str) {
        self.admin
            .add_manual_block(
                ZONE,
                format!("{ip}/32").parse().unwrap(),
                Duration::from_secs(3600),
                &Actor::operator("op"),
                "e2e",
            )
            .await
            .unwrap();
    }
}

struct Node {
    _dir: TempDir,
    cfg: BouncerConfig,
    bouncer_id: String,
    mock: MockTarget,
    status: Arc<Status>,
    task: Option<(
        oneshot::Sender<()>,
        JoinHandle<swarmblock_bouncer::Result<()>>,
    )>,
}

fn net(ip: &str) -> IpNet {
    format!("{ip}/32").parse().unwrap()
}

/// Enrollt und gibt einen Bouncer frei; startet ihn nicht.
async fn new_node(master: &Master, local_dry_run: bool) -> Node {
    let dir = TempDir::new();
    let toml = format!(
        r#"
state_dir = "{state}"
dry_run = {local_dry_run}
allowlist = ["{IP_ALLOWED}"]
sync_interval_secs = 1
[master]
url = "http://localhost:{port}"
addr = "127.0.0.1:{port}"
reconnect_min_secs = 1
reconnect_max_secs = 1
"#,
        state = dir.0.join("state").display(),
        port = master.grpc_addr.port(),
    );
    let cfg = BouncerConfig::parse(&toml).unwrap();
    let enrolled = enroll::enroll(
        &cfg,
        &master.token().await,
        Some(&format!("localhost:{}", master.enroll_port)),
    )
    .await
    .unwrap();
    assert_eq!(enrolled.zone_id, ZONE);
    assert!(enrolled.bouncer_id.starts_with("b-"));
    // Schlüssel und Verzeichnis sind privat.
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |p: PathBuf| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(cfg.keys_dir()), 0o700);
        assert_eq!(mode(cfg.keys_dir().join("hybrid.seed")), 0o600);
        assert_eq!(mode(cfg.keys_dir().join("tls.key.der")), 0o600);
    }
    master
        .admin
        .approve_client(
            &enrolled.zone_id,
            &enrolled.bouncer_id,
            &Actor::operator("op"),
        )
        .await
        .unwrap();
    Node {
        _dir: dir,
        cfg,
        bouncer_id: enrolled.bouncer_id,
        mock: MockTarget::new("mock", 1000),
        status: Status::new(),
        task: None,
    }
}

impl Node {
    fn start(&mut self) {
        let (tx, rx) = oneshot::channel::<()>();
        let (cfg, status) = (self.cfg.clone(), self.status.clone());
        let targets: Vec<Arc<dyn Target>> = vec![Arc::new(self.mock.clone())];
        let h = tokio::spawn(async move {
            daemon::run_with(
                cfg,
                targets,
                async {
                    let _ = rx.await;
                },
                status,
            )
            .await
        });
        self.task = Some((tx, h));
    }

    async fn stop(&mut self) {
        let (tx, h) = self.task.take().unwrap();
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(20), h)
            .await
            .expect("daemon did not stop")
            .unwrap()
            .expect("daemon returned an error");
    }

    fn has(&self, ip: &str) -> bool {
        self.mock.entries().contains(&net(ip))
    }
}

async fn wait_for(what: &str, secs: u64, mut cond: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "timeout waiting for: {what}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn manual_block_reaches_the_target_and_protected_addresses_do_not() {
    let master = Master::start().await;
    let mut node = new_node(&master, false).await;
    node.start();
    wait_for("master reachable", 20, || node.status.master_reachable()).await;
    assert!(node.mock.entries().is_empty());

    // Lokale Allowlist hat Vorrang: .158 wird nie geschrieben.
    master.block(IP_ALLOWED).await;
    master.block(IP_A).await;
    wait_for("block reaches the target", 20, || node.has(IP_A)).await;
    assert!(!node.has(IP_ALLOWED));
    assert!(
        node.status
            .metrics
            .counter("messages_accepted_total", &[("kind", "snapshot")])
            >= 1
    );
    assert!(
        node.status
            .metrics
            .counter("sync_total", &[("target", "mock"), ("result", "ok")])
            > 0
    );
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn local_dry_run_writes_nothing_but_counts() {
    let master = Master::start().await;
    let mut node = new_node(&master, true).await;
    node.start();
    wait_for("master reachable", 20, || node.status.master_reachable()).await;
    master.block(IP_A).await;
    let m = node.status.metrics.clone();
    wait_for("would-block counter rises", 20, || {
        m.counter("would_block_total", &[("target", "mock")]) >= 1
    })
    .await;
    assert!(node.mock.entries().is_empty(), "dry-run must not write");
    assert_eq!(m.gauge("dry_run", &[]), Some(1.0));
    // Auch nach weiteren Abgleichen bleibt das Ziel leer.
    tokio::time::sleep(Duration::from_millis(2500)).await;
    assert!(node.mock.entries().is_empty());
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn signed_per_bouncer_dry_run_switch_is_honoured() {
    let master = Master::start().await;
    let mut node = new_node(&master, false).await;
    node.start();
    wait_for("master reachable", 20, || node.status.master_reachable()).await;
    master.block(IP_A).await;
    wait_for("A written", 20, || node.has(IP_A)).await;

    master
        .admin
        .set_dry_run(
            &DryRunScope::Client {
                zone_id: ZONE.into(),
                client_id: node.bouncer_id.clone(),
            },
            true,
            None,
            &Actor::operator("op"),
        )
        .await
        .unwrap();
    let m = node.status.metrics.clone();
    wait_for("dry-run effective", 20, || {
        m.gauge("dry_run", &[]) == Some(1.0)
    })
    .await;
    master.block(IP_B).await;
    wait_for("B counted as would-block", 20, || {
        m.counter("would_block_total", &[("target", "mock")]) >= 1
    })
    .await;
    assert!(node.has(IP_A), "existing entries stay until their TTL");
    assert!(!node.has(IP_B), "no new entry in dry-run");

    // Dry-Run aus: Initial-Abgleich schreibt B.
    master
        .admin
        .set_dry_run(
            &DryRunScope::Client {
                zone_id: ZONE.into(),
                client_id: node.bouncer_id.clone(),
            },
            false,
            None,
            &Actor::operator("op"),
        )
        .await
        .unwrap();
    wait_for("B written after leaving dry-run", 20, || node.has(IP_B)).await;
    node.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tampered_master_messages_are_discarded() {
    let master = Master::start().await;
    let node = new_node(&master, false).await;
    master.block(IP_A).await;

    // Echte, vom Master signierte Nachrichten über die authentifizierte Verbindung.
    let creds = Credentials::load(&node.cfg).unwrap();
    let tls_cfg = tls::client_config(
        &creds.ca_der,
        std::slice::from_ref(&creds.cert_der),
        &creds.tls_key_pkcs8,
    )
    .unwrap();
    let channel = connect(
        &node.cfg.master.url,
        master.grpc_addr,
        tls_cfg,
        creds.hybrid.clone(),
        &creds.cert_der,
        creds.master_key.clone(),
    )
    .await
    .unwrap();
    let mut api = ClientServiceClient::new(channel);
    let mut stream = api
        .subscribe(SubscribeRequest { from_version: 0 })
        .await
        .unwrap()
        .into_inner();
    let snapshot = loop {
        let msg = stream.message().await.unwrap().unwrap();
        if matches!(msg.message, Some(sync_message::Message::Snapshot(_))) {
            break msg;
        }
    };

    let new_engine = || {
        Engine::new(EngineConfig {
            zone_id: creds.zone_id.clone(),
            bouncer_id: creds.bouncer_id.clone(),
            master_key: creds.master_key.clone(),
            allowlist: vec![],
            never_block: vec![],
            max_parts: 100,
            max_wide_blocks: 4,
            local_dry_run: false,
            version_file: None,
            reset_rollback_state: false,
        })
        .unwrap()
    };
    let now = swarmblock_master::util::now_millis();
    let mono = std::time::Instant::now();

    // Manipuliert (ein Bit im Payload gekippt): verworfen.
    let mut bad = snapshot.clone();
    if let Some(sync_message::Message::Snapshot(s)) = &mut bad.message {
        let i = s.payload.len() / 2;
        s.payload[i] ^= 0x01;
    }
    let mut e = new_engine();
    assert!(matches!(
        e.handle(bad, now, mono),
        Handled::Rejected {
            reason: "signature",
            ..
        }
    ));
    assert!(e.desired(now).entries.is_empty());

    // Unverändert: angenommen und enthält die Sperre.
    assert!(matches!(
        e.handle(snapshot, now, mono),
        Handled::Applied(MsgKind::Snapshot)
    ));
    assert!(e.desired(now).entries.iter().any(|x| x.net == net(IP_A)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_is_renewed_and_the_bouncer_keeps_working() {
    let master = Master::start().await;
    let mut node = new_node(&master, false).await;
    let cert_path = node.cfg.keys_dir().join("bouncer.crt.der");
    let key_path = node.cfg.keys_dir().join("tls.key.der");
    let (old_cert, old_key) = (
        std::fs::read(&cert_path).unwrap(),
        std::fs::read(&key_path).unwrap(),
    );

    // Fraktion 1.0: Die Erneuerung ist sofort faellig.
    node.cfg.master.renew_remaining_fraction = 1.0;
    node.start();
    let m = node.status.metrics.clone();
    wait_for("certificate renewed", 30, || {
        m.counter("cert_renewals_total", &[]) >= 1
    })
    .await;
    let new_cert = std::fs::read(&cert_path).unwrap();
    assert_ne!(new_cert, old_cert);
    assert_ne!(std::fs::read(&key_path).unwrap(), old_key);
    {
        use std::os::unix::fs::PermissionsExt;
        for p in [&cert_path, &key_path] {
            assert_eq!(
                std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }

    // Nach der Erneuerung verbindet sich der Bouncer mit dem neuen Zertifikat.
    wait_for("master reachable after renewal", 20, || {
        node.status.master_reachable()
    })
    .await;
    master.block(IP_A).await;
    wait_for("block reaches the target", 30, || node.has(IP_A)).await;
    assert!(m
        .gauge("cert_expires_in_seconds", &[])
        .is_some_and(|s| s > 0.0));
    node.stop().await;

    // Neustart laedt das neue Zertifikat.
    assert_eq!(Credentials::load(&node.cfg).unwrap().cert_der, new_cert);
}
