//! Ende-zu-Ende-Tests: echter Master (TCP auf 127.0.0.1, mTLS), Enrollment,
//! Client-Daemons mit Logdateien und Enforcer-Kerne mit Mock-Backend hinter
//! echten Unix-Sockets.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use prost::Message;
use swarmblock_client::config::ClientConfig;
use swarmblock_client::daemon::{self, DaemonStatus};
use swarmblock_client::enforce::{CoreConfig, CoreHandler, EnforcerCore, ImmediateConfig};
use swarmblock_client::enforcer::MockEnforcer;
use swarmblock_client::enroll::{self, Credentials};
use swarmblock_client::ipc::{PeerPolicy, Server, ServerConfig};
use swarmblock_client::state::{PinnedItem, Store};
use swarmblock_core::blocklist::DecisionLimits;
use swarmblock_core::crypto::CTX_SCENARIO_SET;
use swarmblock_core::enroll_token::EnrollmentToken;
use swarmblock_core::scoring::ZonePolicy;
use swarmblock_master::admin::{Actor, Admin};
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::MasterConfig;
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{init, open_initialized_store, open_keystore};
use swarmblock_master::serve::{serve_client, serve_enrollment};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{ClientKind, DecisionStore, SqliteStore, ZoneStore};
use swarmblock_master::token::create_enrollment_token;
use swarmblock_proto::v1::Signed;
use tokio::net::{TcpListener, UnixStream};
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

const ZONE: &str = "test";
/// Nicht reservierte Test-Adressen.
const BAD_IP: &str = "45.33.32.156";
const LOCAL_IP: &str = "45.33.32.157";

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("swb-e2e-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[allow(clippy::field_reassign_with_default)]
fn test_policy() -> ZonePolicy {
    let mut p = ZonePolicy::default();
    p.t_local = 0.5;
    p.k_tiers = vec![(0, 2)];
    p.min_span_secs = 2;
    p.trust.initial_trust = 0.5;
    p.new_client_trust_threshold = 0.3;
    // Validierung: peer.aggregate_max_score + max_trust * per_client_cap < t_local.
    p.max_trust = 0.5;
    p.per_client_cap = 0.8;
    p.peer.aggregate_max_score = 0.05;
    p
}

fn master_config(tmp: &TempDir) -> MasterConfig {
    MasterConfig::for_tests("m1", tmp.0.join("master"))
}

struct Master {
    _tmp: TempDir,
    cfg: MasterConfig,
    store: Arc<SqliteStore>,
    identity: Arc<MasterIdentity>,
    state: Arc<MasterState<SqliteStore>>,
    admin: Admin<SqliteStore>,
    enroll_port: u16,
    /// Reservierter Port des Client-Listeners (zunächst ungenutzt).
    grpc_addr: SocketAddr,
    grpc: Option<JoinHandle<()>>,
}

async fn free_addr() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

impl Master {
    /// Startet Master-Initialisierung und Enrollment-Listener; der
    /// Client-Listener wird erst mit [`Master::serve_grpc`] gestartet.
    async fn start() -> Self {
        let tmp = TempDir::new();
        let cfg = master_config(&tmp);
        init(&cfg).await.unwrap();
        let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
        let identity = Arc::new(
            MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
                .await
                .unwrap(),
        );
        let clock = Arc::new(SystemClock);
        store
            .create_zone(
                ZONE,
                &serde_json::to_string(&test_policy()).unwrap(),
                swarmblock_master::util::now_millis(),
            )
            .await
            .unwrap();
        let state = MasterState::new(store.clone(), identity.clone(), &cfg, clock).unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let enroll_port = listener.local_addr().unwrap().port();
        {
            let (identity, store, cfg) = (identity.clone(), store.clone(), cfg.clone());
            tokio::spawn(async move {
                serve_enrollment(listener, &identity, store, &cfg)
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
            enroll_port,
            grpc_addr: free_addr().await,
            grpc: None,
        }
    }

    async fn serve_grpc(&mut self) {
        let listener = TcpListener::bind(self.grpc_addr).await.unwrap();
        let (state, cfg) = (self.state.clone(), self.cfg.clone());
        self.grpc = Some(tokio::spawn(async move {
            serve_client(listener, state, &cfg, std::future::pending())
                .await
                .unwrap();
        }));
    }

    async fn token(&self) -> String {
        create_enrollment_token(
            &self.cfg,
            ZONE,
            ClientKind::Client,
            Duration::from_secs(600),
        )
        .await
        .unwrap()
    }

    /// Signiertes Szenario-Paket: SSH-Brute-Force (Freitext) und ein
    /// strukturiertes, eindeutiges Szenario für lokale Sofortsperren.
    fn scenario_package(&self, ssh_log: &Path, web_log: &Path) -> Vec<u8> {
        let toml = format!(
            r#"
version = 1
issued_at = 1760000000

[[scenario]]
name = "ssh-bruteforce"
description = "Fehlgeschlagene SSH-Passwort-Logins"
sources = ["file:{ssh}"]
patterns = ['^Failed password for (?P<user>\S+) from (?P<ip>[0-9a-fA-F:.]+) port \d+ ssh2$']
ip_field_trust = "free_text"
requires_tcp_handshake = true
protocol = "ssh"
threshold = 3
window_secs = 600
severity = 5

[[scenario]]
name = "http-probe"
description = "Viele 404"
sources = ["file:{web}"]
patterns = ['^(?P<ip>\S+) GET (?P<path>\S+) 404$']
ip_field_trust = "structured"
requires_tcp_handshake = true
protocol = "http"
threshold = 3
window_secs = 600
severity = 5
unambiguous = true
"#,
            ssh = ssh_log.display(),
            web = web_log.display()
        );
        let key = &self.identity.signing_key;
        let payload = toml.into_bytes();
        let sig = key.sign(CTX_SCENARIO_SET, &payload).unwrap();
        Signed {
            payload,
            key_id: key.key_id().as_bytes().to_vec(),
            signature: sig.to_bytes(),
        }
        .encode_to_vec()
    }

    async fn active_decisions(&self) -> usize {
        self.store
            .active_decisions(ZONE, swarmblock_master::util::now_millis())
            .await
            .unwrap()
            .len()
    }
}

struct Node {
    _dir: TempDir,
    cfg: ClientConfig,
    ssh_log: PathBuf,
    web_log: PathBuf,
    mock: MockEnforcer,
    master_key_bytes: Vec<u8>,
    daemon: Option<(
        oneshot::Sender<()>,
        JoinHandle<swarmblock_client::Result<()>>,
    )>,
    status: Arc<DaemonStatus>,
}

fn write_line(path: &Path, line: &str) {
    use std::io::Write;
    let mut f = std::fs::OpenOptions::new().append(true).open(path).unwrap();
    writeln!(f, "{line}").unwrap();
}

async fn start_enforcer(
    sock: &Path,
    master: &Master,
) -> (MockEnforcer, JoinHandle<swarmblock_client::Result<()>>) {
    let (a, _b) = UnixStream::pair().unwrap();
    let c = a.peer_cred().unwrap();
    let sc = ServerConfig {
        socket_path: sock.to_path_buf(),
        peer: PeerPolicy {
            uid: c.uid(),
            gid: None,
        },
        max_frame_bytes: 32 * 1024 * 1024,
        io_timeout: Duration::from_secs(10),
        idle_timeout: Duration::from_secs(10),
        max_connections: 8,
    };
    let core_cfg = CoreConfig {
        zone_id: ZONE.into(),
        client_id: "unused-in-this-test".into(),
        decision_limits: DecisionLimits::default(),
        max_decisions: 10_000,
        max_set_entries: 10_000,
        max_parts: 1000,
        max_wide_blocks: 4,
        max_payload_bytes: 32 * 1024 * 1024,
        allowlist: vec![],
        local_dry_run: false,
        dry_run_max: None,
        dry_run_alarm_interval: Duration::from_secs(300),
        master_silence: Duration::from_secs(300),
        resync_interval: Duration::from_secs(30),
        immediate: ImmediateConfig {
            max_ttl: Duration::from_secs(3600),
            rate_limit: 100,
            rate_period: Duration::from_secs(60),
            max_active: 100,
        },
    };
    let mock = MockEnforcer::new();
    let core = EnforcerCore::new(mock.clone(), core_cfg, master.identity.public_key().clone());
    let server = Server::bind(sc).unwrap();
    let handler = Arc::new(CoreHandler {
        core: tokio::sync::Mutex::new(core),
    });
    (mock, tokio::spawn(server.run(handler)))
}

/// Legt einen Client an: Verzeichnisse, Logdateien, Enforcer, Enrollment,
/// Freigabe durch den Administrator.
async fn new_node(
    master: &Master,
    enforcers: &mut Vec<JoinHandle<swarmblock_client::Result<()>>>,
) -> Node {
    let dir = TempDir::new();
    let root = dir.0.clone();
    let ssh_log = root.join("auth.log");
    let web_log = root.join("access.log");
    std::fs::write(&ssh_log, "").unwrap();
    std::fs::write(&web_log, "").unwrap();
    let pkg = root.join("scenarios.pkg");
    std::fs::write(&pkg, master.scenario_package(&ssh_log, &web_log)).unwrap();
    let sock = root.join("run").join("enforcer.sock");
    let (mock, task) = start_enforcer(&sock, master).await;
    enforcers.push(task);

    let toml = format!(
        r#"
state_dir = "{state}"
master_key_file = "{mk}"
scenario_package = "{pkg}"
enforcer_socket = "{sock}"
batch_interval_secs = 1
[master]
url = "http://localhost:{port}"
addr = "127.0.0.1:{port}"
reconnect_min_secs = 1
reconnect_max_secs = 1
[sources]
files = ["{ssh}", "{web}"]
"#,
        state = root.join("state").display(),
        mk = root.join("etc").join("master.pub").display(),
        pkg = pkg.display(),
        sock = sock.display(),
        port = master.grpc_addr.port(),
        ssh = ssh_log.display(),
        web = web_log.display(),
    );
    let cfg = ClientConfig::parse(&toml).unwrap();
    let enrolled = enroll::enroll(
        &cfg,
        &master.token().await,
        Some(&format!("localhost:{}", master.enroll_port)),
    )
    .await
    .unwrap();
    assert_eq!(enrolled.zone_id, ZONE);
    master
        .admin
        .approve_client(
            &enrolled.zone_id,
            &enrolled.client_id,
            &Actor::operator("op"),
        )
        .await
        .unwrap();
    Node {
        master_key_bytes: master.identity.public_key().to_bytes(),
        _dir: dir,
        cfg,
        ssh_log,
        web_log,
        mock,
        daemon: None,
        status: Arc::new(DaemonStatus::default()),
    }
}

impl Node {
    fn start_daemon(&mut self) {
        let (tx, rx) = oneshot::channel::<()>();
        let cfg = self.cfg.clone();
        let status = self.status.clone();
        let h = tokio::spawn(async move {
            daemon::run_with_status(
                cfg,
                async {
                    let _ = rx.await;
                },
                status,
            )
            .await
        });
        self.daemon = Some((tx, h));
    }

    async fn stop_daemon(&mut self) {
        let (tx, h) = self.daemon.take().unwrap();
        tx.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(20), h)
            .await
            .expect("daemon did not stop")
            .unwrap()
            .expect("daemon returned an error");
    }

    async fn outbox_len(&self) -> u64 {
        let s = Store::open(&self.cfg.db_path()).await.unwrap();
        let n = s.outbox_len().await.unwrap();
        s.close().await;
        n
    }

    fn blocks(&self, ip: &str) -> bool {
        let net: IpNet = format!("{ip}/32").parse().unwrap();
        self.mock.entries().contains_key(&net)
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

fn ssh_failures(node: &Node, n: usize) {
    for i in 0..n {
        write_line(
            &node.ssh_log,
            &format!(
                "Failed password for root from {BAD_IP} port {} ssh2",
                4000 + i
            ),
        );
    }
}

// ----------------------------------------------------------------- Tests

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_clients_enroll_detect_and_enforce() {
    let mut master = Master::start().await;
    let mut enforcers = Vec::new();
    let mut a = new_node(&master, &mut enforcers).await;
    let mut b = new_node(&master, &mut enforcers).await;

    // Enrollment-Artefakte: Schlüsseldateien 0600, Verzeichnis 0700, Master-
    // Schlüssel für den Enforcer, gepinnte Werte.
    let keys = a.cfg.keys_dir();
    assert_eq!(
        std::fs::metadata(&keys).unwrap().permissions().mode() & 0o777,
        0o700
    );
    for f in ["hybrid.seed", "tls.key.der", "client.crt.der"] {
        let m = std::fs::metadata(keys.join(f))
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(m, 0o600, "{f}");
    }
    assert_eq!(
        std::fs::read(&a.cfg.master_key_file).unwrap(),
        a.master_key_bytes
    );
    {
        let s = Store::open(&a.cfg.db_path()).await.unwrap();
        let creds = Credentials::load(&a.cfg, &s).await.unwrap();
        assert_eq!(creds.zone_id, ZONE);
        assert!(creds.client_id.starts_with("c-"));
        assert_eq!(creds.master_key, *master.identity.public_key());
        s.close().await;
    }
    // Zweites Enrollment desselben Clients wird abgelehnt.
    let again = enroll::enroll(
        &a.cfg,
        &master.token().await,
        Some(&format!("localhost:{}", master.enroll_port)),
    )
    .await;
    assert!(again.unwrap_err().to_string().contains("already enrolled"));

    master.serve_grpc().await;
    a.start_daemon();
    b.start_daemon();
    wait_for("master reachable", 30, || {
        a.status.master_reachable() && b.status.master_reachable()
    })
    .await;

    // Client A beobachtet den Angriff, nach der Mindestspanne Client B.
    ssh_failures(&a, 3);
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(master.active_decisions().await, 0, "k = 2 not yet reached");
    ssh_failures(&b, 3);

    wait_for("both enforcers block the address", 40, || {
        a.blocks(BAD_IP) && b.blocks(BAD_IP)
    })
    .await;
    assert_eq!(master.active_decisions().await, 1);

    // Lokale Sofortsperre (strukturiertes, eindeutiges Szenario) bei A.
    for p in ["/a", "/b", "/c"] {
        write_line(&a.web_log, &format!("{LOCAL_IP} GET {p} 404"));
    }
    wait_for("immediate local block", 20, || a.blocks(LOCAL_IP)).await;
    assert!(!b.blocks(LOCAL_IP));

    // Die Outbox leert sich, solange der Master erreichbar ist.
    for _ in 0..100 {
        if a.outbox_len().await == 0 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Sauberes Herunterfahren; Zustand bleibt erhalten.
    a.stop_daemon().await;
    b.stop_daemon().await;
    let s = Store::open(&a.cfg.db_path()).await.unwrap();
    let cursor = s
        .get_pinned(PinnedItem::BlocklistCursor)
        .await
        .unwrap()
        .unwrap();
    assert!(u64::from_be_bytes(cursor.try_into().unwrap()) >= 1);
    let blocks = s.local_blocks_since(0).await.unwrap();
    assert_eq!(blocks.len(), 1);
    assert_eq!(
        blocks[0].0,
        format!("{LOCAL_IP}/32").parse::<IpNet>().unwrap()
    );
    s.close().await;
    assert_eq!(a.outbox_len().await, 0);
    for h in enforcers {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn outbox_survives_master_outage_and_daemon_restart() {
    let mut master = Master::start().await;
    let mut enforcers = Vec::new();
    let mut a = new_node(&master, &mut enforcers).await;
    let mut b = new_node(&master, &mut enforcers).await;

    // Master-Client-Listener ist nicht erreichbar.
    a.start_daemon();
    b.start_daemon();
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!a.status.master_reachable());
    ssh_failures(&a, 3);
    tokio::time::sleep(Duration::from_secs(3)).await;
    ssh_failures(&b, 3);
    tokio::time::sleep(Duration::from_secs(2)).await;
    assert!(!a.status.master_reachable() && !b.status.master_reachable());
    assert_eq!(master.active_decisions().await, 0);

    // Neustart der Daemons: die Signale bleiben in der Outbox.
    a.stop_daemon().await;
    b.stop_daemon().await;
    assert!(a.outbox_len().await >= 1);
    assert!(b.outbox_len().await >= 1);

    // Master geht online; die neu gestarteten Daemons liefern nach.
    master.serve_grpc().await;
    a.start_daemon();
    b.start_daemon();
    wait_for("outbox delivered and address blocked", 60, || {
        a.blocks(BAD_IP) && b.blocks(BAD_IP)
    })
    .await;
    assert_eq!(master.active_decisions().await, 1);
    wait_for("master reachable", 10, || a.status.master_reachable()).await;
    a.stop_daemon().await;
    b.stop_daemon().await;
    assert_eq!(a.outbox_len().await, 0);
    assert_eq!(b.outbox_len().await, 0);
    for h in enforcers {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn enrollment_rejects_wrong_ca_fingerprint_and_stores_nothing() {
    let master = Master::start().await;
    let dir = TempDir::new();
    let toml = format!(
        "state_dir = \"{}\"\nmaster_key_file = \"{}\"\nscenario_package = \"/x\"\n[master]\nurl = \"http://localhost:1\"\naddr = \"127.0.0.1:1\"\n",
        dir.0.join("state").display(),
        dir.0.join("master.pub").display()
    );
    let cfg = ClientConfig::parse(&toml).unwrap();
    let mut token = EnrollmentToken::parse(&master.token().await).unwrap();
    token.master_ca_fingerprint[0] ^= 1;
    let res = enroll::enroll(
        &cfg,
        &token.encode().unwrap(),
        Some(&format!("localhost:{}", master.enroll_port)),
    )
    .await;
    assert!(res.is_err());
    assert!(!cfg.keys_dir().join("hybrid.seed").exists());
    assert!(!cfg.master_key_file.exists());
    let s = Store::open(&cfg.db_path()).await.unwrap();
    assert!(s.get_pinned(PinnedItem::ClientId).await.unwrap().is_none());
    s.close().await;
    // Ohne Enrollment startet der Daemon nicht.
    let err = daemon::run(cfg, std::future::pending()).await.unwrap_err();
    assert!(err.to_string().contains("enroll"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn certificate_is_renewed_and_the_connection_keeps_working() {
    use swarmblock_core::pki::cert_serial;
    use swarmblock_master::store::ClientStore;

    let mut master = Master::start().await;
    master.serve_grpc().await;
    let mut enforcers = Vec::new();
    let mut a = new_node(&master, &mut enforcers).await;
    let mut b = new_node(&master, &mut enforcers).await;
    let cert_path = a.cfg.keys_dir().join("client.crt.der");
    let key_path = a.cfg.keys_dir().join("tls.key.der");
    let (old_cert, old_key) = (
        std::fs::read(&cert_path).unwrap(),
        std::fs::read(&key_path).unwrap(),
    );
    let store = Store::open(&a.cfg.db_path()).await.unwrap();
    let client_id = String::from_utf8(
        store
            .get_pinned(PinnedItem::ClientId)
            .await
            .unwrap()
            .unwrap(),
    )
    .unwrap();
    store.close().await;

    // Fraktion 1.0: Die Erneuerung ist sofort faellig.
    a.cfg.master.renew_remaining_fraction = 1.0;
    a.start_daemon();
    b.start_daemon();
    wait_for("certificate renewed", 30, || a.status.cert_renewals() >= 1).await;

    // Neues Zertifikat und neuer TLS-Schluessel auf der Platte (0600), Master kennt die neue Seriennummer.
    let new_cert = std::fs::read(&cert_path).unwrap();
    assert_ne!(new_cert, old_cert);
    assert_ne!(std::fs::read(&key_path).unwrap(), old_key);
    for p in [&cert_path, &key_path] {
        assert_eq!(
            std::fs::metadata(p).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    let rec = master
        .store
        .get_client(ZONE, &client_id)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(rec.cert_serial, Some(cert_serial(&new_cert).unwrap()));
    // Der Master verwirft die alte Seriennummer, sobald das neue Zertifikat genutzt wird
    // (resolver.rs): je nach Zeitpunkt noch vorhanden oder schon geloescht.
    assert!(
        rec.prev_cert_serial.is_none()
            || rec.prev_cert_serial == Some(cert_serial(&old_cert).unwrap())
    );

    // Der Daemon verbindet sich mit dem neuen Zertifikat und liefert weiter:
    // beide Clients melden, der Master verteilt die Sperre.
    wait_for("master reachable after renewal", 20, || {
        a.status.master_reachable()
    })
    .await;
    ssh_failures(&a, 3);
    tokio::time::sleep(Duration::from_secs(3)).await;
    ssh_failures(&b, 3);
    wait_for("address blocked on both nodes", 60, || {
        a.blocks(BAD_IP) && b.blocks(BAD_IP)
    })
    .await;
    assert_eq!(master.active_decisions().await, 1);
    a.stop_daemon().await;
    b.stop_daemon().await;
    assert_eq!(a.outbox_len().await, 0);

    // Neustart: die neuen Zugangsdaten werden geladen.
    let store = Store::open(&a.cfg.db_path()).await.unwrap();
    let creds = Credentials::load(&a.cfg, &store).await.unwrap();
    store.close().await;
    assert_eq!(creds.cert_der, new_cert);
    for h in enforcers {
        h.abort();
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn expired_certificate_stops_the_daemon_with_a_clear_message() {
    use swarmblock_core::pki::{generate_csr, identity_from_cert_der};

    let mut master = Master::start().await;
    master.serve_grpc().await;
    let mut enforcers = Vec::new();
    let mut a = new_node(&master, &mut enforcers).await;
    let cert_path = a.cfg.keys_dir().join("client.crt.der");
    let identity = identity_from_cert_der(&std::fs::read(&cert_path).unwrap()).unwrap();
    // Kurzlebiges Zertifikat mit neuem Schluessel (laeuft in 1 s ab).
    let (csr, key) = generate_csr(&identity).unwrap();
    let short = master
        .identity
        .ca
        .issue_from_csr(&csr, &identity, Duration::from_secs(1))
        .unwrap();
    std::fs::write(&cert_path, &short).unwrap();
    std::fs::write(a.cfg.keys_dir().join("tls.key.der"), &*key).unwrap();
    tokio::time::sleep(Duration::from_secs(2)).await;

    let (tx, rx) = oneshot::channel::<()>();
    let cfg = a.cfg.clone();
    let err = daemon::run(cfg, async {
        let _ = rx.await;
    })
    .await
    .unwrap_err();
    drop(tx);
    let msg = err.to_string();
    assert!(
        msg.contains("expired") && msg.contains("re-enrollment"),
        "{msg}"
    );
    a.daemon = None;
    for h in enforcers {
        h.abort();
    }
}
