//! `swarmblock-client status`: the built binary against the real enforcer core
//! (mock backend, local dry run) behind a temporary Unix socket. No privileges,
//! no nftables.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use swarmblock_client::enforce::{CoreConfig, CoreHandler, EnforcerCore, ImmediateConfig};
use swarmblock_client::enforcer::MockEnforcer;
use swarmblock_client::ipc::{
    ExtraProtected, Handler, PeerPolicy, ProtectedAddr, Request, Response, Server, ServerConfig,
};
use swarmblock_core::blocklist::DecisionLimits;
use swarmblock_core::crypto::HybridKeyPair;

const BIN: &str = env!("CARGO_BIN_EXE_swarmblock-client");

/// Scratch directory, removed at the end of the test.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Self {
        static N: AtomicU64 = AtomicU64::new(0);
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let p = std::env::temp_dir().join(format!(
            "swb-status-{}-{}-{}",
            std::process::id(),
            nanos,
            N.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).unwrap();
        Self(p)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Real enforcer core with the mock backend, local dry run on.
fn enforcer() -> Arc<CoreHandler<MockEnforcer>> {
    let key = HybridKeyPair::generate().unwrap();
    let cfg = CoreConfig {
        zone_id: "zone-a".into(),
        client_id: "client-1".into(),
        decision_limits: DecisionLimits::default(),
        max_decisions: 10_000,
        max_set_entries: 10_000,
        max_parts: 1000,
        max_wide_blocks: 4,
        max_payload_bytes: 1 << 20,
        allowlist: vec![],
        local_dry_run: true,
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
    let core = EnforcerCore::new(MockEnforcer::new(), cfg, key.public_key().clone());
    Arc::new(CoreHandler {
        core: tokio::sync::Mutex::new(core),
    })
}

fn server_config(socket: &Path, peer_uid: u32) -> ServerConfig {
    ServerConfig {
        socket_path: socket.to_path_buf(),
        peer: PeerPolicy {
            uid: peer_uid,
            gid: None,
        },
        max_frame_bytes: 1 << 20,
        io_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        max_connections: 4,
    }
}

fn write_config(dir: &Path, socket: &Path) -> PathBuf {
    let path = dir.join("client.toml");
    let text = format!(
        "state_dir = \"{state}\"\nmaster_key_file = \"{mk}\"\nscenario_package = \"{pkg}\"\n\
         enforcer_socket = \"{sock}\"\nservice_user = \"swarmblock\"\n\
         [master]\nurl = \"http://localhost:7443\"\naddr = \"127.0.0.1:7443\"\n",
        state = dir.join("state").display(),
        mk = dir.join("master.pub").display(),
        pkg = dir.join("scenarios.pkg").display(),
        sock = socket.display(),
    );
    std::fs::write(&path, text).unwrap();
    path
}

/// Starts the enforcer server; the socket directory is created by the server.
fn start<H: Handler>(
    dir: &Path,
    peer_uid: u32,
    handler: Arc<H>,
) -> (
    PathBuf,
    tokio::task::JoinHandle<swarmblock_client::Result<()>>,
) {
    let socket = dir.join("run").join("enforcer.sock");
    let server = Server::bind(server_config(&socket, peer_uid)).unwrap();
    (socket, tokio::spawn(server.run(handler)))
}

fn own_uid() -> u32 {
    rustix::process::getuid().as_raw()
}

async fn run_bin(config: &Path, extra: &[&str]) -> std::process::Output {
    tokio::process::Command::new(BIN)
        .arg("status")
        .arg("--config")
        .arg(config)
        .args(extra)
        .output()
        .await
        .unwrap()
}

/// Sends one request to the enforcer over its socket (as the test user).
async fn send(socket: &Path, req: &Request) -> Response {
    swarmblock_client::ipc::request(socket, req, 1 << 20, Duration::from_secs(5))
        .await
        .unwrap()
}

/// Enforcer with one additionally protected master address.
async fn enforcer_with_extra(
    dir: &Path,
) -> (
    PathBuf,
    tokio::task::JoinHandle<swarmblock_client::Result<()>>,
) {
    let (socket, task) = start(dir, own_uid(), enforcer());
    let addr: IpAddr = "198.51.100.7".parse().unwrap();
    let r = send(
        &socket,
        &Request::extra_protected(ExtraProtected {
            addrs: vec![ProtectedAddr::host(addr)],
        }),
    )
    .await;
    assert_eq!(
        r.outcome(),
        swarmblock_client::ipc::Outcome::Applied,
        "{}",
        r.detail
    );
    (socket, task)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn text_output_from_real_enforcer_core() {
    let dir = Scratch::new();
    let (socket, task) = enforcer_with_extra(&dir.0).await;
    let config = write_config(&dir.0, &socket);
    let out = run_bin(&config, &[]).await;
    task.abort();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert!(text.contains("backend: mock\n"), "{text}");
    assert!(text.contains("dry run: active\n"), "{text}");
    assert!(
        text.contains("dry run sources: local, awaiting-control\n"),
        "{text}"
    );
    assert!(text.contains("alarms: none\n"), "{text}");
    assert!(text.contains("blocklist state: empty\n"), "{text}");
    assert!(text.contains("blocklist version: 0\n"), "{text}");
    assert!(text.contains("local immediate blocks: 0\n"), "{text}");
    assert!(text.contains("  - 198.51.100.7\n"), "{text}");
    assert!(text.contains("  set_entries: 0\n"), "{text}");
    assert!(text.contains("  peers_rejected: 0\n"), "{text}");
    assert!(!text.contains('\x1b'), "raw control character in output");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn json_output_is_one_object() {
    let dir = Scratch::new();
    let (socket, task) = enforcer_with_extra(&dir.0).await;
    let config = write_config(&dir.0, &socket);
    let out = run_bin(&config, &["--json"]).await;
    task.abort();
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let text = String::from_utf8(out.stdout).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    let v: serde_json::Value = serde_json::from_str(text.trim()).unwrap();
    assert_eq!(v["backend"], "mock");
    assert_eq!(v["dry_run"]["active"], true);
    assert_eq!(
        v["dry_run"]["sources"],
        serde_json::json!(["local", "awaiting-control"])
    );
    assert_eq!(v["blocklist"]["state"], "empty");
    assert_eq!(v["blocklist"]["version"], 0);
    assert_eq!(v["local_immediate_blocks"], 0);
    assert_eq!(v["counters"]["set_entries"], 0);
    assert_eq!(
        v["additionally_protected_master_addresses"],
        serde_json::json!(["198.51.100.7"])
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unreachable_enforcer_gives_error_and_nonzero_exit() {
    let dir = Scratch::new();
    let socket = dir.0.join("run").join("missing.sock");
    let config = write_config(&dir.0, &socket);
    let out = run_bin(&config, &[]).await;
    assert_ne!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("cannot reach the enforcer"), "{err}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_peer_gets_error_naming_the_service_user() {
    let dir = Scratch::new();
    // The enforcer admits another UID than the one running the test.
    let (socket, task) = start(&dir.0, own_uid().wrapping_add(1), enforcer());
    let config = write_config(&dir.0, &socket);
    let out = run_bin(&config, &[]).await;
    task.abort();
    assert_ne!(out.status.code(), Some(0));
    assert!(out.stdout.is_empty());
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("sudo -u swarmblock swarmblock-client status"),
        "{err}"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn missing_config_is_an_error() {
    let dir = Scratch::new();
    let out = run_bin(&dir.0.join("nope.toml"), &[]).await;
    assert_ne!(out.status.code(), Some(0));
    assert!(String::from_utf8(out.stderr)
        .unwrap()
        .contains("cannot read"));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refusal_by_enforcer_is_an_error_with_escaped_detail() {
    struct Refuse;
    impl Handler for Refuse {
        async fn handle(&self, _req: Request) -> Response {
            Response::simple(swarmblock_client::ipc::Outcome::RejectedInvalid, "no\x07")
        }
    }
    let dir = Scratch::new();
    let (socket, task) = start(&dir.0, own_uid(), Arc::new(Refuse));
    let err = swarmblock_client::status::fetch(&socket, "swarmblock", &dir.0.join("c.toml"))
        .await
        .unwrap_err()
        .to_string();
    task.abort();
    assert!(err.contains("refused"), "{err}");
    assert!(err.contains("no\\u{7}"), "{err}");
}
