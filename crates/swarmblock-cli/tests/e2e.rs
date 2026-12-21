//! End-to-End: das Binary `swarmblockctl` gegen einen In-Process-Test-Master.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::Arc;
use std::time::Duration;

use swarmblock_master::api::tokens::create_api_token;
use swarmblock_master::api::{admin_tls_config, bind_admin, serve_admin, ApiState};
use swarmblock_master::clock::SystemClock;
use swarmblock_master::config::MasterConfig;
use swarmblock_master::identity::MasterIdentity;
use swarmblock_master::init::{export_ca_pem, init, open_initialized_store, open_keystore};
use swarmblock_master::state::MasterState;
use swarmblock_master::store::{ApiRole, ApiScope, ZoneStore};

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let mut r = [0u8; 8];
        let _ = std::time::SystemTime::now();
        for (i, b) in r.iter_mut().enumerate() {
            *b = (std::process::id() as u8).wrapping_add(i as u8)
                ^ (std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .subsec_nanos() as u8);
        }
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let hex: String = r.iter().map(|b| format!("{b:02x}")).collect();
        let dir = std::env::temp_dir().join(format!("swb-ctl-{hex}-{n}"));
        std::fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn private(path: &Path, content: &str) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

struct Master {
    tmp: TempDir,
    url: String,
    ca: PathBuf,
    admin_file: PathBuf,
    viewer_file: PathBuf,
}

async fn start() -> Master {
    start_node("m1", |_| {}).await.master
}

/// Master samt Zustand und Konfiguration (fuer Tests mit mehreren Mastern).
struct Node {
    master: Master,
    state: Arc<MasterState<swarmblock_master::store::SqliteStore>>,
    cfg: MasterConfig,
}

async fn start_node(id: &str, tune: impl FnOnce(&mut MasterConfig)) -> Node {
    let tmp = TempDir::new();
    let mut cfg = MasterConfig::for_tests(id, tmp.0.join("data"));
    tune(&mut cfg);
    init(&cfg).await.unwrap();
    let store = Arc::new(open_initialized_store(&cfg).await.unwrap());
    let identity = Arc::new(
        MasterIdentity::load(&open_keystore(&cfg), store.as_ref())
            .await
            .unwrap(),
    );
    store.create_zone("zone-a", "{}", 1).await.unwrap();
    let now = swarmblock_master::util::now_millis();
    let admin = create_api_token(
        store.as_ref(),
        "root",
        ApiRole::Admin,
        &ApiScope::Master,
        Duration::from_secs(3600),
        now,
    )
    .await
    .unwrap();
    let viewer = create_api_token(
        store.as_ref(),
        "view",
        ApiRole::Viewer,
        &ApiScope::Master,
        Duration::from_secs(3600),
        now,
    )
    .await
    .unwrap();
    let state =
        MasterState::new(store.clone(), identity.clone(), &cfg, Arc::new(SystemClock)).unwrap();
    let api = ApiState::new(state.clone(), &cfg).unwrap();
    let listener = bind_admin("127.0.0.1:0".parse().unwrap(), &[])
        .await
        .unwrap();
    let port = listener.local_addr().unwrap().port();
    let tls = admin_tls_config(&identity).unwrap();
    tokio::spawn(async move {
        serve_admin(
            listener,
            api,
            tls,
            Duration::from_secs(10),
            std::future::pending(),
        )
        .await
        .unwrap();
    });
    let ca = tmp.0.join("ca.pem");
    std::fs::write(&ca, export_ca_pem(&cfg).await.unwrap()).unwrap();
    let admin_file = tmp.0.join("admin.token");
    let viewer_file = tmp.0.join("viewer.token");
    private(&admin_file, &admin);
    private(&viewer_file, &viewer);
    Node {
        master: Master {
            tmp,
            url: format!("https://127.0.0.1:{port}"),
            ca,
            admin_file,
            viewer_file,
        },
        state,
        cfg,
    }
}

async fn ctl(
    m: &Master,
    token_file: Option<&Path>,
    env_token: Option<String>,
    args: &[&str],
) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_swarmblockctl"));
    cmd.arg("--url").arg(&m.url).arg("--ca").arg(&m.ca);
    if let Some(t) = token_file {
        cmd.arg("--token-file").arg(t);
    }
    cmd.env_remove("SWARMBLOCK_TOKEN").env("HOME", &m.tmp.0);
    if let Some(t) = env_token {
        cmd.env("SWARMBLOCK_TOKEN", t);
    }
    cmd.args(args);
    tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap()
}

fn out(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}
fn err(o: &Output) -> String {
    String::from_utf8_lossy(&o.stderr).into_owned()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctl_end_to_end() {
    let m = start().await;
    let admin = Some(m.admin_file.as_path());

    let o = ctl(&m, admin, None, &["zone", "list"]).await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        out(&o).contains("zone-a") && out(&o).contains("default"),
        "{}",
        out(&o)
    );
    let o = ctl(&m, admin, None, &["--json", "zone", "list"]).await;
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    assert!(v.as_array().unwrap().len() >= 2);

    // Enrollment-Token: auf stdout nur das Token.
    let o = ctl(
        &m,
        admin,
        None,
        &[
            "token", "create", "--zone", "zone-a", "--kind", "client", "--ttl", "10m",
        ],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    let token = out(&o);
    assert_eq!(token.trim().lines().count(), 1);
    assert!(swarmblock_master::api::tokens::parse_token(token.trim()).is_none());

    // Block, Liste, Entfernen.
    let o = ctl(
        &m,
        admin,
        None,
        &[
            "decision",
            "block",
            "--zone",
            "zone-a",
            "45.33.32.156",
            "--ttl",
            "1h",
        ],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains("45.33.32.156/32"));
    let o = ctl(
        &m,
        admin,
        None,
        &["--json", "decision", "list", "--zone", "zone-a"],
    )
    .await;
    let v: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    let id = v["decisions"][0]["decision_id"]
        .as_str()
        .unwrap()
        .to_owned();
    let o = ctl(
        &m,
        admin,
        None,
        &["decision", "remove", "--zone", "zone-a", &id],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(&m, admin, None, &["stats", "--zone", "zone-a"]).await;
    assert!(
        o.status.success() && out(&o).contains("0 active (0 block"),
        "{}",
        out(&o)
    );

    // Policy: lesen, aendern, setzen.
    let o = ctl(&m, admin, None, &["zone", "policy", "get", "zone-a"]).await;
    let mut policy: serde_json::Value = serde_json::from_str(&out(&o)).unwrap();
    policy["t_local"] = serde_json::json!(9.0);
    let pf = m.tmp.0.join("policy.json");
    std::fs::write(&pf, policy.to_string()).unwrap();
    let o = ctl(
        &m,
        admin,
        None,
        &["zone", "policy", "set", "zone-a", pf.to_str().unwrap()],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(&m, admin, None, &["zone", "policy", "get", "zone-a"]).await;
    assert!(out(&o).contains("9.0"));

    // Allowlist, Dry-Run.
    let af = m.tmp.0.join("allow.txt");
    std::fs::write(&af, "# test\n8.8.8.0/24\n").unwrap();
    let o = ctl(&m, admin, None, &["allowlist", "set", af.to_str().unwrap()]).await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(&m, admin, None, &["allowlist", "get"]).await;
    assert!(out(&o).contains("8.8.8.0/24"));
    let o = ctl(
        &m,
        admin,
        None,
        &["master", "dry-run", "on", "--until", "1h"],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(&m, admin, None, &["zone", "dry-run", "zone-a", "off"]).await;
    assert!(o.status.success(), "{}", err(&o));

    // API-Tokens und Audit.
    let o = ctl(
        &m,
        admin,
        None,
        &[
            "api-token",
            "create",
            "--name",
            "ci",
            "--role",
            "operator",
            "--scope",
            "zone:zone-a",
            "--ttl",
            "1d",
        ],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    let new_token = out(&o).trim().to_owned();
    assert!(new_token.starts_with("swbt1."));
    let o = ctl(
        &m,
        None,
        Some(new_token.clone()),
        &["client", "list", "--zone", "zone-a"],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(
        &m,
        None,
        Some(new_token.clone()),
        &["client", "list", "--zone", "default"],
    )
    .await;
    assert!(
        !o.status.success() && err(&o).contains("404"),
        "{}",
        err(&o)
    );
    let o = ctl(&m, admin, None, &["api-token", "list"]).await;
    assert!(out(&o).contains("ci"));
    let id = new_token.split('.').nth(1).unwrap();
    let o = ctl(&m, admin, None, &["api-token", "revoke", id]).await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(&m, None, Some(new_token), &["zone", "list"]).await;
    assert!(!o.status.success() && err(&o).contains("authentication failed"));
    let o = ctl(&m, admin, None, &["audit", "--limit", "50"]).await;
    assert!(
        out(&o).contains("root") && out(&o).contains("decision.manual_block"),
        "{}",
        out(&o)
    );

    // Panel-Benutzer: Passwort nur ueber Datei, TOTP-Geheimnis einmalig auf stdout.
    let pw = m.tmp.0.join("user.pw");
    private(&pw, "correct horse battery\n");
    let pwf = pw.to_str().unwrap();
    let base = [
        "user", "create", "--name", "alice", "--role", "viewer", "--scope", "master",
    ];
    let o = ctl(
        &m,
        admin,
        None,
        &[&base[..], &["--password-file", pwf]].concat(),
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(
        out(&o).contains("otpauth_uri: otpauth://totp/swarmblock-m1:alice?secret="),
        "{}",
        out(&o)
    );
    assert!(out(&o).contains("totp_secret: ") && !out(&o).contains("correct horse"));
    let o = ctl(
        &m,
        admin,
        None,
        &[&base[..], &["--password-file", pwf]].concat(),
    )
    .await;
    assert!(
        !o.status.success() && err(&o).contains("400"),
        "{}",
        err(&o)
    );
    let o = ctl(&m, admin, None, &["user", "list"]).await;
    assert!(
        out(&o).contains("alice") && out(&o).contains("active"),
        "{}",
        out(&o)
    );
    assert!(!out(&o).contains("correct horse"));
    let o = ctl(&m, admin, None, &["user", "disable", "alice"]).await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(&m, admin, None, &["user", "list"]).await;
    assert!(out(&o).contains("disabled"), "{}", out(&o));
    assert!(ctl(&m, admin, None, &["user", "enable", "alice"])
        .await
        .status
        .success());
    let o = ctl(&m, Some(&m.viewer_file), None, &["user", "list"]).await;
    assert!(
        !o.status.success() && err(&o).contains("403"),
        "{}",
        err(&o)
    );
    assert!(ctl(&m, admin, None, &["user", "delete", "alice"])
        .await
        .status
        .success());
    let o = ctl(&m, admin, None, &["user", "delete", "alice"]).await;
    assert!(
        !o.status.success() && err(&o).contains("404"),
        "{}",
        err(&o)
    );

    // Passwortdatei mit Gruppen-/Weltrechten und ungueltige Namen werden vor jedem Aufruf
    // abgelehnt.
    {
        use std::os::unix::fs::PermissionsExt;
        let open_pw = m.tmp.0.join("open.pw");
        std::fs::write(&open_pw, "correct horse battery\n").unwrap();
        std::fs::set_permissions(&open_pw, std::fs::Permissions::from_mode(0o640)).unwrap();
        let o = ctl(
            &m,
            admin,
            None,
            &[
                "user",
                "create",
                "--name",
                "erin",
                "--role",
                "viewer",
                "--scope",
                "master",
                "--password-file",
                open_pw.to_str().unwrap(),
            ],
        )
        .await;
        assert!(
            !o.status.success() && err(&o).contains("group or others"),
            "{}",
            err(&o)
        );
    }
    for bad in ["../x", "a/b", "..", "UPPER"] {
        let o = ctl(&m, admin, None, &["user", "delete", bad]).await;
        assert!(
            !o.status.success() && err(&o).contains("user name must match"),
            "{bad}: {}",
            err(&o)
        );
    }

    // Fehlerfaelle: viewer darf nicht schreiben, kein Token, falsche CA, Token-Datei zu offen.
    let o = ctl(
        &m,
        Some(&m.viewer_file),
        None,
        &[
            "decision", "block", "--zone", "zone-a", "45.1.1.1", "--ttl", "1h",
        ],
    )
    .await;
    assert!(
        !o.status.success() && err(&o).contains("403"),
        "{}",
        err(&o)
    );
    let o = ctl(&m, None, None, &["zone", "list"]).await;
    assert!(!o.status.success() && err(&o).contains("no token"));
    let other = m.tmp.0.join("other-ca.pem");
    std::fs::write(
        &other,
        "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_swarmblockctl"));
    cmd.args([
        "--url",
        &m.url,
        "--ca",
        other.to_str().unwrap(),
        "--token-file",
        m.admin_file.to_str().unwrap(),
        "zone",
        "list",
    ]);
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    assert!(!o.status.success());
    let open = m.tmp.0.join("open.token");
    std::fs::write(&open, "x").unwrap();
    let o = ctl(&m, Some(&open), None, &["zone", "list"]).await;
    assert!(
        !o.status.success() && err(&o).contains("chmod 600"),
        "{}",
        err(&o)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ctl_uses_config_file_and_stdin_token() {
    use std::io::Write;
    let m = start().await;
    let cfg_dir = m.tmp.0.join(".config/swarmblock");
    std::fs::create_dir_all(&cfg_dir).unwrap();
    std::fs::write(
        cfg_dir.join("ctl.toml"),
        format!(
            "url = \"{}\"\nca = \"{}\"\ntoken_file = \"{}\"\n",
            m.url,
            m.ca.display(),
            m.admin_file.display()
        ),
    )
    .unwrap();
    let home = m.tmp.0.clone();
    let o = tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_swarmblockctl"))
            .env_remove("SWARMBLOCK_TOKEN")
            .env("HOME", home)
            .args(["zone", "list"])
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(o.status.success(), "{}", err(&o));

    let (url, ca) = (m.url.clone(), m.ca.clone());
    let admin = std::fs::read_to_string(&m.admin_file).unwrap();
    let o = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_swarmblockctl"))
            .env_remove("SWARMBLOCK_TOKEN")
            .args([
                "--url",
                &url,
                "--ca",
                ca.to_str().unwrap(),
                "--token-stdin",
                "zone",
                "list",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child
            .stdin
            .take()
            .unwrap()
            .write_all(format!("{admin}\n").as_bytes())
            .unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(o.status.success(), "{}", err(&o));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn ctl_access_resume_and_community_join_with_token_file_against_a_real_access_master() {
    let enroll_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let peer_l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (enroll_port, peer_addr) = (
        enroll_l.local_addr().unwrap().port(),
        peer_l.local_addr().unwrap(),
    );
    let access = start_node("acc-a", |c| {
        c.enroll_public_endpoint = format!("127.0.0.1:{enroll_port}");
        c.peer_listen = Some(peer_addr);
        c.access.enabled = true;
        c.access.data_endpoint = "127.0.0.1:9".into();
        c.access.token_ttl_min = Duration::from_millis(100);
    })
    .await;
    // Ein (nicht laufender) Community-Master: nur sein Schluessel kommt ins Token.
    let ctmp = TempDir::new();
    let mut ccfg = MasterConfig::for_tests("com-c", ctmp.0.join("data"));
    ccfg.community.enabled = true;
    ccfg.peer.public_endpoint = Some("127.0.0.1:1".into());
    ccfg.peer.tls_server_name = Some("localhost".into());
    init(&ccfg).await.unwrap();
    let offer = swarmblock_master::peer::export_peer_offer(&ccfg)
        .await
        .unwrap()
        .encode()
        .unwrap();
    access
        .state
        .import_peer(
            &offer,
            swarmblock_master::peer::ImportParams {
                role: swarmblock_master::store::PeerRole::UpstreamCommunity,
                trust_level: swarmblock_master::store::TrustLevel::Trusted,
                trust_score: 0.5,
                send_enabled: true,
                receive_mode: swarmblock_master::store::ReceiveMode::Apply,
                ..swarmblock_master::peer::ImportParams::default()
            },
        )
        .await
        .unwrap();
    let (st, cfg) = (access.state.clone(), access.cfg.clone());
    tokio::spawn(async move {
        swarmblock_master::serve::serve_enrollment_access_until(
            enroll_l,
            st,
            &cfg,
            std::future::pending(),
        )
        .await
        .unwrap();
    });

    // Account anlegen, sperren und freigeben ueber die CLI (Access-Master).
    let am = &access.master;
    let o = ctl(am, Some(&am.admin_file), None, &["access", "create"]).await;
    assert!(o.status.success(), "{}", err(&o));
    let id = out(&o).trim().to_owned();
    let o = ctl(am, Some(&am.admin_file), None, &["access", "resume", &id]).await;
    assert!(!o.status.success(), "resume of an active account must fail");
    assert!(
        err(&o).contains("not suspended") || err(&o).contains("409"),
        "{}",
        err(&o)
    );
    let o = ctl(am, Some(&am.admin_file), None, &["access", "suspend", &id]).await;
    assert!(o.status.success(), "{}", err(&o));
    let o = ctl(am, Some(&am.viewer_file), None, &["access", "resume", &id]).await;
    assert!(!o.status.success(), "a viewer must not resume");
    let o = ctl(am, Some(&am.admin_file), None, &["access", "resume", &id]).await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(err(&o).contains("resumed"));
    let o = ctl(am, Some(&am.admin_file), None, &["access", "list"]).await;
    assert!(out(&o).contains("active"), "{}", out(&o));

    // Beitritt eines kleinen Masters mit `--token-file` (CLI -> Admin-API -> Access-Master).
    let token = access
        .state
        .access_issue_token(&swarmblock_master::admin::Actor::admin("tester"), &id)
        .await
        .unwrap()
        .token;
    let small = start().await;
    let token_file = small.tmp.0.join("join.token");
    private(&token_file, &format!("{token}\n"));
    let o = ctl(
        &small,
        Some(&small.admin_file),
        None,
        &[
            "community",
            "join",
            "--token-file",
            token_file.to_str().unwrap(),
            "--send",
        ],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(out(&o).contains(&format!("account: {id}")), "{}", out(&o));
    assert!(out(&o).contains("access master: acc-a"), "{}", out(&o));
    // Zweiter Beitritt mit demselben (verbrauchten) Token scheitert.
    let o = ctl(
        &small,
        Some(&small.admin_file),
        None,
        &[
            "community",
            "join",
            "--token-file",
            token_file.to_str().unwrap(),
        ],
    )
    .await;
    assert!(!o.status.success());
    // Austritt.
    let o = ctl(
        &small,
        Some(&small.admin_file),
        None,
        &["community", "leave"],
    )
    .await;
    assert!(o.status.success(), "{}", err(&o));
    assert!(err(&o).contains("left"));
}
