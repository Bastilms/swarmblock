//! Tests des Agents ohne Netz: Quelle (Attrappe) → unprivilegierter `Agent` →
//! (IPC bzw. lokaler Aufruf) → privilegierter `ApplyCore` → Mock-Backend.
//!
//! Prüft Verhalten des Kerns (Signaturen, Rollback, Ablauf, Dry-Run,
//! Never-Block, Obergrenze), die Privilegientrennung (nur typisierte Werte,
//! Peer-Prüfung) und die Persistenz der Einträge mit `expires_at`.
#![cfg(unix)]
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::net::IpAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use ipnet::IpNet;
use swarmblock_bouncer_agent::agent::{now_ms, Agent};
use swarmblock_bouncer_agent::applier::{Applier, IpcApplier, LocalApplier};
use swarmblock_bouncer_agent::apply::{ApplyCore, ApplyHandler, Reconciled};
use swarmblock_bouncer_agent::backend::exec::SystemExec;
use swarmblock_bouncer_agent::backend::mock::MockBackend;
use swarmblock_bouncer_agent::config::AgentConfig;
use swarmblock_bouncer_agent::fetch::Source;
use swarmblock_bouncer_agent::ipc::{
    ForwardKind, ListState, Outcome, PeerPolicy, Request, UnixServer,
};
use swarmblock_bouncer_agent::protect::{GatewaySource, ProtectSources};
use swarmblock_bouncer_agent::{AgentError, Result};
use swarmblock_core::blocklist::{net_to_ip_prefix, sign_delta, sign_snapshot};
use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_proto::v1::{
    delta_op, Action, BlocklistDelta, BlocklistSnapshot, DecisionBody, DecisionSource, DeltaOp,
    Remove, Signed,
};

const ZONE: &str = "zone-1";

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn set(items: &[&str]) -> BTreeSet<IpNet> {
    items.iter().map(|s| net(s)).collect()
}

// ---------------------------------------------------------------- Signieren

fn body_exp(id: u8, target: &str, now: i64, expires_in_ms: i64) -> DecisionBody {
    DecisionBody {
        decision_id: vec![id; 16],
        version: 1,
        zone_id: ZONE.into(),
        target: Some(net_to_ip_prefix(&net(target))),
        action: Action::Block as i32,
        source: DecisionSource::Local as i32,
        score: f32::from(id),
        confidence: 0.9,
        created_at_ms: now - 1000,
        expires_at_ms: now + expires_in_ms,
        ..Default::default()
    }
}

fn body(id: u8, target: &str, now: i64) -> DecisionBody {
    body_exp(id, target, now, 3_600_000)
}

fn snap(
    key: &HybridKeyPair,
    zone: &str,
    version: u64,
    valid_until: i64,
    ds: Vec<DecisionBody>,
) -> Signed {
    sign_snapshot(
        key,
        &BlocklistSnapshot {
            zone_id: zone.into(),
            version,
            valid_until_ms: valid_until,
            master_time_ms: now_ms(),
            decisions: ds,
            allowlist: Vec::new(),
        },
    )
    .unwrap()
}

fn delta(
    key: &HybridKeyPair,
    zone: &str,
    from: u64,
    to: u64,
    valid_until: i64,
    upserts: Vec<DecisionBody>,
    removes: &[u8],
) -> Signed {
    let mut ops: Vec<DeltaOp> = upserts
        .into_iter()
        .map(|b| DeltaOp {
            op: Some(delta_op::Op::Upsert(b)),
        })
        .collect();
    for id in removes {
        ops.push(DeltaOp {
            op: Some(delta_op::Op::Remove(Remove {
                decision_id: vec![*id; 16],
            })),
        });
    }
    sign_delta(
        key,
        &BlocklistDelta {
            zone_id: zone.into(),
            from_version: from,
            to_version: to,
            valid_until_ms: valid_until,
            master_time_ms: now_ms(),
            ops,
            allowlist: Vec::new(),
        },
    )
    .unwrap()
}

// ------------------------------------------------------------------ Quelle

#[derive(Default)]
struct FakeSource {
    snapshot: Mutex<Option<Signed>>,
    deltas: Mutex<Vec<(u64, Signed)>>,
    requests: Mutex<Vec<String>>,
}

impl FakeSource {
    fn set_snapshot(&self, s: Signed) {
        *self.snapshot.lock().unwrap() = Some(s);
    }
    fn set_deltas(&self, d: Vec<(u64, Signed)>) {
        *self.deltas.lock().unwrap() = d;
    }
    fn requests(&self) -> Vec<String> {
        self.requests.lock().unwrap().clone()
    }
}

#[async_trait]
impl Source for FakeSource {
    async fn snapshot(&self) -> Result<Signed> {
        self.requests.lock().unwrap().push("snapshot".into());
        self.snapshot
            .lock()
            .unwrap()
            .clone()
            .ok_or_else(|| AgentError::Network("no snapshot".into()))
    }
    async fn deltas(&self, from: u64) -> Result<Vec<Signed>> {
        self.requests
            .lock()
            .unwrap()
            .push(format!("deltas?from={from}"));
        Ok(self
            .deltas
            .lock()
            .unwrap()
            .iter()
            .filter(|(f, _)| *f >= from)
            .map(|(_, s)| s.clone())
            .collect())
    }
}

// ---------------------------------------------------------------- Umgebung

struct TempDir(PathBuf);
impl TempDir {
    fn new() -> Self {
        let d = std::env::temp_dir().join(format!("swb-agent-it-{}", uuid::Uuid::now_v7()));
        std::fs::create_dir_all(&d).unwrap();
        Self(d)
    }
}
impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn write(path: &Path, data: &[u8], mode: u32) {
    std::fs::write(path, data).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

fn own_uid() -> u32 {
    rustix::process::geteuid().as_raw()
}

fn no_protect() -> ProtectSources {
    ProtectSources {
        gateway: GatewaySource::None,
        resolv_conf: None,
        interfaces: false,
        extra: vec![],
    }
}

struct Env {
    dir: TempDir,
    key: HybridKeyPair,
}

impl Env {
    fn new() -> Self {
        let dir = TempDir::new();
        let key = HybridKeyPair::generate().unwrap();
        write(
            &dir.0.join("master.pub"),
            &key.public_key().to_bytes(),
            0o644,
        );
        Self { dir, key }
    }

    fn config_with(&self, top: &str) -> AgentConfig {
        self.config_full(top, "apply")
    }

    /// `apply`: Name des privilegierten Zustandsverzeichnisses.
    fn config_full(&self, top: &str, apply: &str) -> AgentConfig {
        let d = self.dir.0.display();
        AgentConfig::parse(&format!(
            r#"
zone_id = "{ZONE}"
state_dir = "{d}/state"
apply_state_dir = "{d}/{apply}"
master_public_key_file = "{d}/master.pub"
interval_secs = 1
{top}

[pull]
url = "https://127.0.0.1:1"

[ipc]
socket_path = "{d}/run/apply.sock"
peer_uid = {uid}

[backend]
type = "pf"
"#,
            uid = own_uid()
        ))
        .unwrap()
    }

    fn config(&self) -> AgentConfig {
        self.config_with("")
    }

    async fn core(&self, cfg: &AgentConfig, backend: &MockBackend) -> Arc<ApplyCore> {
        self.core_with(cfg, backend, no_protect()).await
    }

    async fn core_with(
        &self,
        cfg: &AgentConfig,
        backend: &MockBackend,
        protect: ProtectSources,
    ) -> Arc<ApplyCore> {
        Arc::new(
            ApplyCore::new(
                cfg,
                Arc::new(backend.clone()),
                Arc::new(SystemExec::default()),
                protect,
            )
            .await
            .unwrap(),
        )
    }
}

/// Agent mit lokalem Applier.
fn local_agent(cfg: AgentConfig, src: &Arc<FakeSource>, core: &Arc<ApplyCore>) -> Agent {
    Agent::new(cfg, src.clone(), Arc::new(LocalApplier(core.clone())))
}

async fn cycle(agent: &mut Agent, core: &ApplyCore, now: i64) -> (Result<()>, Reconciled) {
    let p = agent.poll(now).await;
    let r = core.reconcile(now).await.unwrap();
    (p, r)
}

// ------------------------------------------------------------------- Tests

#[tokio::test(flavor = "multi_thread")]
async fn pulls_snapshot_then_deltas_and_applies_them() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    let now = now_ms();
    let valid = now + 600_000;

    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        valid,
        vec![
            body(1, "45.33.32.156/32", now),
            body(2, "45.33.33.0/24", now),
        ],
    ));
    let (p, r) = cycle(&mut agent, &core, now).await;
    p.unwrap();
    assert_eq!(r.status, swarmblock_core::blocklist::ListStatus::Valid);
    assert_eq!(
        backend.entries(),
        set(&["45.33.32.156/32", "45.33.33.0/24"])
    );
    assert_eq!(src.requests(), ["snapshot"]);

    // Deltas ab der Version des privilegierten Prozesses (kein neuer Snapshot).
    src.set_deltas(vec![(
        1,
        delta(
            &env.key,
            ZONE,
            1,
            2,
            valid,
            vec![body(3, "45.33.34.5/32", now)],
            &[1],
        ),
    )]);
    cycle(&mut agent, &core, now).await.0.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.33.0/24", "45.33.34.5/32"]));
    assert_eq!(src.requests(), ["snapshot", "deltas?from=1"]);
    assert_eq!(core.status(now).await.current_version, 2);

    // Lücke in der Delta-Kette → Snapshot
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        6,
        valid,
        vec![body(9, "45.33.40.1/32", now)],
    ));
    src.set_deltas(vec![(5, delta(&env.key, ZONE, 5, 6, valid, vec![], &[]))]);
    cycle(&mut agent, &core, now).await.0.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.40.1/32"]));
    assert_eq!(src.requests().last().unwrap(), "snapshot");
    assert!(agent.last_pull_ok_ms() > 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_snapshots_are_discarded_by_the_privileged_process() {
    let env = Env::new();
    let other = HybridKeyPair::generate().unwrap();
    let now = now_ms();
    let valid = now + 600_000;
    let ds = || vec![body(1, "45.33.32.156/32", now)];
    let mut tampered = snap(&env.key, ZONE, 5, valid, ds());
    tampered.signature[10] ^= 1;
    let mut tampered_payload = snap(&env.key, ZONE, 5, valid, ds());
    tampered_payload.payload.push(0);
    let cases = [
        ("tampered signature", tampered),
        ("tampered payload", tampered_payload),
        ("foreign key", snap(&other, ZONE, 5, valid, ds())),
        ("wrong zone", snap(&env.key, "other-zone", 5, valid, ds())),
        ("expired", snap(&env.key, ZONE, 5, now - 1000, ds())),
    ];
    for (i, (name, bad)) in cases.into_iter().enumerate() {
        let src = Arc::new(FakeSource::default());
        src.set_snapshot(bad);
        let backend = MockBackend::new(1000);
        let cfg = env.config_full("", &format!("apply-{i}"));
        let core = env.core(&cfg, &backend).await;
        let mut agent = local_agent(cfg, &src, &core);
        let p = agent.poll(now).await;
        assert!(p.is_err(), "{name} must be rejected");
        let r = core.reconcile(now).await.unwrap();
        assert_eq!(
            r.status,
            swarmblock_core::blocklist::ListStatus::Empty,
            "{name}"
        );
        assert!(backend.entries().is_empty(), "{name}");
        assert_eq!(core.status(now).await.current_version, 0, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn invalid_deltas_are_discarded_and_the_last_state_stays() {
    let env = Env::new();
    let other = HybridKeyPair::generate().unwrap();
    let src = Arc::new(FakeSource::default());
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    let now = now_ms();
    let valid = now + 600_000;
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        5,
        valid,
        vec![body(1, "45.33.32.156/32", now)],
    ));
    cycle(&mut agent, &core, now).await.0.unwrap();
    let good = set(&["45.33.32.156/32"]);
    assert_eq!(backend.entries(), good);

    let evil = || vec![body(7, "45.33.99.9/32", now)];
    let mut tampered = delta(&env.key, ZONE, 5, 6, valid, evil(), &[1]);
    tampered.signature[10] ^= 1;
    let cases = [
        ("tampered", tampered),
        (
            "foreign key",
            delta(&other, ZONE, 5, 6, valid, evil(), &[1]),
        ),
        (
            "wrong zone",
            delta(&env.key, "other-zone", 5, 6, valid, evil(), &[1]),
        ),
        ("rollback", delta(&env.key, ZONE, 3, 4, valid, evil(), &[1])),
        (
            "expired",
            delta(&env.key, ZONE, 5, 6, now - 1000, evil(), &[1]),
        ),
    ];
    for (name, bad) in cases {
        src.set_deltas(vec![(5, bad)]);
        let _ = cycle(&mut agent, &core, now).await;
        assert_eq!(backend.entries(), good, "{name}");
        assert_eq!(core.status(now).await.current_version, 5, "{name}");
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn rollback_protection_survives_a_restart() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    let valid = now + 600_000;
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        10,
        valid,
        vec![body(1, "45.33.32.156/32", now)],
    ));
    {
        let backend = MockBackend::new(1000);
        let cfg = env.config();
        let core = env.core(&cfg, &backend).await;
        let mut agent = local_agent(cfg, &src, &core);
        agent.poll(now).await.unwrap();
        assert_eq!(core.status(now).await.persisted_version, 10);
    }
    // Neustart: ein alt, aber gültig signierter Snapshot wird abgelehnt.
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        9,
        valid,
        vec![body(2, "45.33.33.1/32", now)],
    ));
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    assert_eq!(core.status(now).await.persisted_version, 10);
    let mut agent = local_agent(cfg, &src, &core);
    assert!(agent.poll(now).await.is_err());
    assert!(!backend.entries().contains(&net("45.33.33.1/32")));
    // Versionsdatei weg → Startfehler; mit Reset-Flag startet der Prozess.
    drop(core);
    std::fs::remove_file(env.dir.0.join("apply/version")).unwrap();
    assert!(ApplyCore::new(
        &env.config(),
        Arc::new(MockBackend::new(1)),
        Arc::new(SystemExec::default()),
        no_protect()
    )
    .await
    .is_err());
    let mut cfg = env.config();
    cfg.reset_rollback_state = true;
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    agent.poll(now).await.unwrap();
    core.reconcile(now).await.unwrap();
    assert!(backend.entries().contains(&net("45.33.33.1/32")));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_last_valid_list_stays_until_it_expires_then_the_target_is_cleared() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    let now = now_ms();
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 60_000,
        vec![body(1, "45.33.32.156/32", now)],
    ));
    agent.poll(now).await.unwrap();
    core.reconcile(now).await.unwrap();
    assert_eq!(backend.entries().len(), 1);
    // Pull-Endpunkt fällt aus: der privilegierte Prozess gleicht allein ab,
    // der letzte gültige Stand bleibt aktiv.
    let r = core.tick(now + 30_000).await.unwrap();
    assert_eq!(backend.entries().len(), 1);
    assert_eq!(r.report.unchanged, 1);
    // Nach `valid_until`: Ziel wird geleert.
    let r = core.tick(now + 61_000).await.unwrap();
    assert_eq!(r.report.removed, 1);
    assert!(backend.entries().is_empty());
    assert_eq!(
        core.status(now + 61_000).await.list_state,
        ListState::Expired as i32
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn dry_run_is_local_writes_nothing_new_but_still_removes() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 600_000,
        vec![
            body(1, "45.33.32.156/32", now),
            body(2, "45.33.33.1/32", now),
        ],
    ));
    let backend = MockBackend::new(1000);
    backend.preload(&["45.33.32.156", "198.18.0.9"]);
    let cfg = env.config_full("dry_run = true", "apply-dry");
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    agent.poll(now).await.unwrap();
    let r = core.reconcile(now).await.unwrap();
    assert!(r.dry);
    assert_eq!((r.report.added, r.report.removed), (0, 0));
    assert_eq!(r.report.would_block, set(&["45.33.33.1/32"]));
    assert_eq!(backend.entries(), set(&["45.33.32.156/32"]));
    assert!(core.status(now).await.dry_run);
    // Scharf: der fehlende Eintrag wird geschrieben.
    let cfg = env.config_full("", "apply-dry");
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    agent.poll(now).await.unwrap();
    assert_eq!(
        backend.entries(),
        set(&["45.33.32.156/32", "45.33.33.1/32"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn never_block_and_allowlist_are_applied() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 600_000,
        vec![
            body(1, "45.33.32.156/32", now), // normal
            body(2, "45.33.33.7/32", now),   // Allowlist
            body(3, "45.33.34.8/32", now),   // Never-Block (konfiguriert)
            body(4, "127.0.0.1/32", now),    // eingebaut
            body(5, "10.1.2.3/32", now),     // eingebaut (privat)
            body(6, "45.33.35.0/24", now),   // Allowlist schneidet eine Lücke
        ],
    ));
    let backend = MockBackend::new(1000);
    let cfg = env.config_with(
        "allowlist = [\"45.33.33.7\", \"45.33.35.128/25\"]\nnever_block = [\"45.33.34.8\"]",
    );
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    agent.poll(now).await.unwrap();
    assert_eq!(
        backend.entries(),
        set(&["45.33.32.156/32", "45.33.35.0/25"])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn master_allowlist_from_signed_data_is_applied() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    // Die Master-Allowlist kommt im signierten Snapshot; die lokale Konfiguration ist leer.
    let signed = sign_snapshot(
        &env.key,
        &BlocklistSnapshot {
            zone_id: ZONE.into(),
            version: 1,
            valid_until_ms: now + 600_000,
            master_time_ms: now,
            decisions: vec![
                body(1, "45.33.36.9/32", now), // vollständig in Master-Allowlist
                body(2, "45.33.37.0/24", now), // Master-Allowlist schneidet eine Lücke
                body(3, "45.33.38.1/32", now), // normal
            ],
            allowlist: vec![
                net_to_ip_prefix(&net("45.33.36.0/24")),
                net_to_ip_prefix(&net("45.33.37.128/25")),
            ],
        },
    )
    .unwrap();
    src.set_snapshot(signed);
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    agent.poll(now).await.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.37.0/25", "45.33.38.1/32"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn entries_over_the_limit_are_evicted_lowest_score_first() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 600_000,
        vec![
            body(1, "45.33.32.1/32", now),
            body(2, "45.33.32.2/32", now),
            body(3, "45.33.32.3/32", now),
        ],
    ));
    let backend = MockBackend::new(2);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    agent.poll(now).await.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.32.2/32", "45.33.32.3/32"]));
    assert_eq!(core.status(now).await.evicted, 1);
}

// ------------------------------------------------- Ablauf und Bereinigung

#[tokio::test(flavor = "multi_thread")]
async fn entries_expire_by_their_own_expires_at_even_without_a_new_list() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let mut agent = local_agent(cfg, &src, &core);
    let now = now_ms();
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 600_000,
        vec![
            body_exp(1, "45.33.32.1/32", now, 60_000),
            body_exp(2, "45.33.32.2/32", now, 300_000),
        ],
    ));
    agent.poll(now).await.unwrap();
    assert_eq!(backend.entries().len(), 2);
    // Der Remote-Bouncer schweigt; die Hintergrundschleife entfernt den
    // abgelaufenen Eintrag trotzdem.
    core.tick(now + 120_000).await.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.32.2/32"]));
    core.tick(now + 400_000).await.unwrap();
    assert!(backend.entries().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn at_start_the_target_is_reconciled_with_the_persisted_entries() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    let backend = MockBackend::new(1000);
    {
        let cfg = env.config();
        let core = env.core(&cfg, &backend).await;
        let mut agent = local_agent(cfg, &src, &core);
        src.set_snapshot(snap(
            &env.key,
            ZONE,
            1,
            now + 600_000,
            vec![
                body_exp(1, "45.33.32.1/32", now, 60_000),
                body_exp(2, "45.33.32.2/32", now, 300_000),
            ],
        ));
        agent.poll(now).await.unwrap();
        assert_eq!(backend.entries().len(), 2);
    }
    // Neustart (kein Abruf möglich); im Ziel liegt zusätzlich ein Verwaister.
    backend.preload(&["198.18.0.7"]);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let r = core.reconcile(now + 10_000).await.unwrap();
    assert!(r.from_persisted);
    assert_eq!(
        backend.entries(),
        set(&["45.33.32.1/32", "45.33.32.2/32"]),
        "the orphan is removed, the persisted entries stay"
    );
    // Eintrag 1 läuft ab; ohne neue Liste verschwindet er.
    core.reconcile(now + 120_000).await.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.32.2/32"]));
    // Nach `valid_until` der persistierten Liste bleibt nichts übrig.
    core.reconcile(now + 700_000).await.unwrap();
    assert!(backend.entries().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn without_any_persisted_state_orphans_are_removed_at_start() {
    let env = Env::new();
    let backend = MockBackend::new(1000);
    backend.preload(&["198.18.0.7", "198.18.0.8"]);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let r = core.reconcile(now_ms()).await.unwrap();
    assert!(r.from_persisted);
    assert!(backend.entries().is_empty());
    // Ein Fehler des Ziels wird gemeldet und im Status sichtbar.
    backend.set_failing(true);
    assert!(core.reconcile(now_ms()).await.is_err());
    assert!(core.status(now_ms()).await.sync_failing);
    backend.set_failing(false);
    core.reconcile(now_ms()).await.unwrap();
    assert!(!core.status(now_ms()).await.sync_failing);
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_persisted_entries_are_vetted_again_at_start() {
    let env = Env::new();
    let now = now_ms();
    let cfg = env.config();
    let apply = env.dir.0.join("apply");
    let backend = MockBackend::new(1000);
    drop(env.core(&cfg, &backend).await);
    // Manipulierte Datei: Default-Route, breiter als die Admin-Untergrenze,
    // geschützte Adresse (Loopback), drei weite Blocks (Obergrenze 2) und ein
    // gültiger Eintrag.
    let entries = [
        "0.0.0.0/0",
        "10.0.0.0/7",
        "127.0.0.1/32",
        "45.33.0.0/16",
        "45.34.0.0/16",
        "45.35.0.0/16",
        "45.33.32.1/32",
    ];
    let json = format!(
        "{{\"version\":1,\"valid_until_ms\":{},\"list_version\":1,\"entries\":[{}]}}",
        now + 600_000,
        entries
            .iter()
            .map(|e| format!("{{\"net\":\"{e}\",\"expires_ms\":{}}}", now + 300_000))
            .collect::<Vec<_>>()
            .join(",")
    );
    write(&apply.join("entries.json"), json.as_bytes(), 0o600);
    let cfg = env.config_with("[limits]\nmax_wide_blocks = 2");
    let core = env.core(&cfg, &backend).await;
    let r = core.reconcile(now + 1000).await.unwrap();
    assert!(r.from_persisted);
    let got = backend.entries();
    assert!(got.contains(&net("45.33.32.1/32")));
    assert!(!got.contains(&net("0.0.0.0/0")));
    assert!(!got.contains(&net("10.0.0.0/7")));
    assert!(!got.iter().any(|n| n.contains(&net("127.0.0.1/32").addr())));
    let wide = got.iter().filter(|n| n.prefix_len() < 24).count();
    assert_eq!(wide, 2);
}

#[tokio::test(flavor = "multi_thread")]
async fn state_dir_and_files_of_the_privileged_process_are_checked() {
    let env = Env::new();
    let backend = MockBackend::new(1000);
    // fremder Modus: Startfehler, kein stilles chmod
    let apply = env.dir.0.join("apply");
    std::fs::create_dir_all(&apply).unwrap();
    std::fs::set_permissions(&apply, std::fs::Permissions::from_mode(0o755)).unwrap();
    let cfg = env.config();
    let r = ApplyCore::new(
        &cfg,
        Arc::new(backend.clone()),
        Arc::new(SystemExec::default()),
        no_protect(),
    )
    .await;
    assert!(r.is_err());
    assert_eq!(
        std::fs::metadata(&apply).unwrap().permissions().mode() & 0o777,
        0o755
    );
    // Symlink als Zustandsverzeichnis: Startfehler
    let real = env.dir.0.join("real");
    std::fs::create_dir(&real).unwrap();
    std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = env.config_full("", "linked");
    std::os::unix::fs::symlink(&real, env.dir.0.join("linked")).unwrap();
    assert!(ApplyCore::new(
        &cfg,
        Arc::new(backend.clone()),
        Arc::new(SystemExec::default()),
        no_protect(),
    )
    .await
    .is_err());
    // Symlink statt `version`: Startfehler, sobald der Marker gesetzt ist
    std::fs::set_permissions(&apply, std::fs::Permissions::from_mode(0o700)).unwrap();
    let cfg = env.config();
    drop(env.core(&cfg, &backend).await);
    write(&apply.join("rollback-armed"), b"armed\n", 0o600);
    write(&env.dir.0.join("elsewhere"), b"version=1\n", 0o600);
    std::os::unix::fs::symlink(env.dir.0.join("elsewhere"), apply.join("version")).unwrap();
    assert!(ApplyCore::new(
        &cfg,
        Arc::new(backend.clone()),
        Arc::new(SystemExec::default()),
        no_protect(),
    )
    .await
    .is_err());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_failing_gateway_source_does_not_drop_the_never_block() {
    let env = Env::new();
    let now = now_ms();
    let route = env.dir.0.join("route");
    std::fs::write(
        &route,
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n",
    )
    .unwrap();
    let protect = ProtectSources {
        gateway: GatewaySource::Proc {
            route_v4: route.clone(),
            route_v6: env.dir.0.join("missing6"),
        },
        resolv_conf: None,
        interfaces: false,
        extra: vec![],
    };
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core_with(&cfg, &backend, protect).await;
    let src = Arc::new(FakeSource::default());
    let mut agent = local_agent(cfg, &src, &core);
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 600_000,
        vec![
            body(1, "192.168.0.1/32", now),
            body(2, "45.33.32.1/32", now),
        ],
    ));
    agent.poll(now).await.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.32.1/32"]));
    // Quelle verschwindet (Netzflap): das Gateway bleibt geschützt.
    std::fs::remove_file(&route).unwrap();
    core.tick(now + 1000).await.unwrap();
    core.tick(now + 2000).await.unwrap();
    assert_eq!(backend.entries(), set(&["45.33.32.1/32"]));
    assert!(core.status(now).await.protect_derive_failures >= 2);
}

// --------------------------------------------------- Never-Block automatisch

#[tokio::test(flavor = "multi_thread")]
async fn derived_addresses_are_never_blocked() {
    let env = Env::new();
    let src = Arc::new(FakeSource::default());
    let now = now_ms();
    // Eigene Quellen: Gateway aus einer Testdatei, Resolver aus resolv.conf.
    let route = env.dir.0.join("route");
    std::fs::write(
        &route,
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t01212DC0\t0003\t0\t0\t0\t00000000\n",
    )
    .unwrap();
    // 0x01212DC0 little-endian = 192.45.33.1
    let resolv = env.dir.0.join("resolv.conf");
    std::fs::write(&resolv, "nameserver 45.33.36.53\n").unwrap();
    let protect = ProtectSources {
        gateway: GatewaySource::Proc {
            route_v4: route,
            route_v6: env.dir.0.join("none"),
        },
        resolv_conf: Some(resolv),
        interfaces: false,
        extra: vec![],
    };
    src.set_snapshot(snap(
        &env.key,
        ZONE,
        1,
        now + 600_000,
        vec![
            body(1, "45.33.32.156/32", now), // normal
            body(2, "192.45.33.1/32", now),  // Gateway
            body(3, "45.33.36.53/32", now),  // Resolver
            body(4, "45.33.37.0/24", now),   // enthält die gemeldete Endpunkt-IP
        ],
    ));
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core_with(&cfg, &backend, protect).await;
    let mut agent = local_agent(cfg, &src, &core);
    // Der unprivilegierte Prozess meldet eine aufgelöste Endpunkt-Adresse.
    let r = LocalApplier(core.clone())
        .endpoints(&["45.33.37.9".parse::<IpAddr>().unwrap()])
        .await
        .unwrap();
    assert_eq!(r.outcome(), Outcome::Ok);
    agent.poll(now).await.unwrap();
    let got = backend.entries();
    assert!(got.contains(&net("45.33.32.156/32")));
    assert!(!got.contains(&net("192.45.33.1/32")));
    assert!(!got.contains(&net("45.33.36.53/32")));
    // /24 um die Endpunkt-Adresse wird ausgeschnitten, nicht komplett gesperrt.
    assert!(!got.contains(&net("45.33.37.0/24")));
    assert!(
        got.contains(&net("45.33.37.0/29"))
            || got
                .iter()
                .any(|n| n.addr().to_string().starts_with("45.33.37."))
    );
    assert!(!got
        .iter()
        .any(|n| n.contains(&"45.33.37.9".parse::<IpAddr>().unwrap())));
}

// ------------------------------------------------- Privilegientrennung / IPC

struct Ipc {
    env: Env,
    backend: MockBackend,
    core: Arc<ApplyCore>,
    client: IpcApplier,
    path: PathBuf,
    rejected: Arc<std::sync::atomic::AtomicU64>,
    _task: tokio::task::JoinHandle<()>,
}

async fn start_ipc(policy: PeerPolicy) -> Ipc {
    let env = Env::new();
    let backend = MockBackend::new(1000);
    let cfg = env.config();
    let core = env.core(&cfg, &backend).await;
    let path = env.dir.0.join("run").join("apply.sock");
    let limits = swarmblock_bouncer_agent::ipc::Limits {
        max_frame_bytes: 1024 * 1024,
        io_timeout: Duration::from_secs(2),
        idle_timeout: Duration::from_secs(2),
    };
    let server = UnixServer::bind(&path, policy, limits, 4).unwrap();
    let rejected = server.rejected_peers();
    let handler = Arc::new(ApplyHandler(core.clone()));
    let task = tokio::spawn(server.run(handler));
    let client = IpcApplier::new(path.clone(), 1024 * 1024, Duration::from_secs(5));
    Ipc {
        env,
        backend,
        core,
        client,
        path,
        rejected,
        _task: task,
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn the_privileged_process_checks_the_peer_credentials() {
    let own = own_uid();
    let ok = start_ipc(PeerPolicy {
        uid: own,
        gid: None,
    })
    .await;
    assert_eq!(ok.client.status().await.unwrap().list_state, 0);
    assert_eq!(
        std::fs::metadata(&ok.path).unwrap().permissions().mode() & 0o777,
        0o660
    );

    // Fremde UID: die Verbindung wird abgewiesen, es gibt keine Antwort.
    let denied = start_ipc(PeerPolicy {
        uid: own.wrapping_add(1),
        gid: None,
    })
    .await;
    assert!(denied.client.status().await.is_err());
    assert!(denied.rejected.load(std::sync::atomic::Ordering::Relaxed) >= 1);
    // Fremde GID bei richtiger UID ebenfalls.
    let wrong_gid = start_ipc(PeerPolicy {
        uid: own,
        gid: Some(u32::MAX - 1),
    })
    .await;
    assert!(wrong_gid.client.status().await.is_err());
    assert!(PeerPolicy {
        uid: 5,
        gid: Some(6)
    }
    .allows(5, 6));
    assert!(!PeerPolicy {
        uid: 5,
        gid: Some(6)
    }
    .allows(5, 7));
    assert!(!PeerPolicy { uid: 5, gid: None }.allows(6, 6));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_privileged_process_rejects_manipulated_and_foreign_signed_data() {
    let ipc = start_ipc(PeerPolicy {
        uid: own_uid(),
        gid: None,
    })
    .await;
    let now = now_ms();
    let valid = now + 600_000;
    let other = HybridKeyPair::generate().unwrap();
    let ds = || vec![body(1, "45.33.32.156/32", now)];
    let mut tampered = snap(&ipc.env.key, ZONE, 5, valid, ds());
    tampered.payload[4] ^= 1;
    let mut bad_sig = snap(&ipc.env.key, ZONE, 5, valid, ds());
    bad_sig.signature[3] ^= 1;
    for (name, signed) in [
        ("tampered payload", tampered),
        ("tampered signature", bad_sig),
        ("foreign key", snap(&other, ZONE, 5, valid, ds())),
        ("wrong zone", snap(&ipc.env.key, "zone-x", 5, valid, ds())),
    ] {
        let r = ipc
            .client
            .forward(ForwardKind::Snapshot, signed)
            .await
            .unwrap();
        assert_eq!(r.outcome(), Outcome::Rejected, "{name}");
        assert_eq!(r.status.unwrap().current_version, 0, "{name}");
    }
    assert!(ipc.backend.entries().is_empty());
    // Ein gültig signierter Snapshot wird angenommen und angewendet.
    let good = snap(&ipc.env.key, ZONE, 5, valid, ds());
    let r = ipc
        .client
        .forward(ForwardKind::Snapshot, good)
        .await
        .unwrap();
    assert_eq!(r.outcome(), Outcome::Applied);
    assert_eq!(r.status.unwrap().current_version, 5);
    assert_eq!(ipc.backend.entries(), set(&["45.33.32.156/32"]));
    // Ein breiter Block ohne signierte Admin-Ausnahme wird vom privilegierten
    // Prozess selbst abgelehnt (Präfixbreite), nicht vom Transport.
    let wide = snap(
        &ipc.env.key,
        ZONE,
        6,
        valid,
        vec![body(2, "45.0.0.0/8", now), body(3, "45.33.40.1/32", now)],
    );
    let r = ipc
        .client
        .forward(ForwardKind::Snapshot, wide)
        .await
        .unwrap();
    let st = r.status.clone().unwrap();
    // Der breite Block ohne signierte Admin-Ausnahme wird einzeln verworfen,
    // der Rest des Snapshots gilt.
    assert_eq!(r.outcome(), Outcome::Applied);
    assert_eq!(st.current_version, 6);
    assert_eq!(ipc.backend.entries(), set(&["45.33.40.1/32"]));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_privileged_process_accepts_only_typed_values() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let ipc = start_ipc(PeerPolicy {
        uid: own_uid(),
        gid: None,
    })
    .await;
    let limits_max = 1024 * 1024;
    let call = |req: Request| {
        let path = ipc.path.clone();
        async move {
            let mut s = swarmblock_bouncer_agent::ipc::connect(&path).await.unwrap();
            swarmblock_bouncer_agent::ipc::call(&mut s, &req, limits_max, Duration::from_secs(5))
                .await
                .unwrap()
        }
    };
    // unbekannte Art / fehlende Nachricht
    let r = call(Request {
        body: Some(swarmblock_bouncer_agent::ipc::request::Body::Forward(
            swarmblock_bouncer_agent::ipc::Forward {
                kind: 7,
                signed: Some(Signed::default()),
            },
        )),
    })
    .await;
    assert_eq!(r.outcome(), Outcome::Invalid);
    let r = call(Request {
        body: Some(swarmblock_bouncer_agent::ipc::request::Body::Forward(
            swarmblock_bouncer_agent::ipc::Forward {
                kind: ForwardKind::Snapshot as i32,
                signed: None,
            },
        )),
    })
    .await;
    assert_eq!(r.outcome(), Outcome::Invalid);
    assert_eq!(
        call(Request { body: None }).await.outcome(),
        Outcome::Invalid
    );
    // Adressen: nur 4 oder 16 Byte, höchstens 16 Stück.
    let r = call(Request {
        body: Some(swarmblock_bouncer_agent::ipc::request::Body::Endpoints(
            swarmblock_bouncer_agent::ipc::Endpoints {
                addrs: vec![vec![1, 2, 3, 4, 5]],
            },
        )),
    })
    .await;
    assert_eq!(r.outcome(), Outcome::Invalid);
    let many: Vec<IpAddr> = (0..17u8).map(|i| IpAddr::from([45, 33, 32, i])).collect();
    assert_eq!(
        call(Request::endpoints(&many)).await.outcome(),
        Outcome::Invalid
    );
    assert_eq!(
        call(Request::endpoints(&many[..3])).await.outcome(),
        Outcome::Ok
    );
    // Rohe Bytes, die keine Anfrage sind.
    let mut s = tokio::net::UnixStream::connect(&ipc.path).await.unwrap();
    swarmblock_bouncer_agent::ipc::write_frame(&mut s, b"\xff\xff\xffnot protobuf")
        .await
        .unwrap();
    let body = swarmblock_bouncer_agent::ipc::read_frame(&mut s, limits_max)
        .await
        .unwrap()
        .unwrap();
    use prost::Message;
    let resp = swarmblock_bouncer_agent::ipc::Response::decode(body.as_slice()).unwrap();
    assert_eq!(resp.outcome(), Outcome::Invalid);
    // Zu großer Rahmen: abgewiesen, Verbindung wird beendet.
    let mut s = tokio::net::UnixStream::connect(&ipc.path).await.unwrap();
    s.write_all(&(u32::try_from(limits_max).unwrap() + 1).to_be_bytes())
        .await
        .unwrap();
    let body = swarmblock_bouncer_agent::ipc::read_frame(&mut s, limits_max)
        .await
        .unwrap()
        .unwrap();
    let resp = swarmblock_bouncer_agent::ipc::Response::decode(body.as_slice()).unwrap();
    assert_eq!(resp.outcome(), Outcome::Invalid);
    let mut rest = Vec::new();
    let _ = tokio::time::timeout(Duration::from_secs(3), s.read_to_end(&mut rest)).await;
    assert!(rest.is_empty());
    // Nichts davon hat das Ziel berührt.
    assert!(ipc.backend.entries().is_empty());
    assert_eq!(ipc.core.status(now_ms()).await.current_version, 0);
}
