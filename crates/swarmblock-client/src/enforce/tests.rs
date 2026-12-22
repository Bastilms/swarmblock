//! Tests of the core logic with mock backend and real (test) signatures.

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

use prost::Message;
use swarmblock_core::blocklist::{net_to_ip_prefix, sign_control, sign_delta, sign_snapshot};
use swarmblock_core::crypto::HybridKeyPair;
use swarmblock_core::net::PrefixLimits;
use swarmblock_proto::v1::{
    delta_op, Action, BlocklistDelta, BlocklistSnapshot, ControlInfo, DecisionBody, DecisionSource,
    DeltaOp, DryRunSetting, OverrideClass, Remove, Signed,
};

use super::netindex::NetIndex;
use super::*;
use crate::enforcer::{unix_now_ms, MockEnforcer};
use crate::ipc::{self, ServerConfig};

const ZONE: &str = "zone-a";

fn net(s: &str) -> IpNet {
    s.parse().unwrap()
}

fn cfg() -> CoreConfig {
    CoreConfig {
        zone_id: ZONE.into(),
        client_id: "client-1".into(),
        decision_limits: DecisionLimits::default(),
        max_decisions: 1000,
        max_set_entries: 1000,
        max_parts: 100,
        max_wide_blocks: 4,
        max_payload_bytes: 1 << 20,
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
    }
}

struct Fx {
    key: HybridKeyPair,
    mock: MockEnforcer,
    core: EnforcerCore<MockEnforcer>,
    now: Now,
}

/// Core that has never accepted a control frame (fail-safe dry run).
fn fx_awaiting_control_with(c: CoreConfig) -> Fx {
    let key = HybridKeyPair::generate().unwrap();
    let mock = MockEnforcer::new();
    let core = EnforcerCore::new(mock.clone(), c, key.public_key().clone());
    Fx {
        key,
        mock,
        core,
        now: Now::current(),
    }
}

/// Core that has already accepted a valid control frame without dry run.
fn fx_with(c: CoreConfig) -> Fx {
    let mut f = fx_awaiting_control_with(c);
    arm(&mut f.core, &f.key, f.now);
    f
}

fn arm(core: &mut EnforcerCore<MockEnforcer>, key: &HybridKeyPair, now: Now) {
    let signed = sign_control(key, &control(0, false, now)).unwrap();
    core.control
        .apply_control(&signed, now.wall_ms, now.mono)
        .unwrap();
}

fn fx() -> Fx {
    fx_with(cfg())
}

fn body(id: u8, target: &str, action: Action, score: f32, now: Now) -> DecisionBody {
    DecisionBody {
        decision_id: vec![id; 16],
        version: 1,
        zone_id: ZONE.into(),
        target: Some(net_to_ip_prefix(&net(target))),
        action: action as i32,
        source: DecisionSource::Local as i32,
        score,
        confidence: 0.9,
        created_at_ms: now.wall_ms - 1000,
        expires_at_ms: now.wall_ms + 300_000,
        ..Default::default()
    }
}

fn snapshot(version: u64, decisions: Vec<DecisionBody>, now: Now) -> BlocklistSnapshot {
    BlocklistSnapshot {
        zone_id: ZONE.into(),
        version,
        valid_until_ms: now.wall_ms + 60_000,
        master_time_ms: now.wall_ms,
        decisions,
        allowlist: Vec::new(),
    }
}

fn control(version: u64, dry: bool, now: Now) -> ControlInfo {
    ControlInfo {
        zone_id: ZONE.into(),
        version,
        valid_until_ms: now.wall_ms + 600_000,
        master_time_ms: now.wall_ms,
        master_dry_run: Some(DryRunSetting {
            enabled: dry,
            until_ms: None,
        }),
        zone_dry_run: None,
        target_dry_run: None,
    }
}

impl Fx {
    async fn send_snapshot(&mut self, s: &BlocklistSnapshot) -> Response {
        let signed = sign_snapshot(&self.key, s).unwrap();
        self.send(ForwardKind::Snapshot, signed).await
    }

    async fn send_delta(&mut self, d: &BlocklistDelta) -> Response {
        let signed = sign_delta(&self.key, d).unwrap();
        self.send(ForwardKind::Delta, signed).await
    }

    async fn send_control(&mut self, c: &ControlInfo) -> Response {
        let signed = sign_control(&self.key, c).unwrap();
        self.send(ForwardKind::Control, signed).await
    }

    async fn send(&mut self, kind: ForwardKind, signed: Signed) -> Response {
        self.core
            .handle(Request::forward(kind, signed), self.now)
            .await
    }

    async fn immediate(&mut self, ip: &str, scope: BlockScope, ttl: u32) -> Response {
        let ip: IpAddr = ip.parse().unwrap();
        let bytes = match ip {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        let req = ImmediateBlock {
            ip: bytes,
            scope: scope as i32,
            scenario: "ssh-bruteforce".into(),
            ttl_secs: ttl,
        };
        self.core.handle(Request::immediate(req), self.now).await
    }

    fn entries(&self) -> NetIndex {
        let e = self.mock.entries();
        NetIndex::new(e.keys())
    }

    fn nets(&self) -> Vec<String> {
        self.mock
            .entries()
            .keys()
            .map(ToString::to_string)
            .collect()
    }
}

fn counters(r: &Response) -> &Counters {
    r.counters.as_ref().unwrap()
}

#[tokio::test]
async fn signed_snapshot_yields_expected_block_set() {
    let mut f = fx();
    let s = snapshot(
        1,
        vec![
            body(1, "192.0.2.10/32", Action::Block, 5.0, f.now),
            body(2, "198.51.100.0/25", Action::Block, 5.0, f.now),
            body(3, "2001:db8:1::/64", Action::Block, 5.0, f.now),
            body(4, "203.0.113.5/32", Action::Observe, 5.0, f.now),
        ],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert_eq!(
        f.nets(),
        vec!["192.0.2.10/32", "198.51.100.0/25", "2001:db8:1::/64"]
    );
    assert_eq!(counters(&r).forwards_accepted, 1);
    assert_eq!(counters(&r).set_entries, 3);
}

#[tokio::test]
async fn tampered_or_foreign_signed_data_changes_nothing() {
    let mut f = fx();
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.10/32", Action::Block, 5.0, f.now)],
        f.now,
    );
    // tampered: payload changed after signing
    let mut signed = sign_snapshot(&f.key, &s).unwrap();
    let mut other = s.clone();
    other.decisions[0].target = Some(net_to_ip_prefix(&net("192.0.2.99/32")));
    signed.payload = other.encode_to_vec();
    let r = f.send(ForwardKind::Snapshot, signed).await;
    assert_eq!(r.outcome(), Outcome::RejectedSignature);
    // fremd signiert
    let foreign = HybridKeyPair::generate().unwrap();
    let signed = sign_snapshot(&foreign, &s).unwrap();
    let r = f.send(ForwardKind::Snapshot, signed).await;
    assert_eq!(r.outcome(), Outcome::RejectedSignature);
    // correct key, but wrong message type (context)
    let signed = sign_snapshot(&f.key, &s).unwrap();
    let r = f.send(ForwardKind::Delta, signed).await;
    assert_eq!(r.outcome(), Outcome::RejectedSignature);
    // missing envelope / unknown kind
    let r = f
        .core
        .handle(
            Request {
                body: Some(request::Body::Forward(ForwardSigned {
                    kind: ForwardKind::Snapshot as i32,
                    signed: None,
                })),
            },
            f.now,
        )
        .await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
    assert!(f.mock.entries().is_empty());
    assert_eq!(counters(&r).forwards_accepted, 0);
    assert_eq!(counters(&r).forwards_rejected, 3);
    // zone error
    let mut z = s.clone();
    z.zone_id = "other".into();
    let r = f.send_snapshot(&z).await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
    assert!(f.mock.entries().is_empty());
}

#[tokio::test]
async fn allow_has_precedence_and_cuts_a_gap() {
    let mut f = fx();
    let s = snapshot(
        1,
        vec![
            body(1, "192.0.2.0/24", Action::Block, 5.0, f.now),
            body(2, "192.0.2.5/32", Action::Allow, 1.0, f.now),
        ],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(counters(&r).cut_entries, 1);
    let idx = f.entries();
    assert!(!idx.covers(&net("192.0.2.5/32")));
    assert!(idx.covers(&net("192.0.2.4/32")));
    assert!(idx.covers(&net("192.0.2.6/31")));
    assert!(idx.covers(&net("192.0.2.128/25")));
}

#[tokio::test]
async fn local_allowlist_and_own_addresses_are_cut_out() {
    let mut c = cfg();
    c.allowlist = vec![net("198.51.100.32/28")];
    let mut f = fx_with(c);
    f.core
        .set_derived_protected(vec![net("192.0.2.7/32")], f.now)
        .await;
    let s = snapshot(
        1,
        vec![
            body(1, "192.0.2.0/24", Action::Block, 5.0, f.now),
            body(2, "198.51.100.0/24", Action::Block, 5.0, f.now),
        ],
        f.now,
    );
    f.send_snapshot(&s).await;
    let idx = f.entries();
    assert!(
        !idx.covers(&net("192.0.2.7/32")),
        "own IP must never be blocked"
    );
    assert!(idx.covers(&net("192.0.2.8/32")));
    assert!(!idx.covers(&net("198.51.100.40/32")));
    assert!(idx.covers(&net("198.51.100.31/32")));
    // never-block built in: private networks are never blocked
    let s2 = snapshot(
        2,
        vec![body(9, "10.0.0.0/24", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s2).await;
    assert!(f.mock.entries().is_empty());
}

#[tokio::test]
async fn master_allowlist_is_cut_out_of_blocks_and_immediate_blocks() {
    let mut f = fx();
    let s = BlocklistSnapshot {
        allowlist: vec![net_to_ip_prefix(&net("192.0.2.128/25"))],
        ..snapshot(
            1,
            vec![body(1, "192.0.2.0/24", Action::Block, 5.0, f.now)],
            f.now,
        )
    };
    f.send_snapshot(&s).await;
    let idx = f.entries();
    assert!(idx.covers(&net("192.0.2.5/32")));
    assert!(
        !idx.covers(&net("192.0.2.200/32")),
        "master allowlist must not be blocked"
    );
    // immediate block within the master allowlist is rejected
    let r = f.immediate("192.0.2.200", BlockScope::Address, 120).await;
    assert_eq!(r.outcome(), Outcome::RejectedProtected, "{}", r.detail);
    // immediate block outside it is set
    let r = f.immediate("198.51.100.5", BlockScope::Address, 120).await;
    assert_eq!(r.outcome(), Outcome::Blocked, "{}", r.detail);
    assert!(f.entries().covers(&net("198.51.100.5/32")));
    // new master allowlist (snapshot, same version) removes the immediate block at once
    let s2 = BlocklistSnapshot {
        allowlist: vec![net_to_ip_prefix(&net("198.51.100.0/24"))],
        ..snapshot(
            1,
            vec![body(1, "192.0.2.0/24", Action::Block, 5.0, f.now)],
            f.now,
        )
    };
    f.send_snapshot(&s2).await;
    assert!(!f.entries().covers(&net("198.51.100.5/32")));
    assert!(f.entries().covers(&net("192.0.2.5/32")));
}

#[tokio::test]
async fn admin_wide_only_via_signed_snapshot() {
    let mut f = fx();
    let mut wide = body(1, "203.0.0.0/16", Action::Block, 5.0, f.now);
    wide.override_class = OverrideClass::AdminWide as i32;
    wide.source = DecisionSource::Manual as i32;
    wide.audit_id = "audit-1".into();
    // too broad without admin_wide: discarded individually
    let plain = body(2, "198.18.0.0/16", Action::Block, 5.0, f.now);
    // admin_wide violating the lower bound (/8)
    let mut too_wide = body(3, "203.0.0.0/8", Action::Block, 5.0, f.now);
    too_wide.override_class = OverrideClass::AdminWide as i32;
    too_wide.source = DecisionSource::Manual as i32;
    too_wide.audit_id = "audit-2".into();
    let s = snapshot(1, vec![wide.clone(), plain, too_wide], f.now);
    // without a valid signature: nothing
    let mut signed = sign_snapshot(&f.key, &s).unwrap();
    signed.signature[0] ^= 0xff;
    let r = f.send(ForwardKind::Snapshot, signed).await;
    assert_eq!(r.outcome(), Outcome::RejectedSignature);
    assert!(f.mock.entries().is_empty());
    // validly signed: only the permissible broad entry
    let r = f.send_snapshot(&s).await;
    assert_eq!(r.outcome(), Outcome::Applied);
    assert_eq!(f.nets(), vec!["203.0.0.0/16"]);
    assert_eq!(counters(&r).discarded_entries, 2);
    // an immediate block can never be broad: /64 scope for IPv4, address length
    let r = f.immediate("203.1.1.1", BlockScope::V6Slash64, 60).await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
    let req = ImmediateBlock {
        ip: vec![203, 1, 1],
        scenario: "x".into(),
        ttl_secs: 60,
        ..Default::default()
    };
    let r = f.core.handle(Request::immediate(req), f.now).await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
}

#[tokio::test]
async fn wide_block_limit_drops_lowest_score() {
    let mut c = cfg();
    c.max_wide_blocks = 1;
    let mut f = fx_with(c);
    let mk = |id: u8, t: &str, score: f32, now: Now| {
        let mut b = body(id, t, Action::Block, score, now);
        b.override_class = OverrideClass::AdminWide as i32;
        b.source = DecisionSource::Manual as i32;
        b.audit_id = format!("a{id}");
        b
    };
    let s = snapshot(
        1,
        vec![
            mk(1, "203.0.0.0/16", 9.0, f.now),
            mk(2, "203.1.0.0/16", 1.0, f.now),
        ],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(f.nets(), vec!["203.0.0.0/16"]);
    assert_eq!(counters(&r).rejected_wide_blocks, 1);
}

#[tokio::test]
async fn hard_limits_evict_lowest_score_and_budget_rejects() {
    let mut c = cfg();
    c.max_set_entries = 2;
    let mut f = fx_with(c);
    let s = snapshot(
        1,
        vec![
            body(1, "192.0.2.1/32", Action::Block, 1.0, f.now),
            body(2, "192.0.2.2/32", Action::Block, 9.0, f.now),
            body(3, "192.0.2.3/32", Action::Block, 5.0, f.now),
        ],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(f.nets(), vec!["192.0.2.2/32", "192.0.2.3/32"]);
    assert_eq!(counters(&r).evicted_set_entries, 1);

    // sub-prefix budget
    let mut c = cfg();
    c.max_parts = 1;
    let mut f = fx_with(c);
    f.core
        .set_derived_protected(vec![net("192.0.2.77/32")], f.now)
        .await;
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.0/24", Action::Block, 5.0, f.now)],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert!(f.mock.entries().is_empty());
    assert_eq!(counters(&r).rejected_entries, 1);
}

#[tokio::test]
async fn immediate_block_checks() {
    let mut c = cfg();
    c.immediate.rate_limit = 2;
    let mut f = fx_with(c);
    f.core
        .set_derived_protected(vec![net("203.0.113.10/32")], f.now)
        .await;
    // single address: set
    let r = f.immediate("192.0.2.1", BlockScope::Address, 120).await;
    assert_eq!(r.outcome(), Outcome::Blocked, "{}", r.detail);
    assert!(f.mock.entries().contains_key(&net("192.0.2.1/32")));
    // same address again: already blocked, no rate consumption
    let r = f.immediate("192.0.2.1", BlockScope::Address, 120).await;
    assert_eq!(r.outcome(), Outcome::AlreadyBlocked);
    // Never-block (built in, derived), mapped IPv6
    for ip in [
        "10.1.2.3",
        "127.0.0.1",
        "203.0.113.10",
        "::ffff:10.1.2.3",
        "fe80::1",
    ] {
        let r = f.immediate(ip, BlockScope::Address, 60).await;
        assert_eq!(r.outcome(), Outcome::RejectedProtected, "{ip}");
    }
    assert!(!f.entries().covers(&net("203.0.113.10/32")));
    // IPv6: single address and /64 per scenario
    let r = f
        .immediate("2001:db8:5::9", BlockScope::V6Slash64, 60)
        .await;
    assert_eq!(r.outcome(), Outcome::Blocked);
    assert!(f.mock.entries().contains_key(&net("2001:db8:5::/64")));
    // Rate limit (2 per period)
    let r = f.immediate("192.0.2.2", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::RejectedLimit);
    assert_eq!(counters(&r).immediate_rejected_limit, 1);
    // possible again after the period
    f.now = f.now.after(Duration::from_secs(61));
    assert_eq!(
        f.immediate("192.0.2.2", BlockScope::Address, 60)
            .await
            .outcome(),
        Outcome::Blocked
    );
    assert_eq!(
        f.immediate("192.0.2.3", BlockScope::Address, 60)
            .await
            .outcome(),
        Outcome::Blocked
    );
    assert_eq!(
        f.immediate("192.0.2.4", BlockScope::Address, 60)
            .await
            .outcome(),
        Outcome::RejectedLimit
    );
    // ttl 0 invalid
    assert_eq!(
        f.immediate("192.0.2.9", BlockScope::Address, 0)
            .await
            .outcome(),
        Outcome::RejectedInvalid
    );
}

#[tokio::test]
async fn immediate_quantity_limit() {
    let mut c = cfg();
    c.immediate.max_active = 2;
    let mut f = fx_with(c);
    for ip in ["192.0.2.1", "192.0.2.2"] {
        assert_eq!(
            f.immediate(ip, BlockScope::Address, 600).await.outcome(),
            Outcome::Blocked
        );
    }
    let r = f.immediate("192.0.2.3", BlockScope::Address, 600).await;
    assert_eq!(r.outcome(), Outcome::RejectedLimit);
    assert_eq!(counters(&r).immediate_rejected_limit, 1);
    // extension of an existing block does not count as a new one
    let r = f.immediate("192.0.2.1", BlockScope::Address, 1200).await;
    assert_eq!(r.outcome(), Outcome::Blocked);
    assert_eq!(f.mock.entries().len(), 2);
}

#[tokio::test]
async fn immediate_ttl_is_capped_and_width_follows_limits() {
    let mut f = fx();
    f.immediate("192.0.2.1", BlockScope::Address, u32::MAX)
        .await;
    let exp = f.mock.entries()[&net("192.0.2.1/32")];
    assert!(
        exp <= unix_now_ms() + 3_600_000 + 5_000,
        "ttl must be capped to 3600s"
    );
    // /64 only if the configured width permits it
    let mut c = cfg();
    c.decision_limits.prefix = PrefixLimits::new(32, 128, 28, 100).unwrap();
    let mut f = fx_with(c);
    let r = f.immediate("2001:db8::1", BlockScope::V6Slash64, 60).await;
    assert_eq!(r.outcome(), Outcome::RejectedTooWide);
    let r = f.immediate("2001:db8::1", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::Blocked);
}

#[tokio::test]
async fn backend_failure_is_reported() {
    let mut f = fx();
    f.mock.set_failing(true);
    let r = f.immediate("192.0.2.1", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::Error);
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.1/32", Action::Block, 5.0, f.now)],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(counters(&r).sync_errors, 1);
    // after recovery the next cycle catches up the reconciliation
    f.mock.set_failing(false);
    f.core.tick(f.now).await;
    assert_eq!(f.nets(), vec!["192.0.2.1/32"]);
}

#[tokio::test]
async fn allow_override_removes_local_immediate_block() {
    let mut f = fx();
    f.send_snapshot(&snapshot(1, vec![], f.now)).await;
    f.immediate("192.0.2.1", BlockScope::Address, 600).await;
    assert!(f.mock.entries().contains_key(&net("192.0.2.1/32")));
    let d = BlocklistDelta {
        zone_id: ZONE.into(),
        from_version: 1,
        to_version: 2,
        valid_until_ms: f.now.wall_ms + 60_000,
        master_time_ms: f.now.wall_ms,
        ops: vec![DeltaOp {
            op: Some(delta_op::Op::Upsert(body(
                7,
                "192.0.2.0/28",
                Action::Allow,
                1.0,
                f.now,
            ))),
        }],
        allowlist: Vec::new(),
    };
    let r = f.send_delta(&d).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert!(
        f.mock.entries().is_empty(),
        "allow override must remove the local block"
    );
    // and new immediate blocks for this address are rejected
    let r = f.immediate("192.0.2.3", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::RejectedProtected);
}

#[tokio::test]
async fn local_dry_run_sets_nothing_but_counts() {
    let mut c = cfg();
    c.local_dry_run = true;
    let mut f = fx_with(c);
    let s = snapshot(
        1,
        vec![
            body(1, "192.0.2.1/32", Action::Block, 5.0, f.now),
            body(2, "192.0.2.2/32", Action::Block, 5.0, f.now),
        ],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(r.outcome(), Outcome::Applied);
    assert!(f.mock.entries().is_empty());
    assert_eq!(counters(&r).would_block_current, 2);
    assert_eq!(counters(&r).would_block_total, 2);
    // repeated reconciliation does not count twice
    f.core.tick(f.now).await;
    let r = f.immediate("192.0.2.50", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::WouldBlock);
    assert_eq!(counters(&r).would_block_total, 3);
    assert!(f.mock.entries().is_empty());
    // rejections are counted as "would reject"
    let r = f.immediate("10.0.0.1", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::RejectedProtected);
    assert_eq!(counters(&r).would_reject_total, 1);
    // status names the source
    let r = f.core.handle(Request::status(), f.now).await;
    let st = r.status.unwrap();
    assert!(st.dry_run_active);
    assert_eq!(st.dry_run_sources, vec![DryRunSourceKind::Local as i32]);
    assert_eq!(st.list_state(), ListState::Valid);
    assert_eq!(st.backend, "mock");
}

#[tokio::test]
async fn master_dry_run_keeps_existing_removes_and_leaving_reconciles() {
    let mut f = fx();
    f.send_snapshot(&snapshot(
        1,
        vec![
            body(1, "192.0.2.1/32", Action::Block, 5.0, f.now),
            body(2, "192.0.2.2/32", Action::Block, 5.0, f.now),
        ],
        f.now,
    ))
    .await;
    assert_eq!(f.mock.entries().len(), 2);
    // entry into the dry run via a signed control message
    let r = f.send_control(&control(1, true, f.now)).await;
    assert_eq!(r.outcome(), Outcome::Applied);
    let st = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap();
    assert_eq!(
        st.dry_run_sources,
        vec![DryRunSourceKind::MasterGlobal as i32]
    );
    assert_eq!(f.mock.entries().len(), 2, "existing blocks stay");
    // delta: new block (not set) + removal (takes effect)
    let d = BlocklistDelta {
        zone_id: ZONE.into(),
        from_version: 1,
        to_version: 2,
        valid_until_ms: f.now.wall_ms + 60_000,
        master_time_ms: f.now.wall_ms,
        ops: vec![
            DeltaOp {
                op: Some(delta_op::Op::Upsert(body(
                    3,
                    "192.0.2.3/32",
                    Action::Block,
                    5.0,
                    f.now,
                ))),
            },
            DeltaOp {
                op: Some(delta_op::Op::Remove(Remove {
                    decision_id: vec![1; 16],
                })),
            },
        ],
        allowlist: Vec::new(),
    };
    let r = f.send_delta(&d).await;
    assert_eq!(f.nets(), vec!["192.0.2.2/32"]);
    assert_eq!(counters(&r).would_block_current, 1);
    assert_eq!(counters(&r).would_block_total, 1);
    // Leaving: initial reconciliation
    f.send_control(&control(2, false, f.now)).await;
    assert_eq!(f.nets(), vec!["192.0.2.2/32", "192.0.2.3/32"]);
    let st = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap();
    assert!(!st.dry_run_active);
    // unsigned/rollback control message is ignored
    let r = f.send_control(&control(1, true, f.now)).await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
    assert_eq!(f.mock.entries().len(), 2);
}

#[tokio::test]
async fn dry_run_max_duration_ends_dry_run_without_extension() {
    let mut c = cfg();
    c.local_dry_run = true;
    c.dry_run_max = Some(Duration::from_secs(10));
    let mut f = fx_with(c);
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.1/32", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    assert!(f.mock.entries().is_empty());
    f.core.tick(f.now.after(Duration::from_secs(5))).await;
    assert!(f.mock.entries().is_empty());
    f.core.tick(f.now.after(Duration::from_secs(11))).await;
    assert_eq!(f.nets(), vec!["192.0.2.1/32"]);
    let st = f.core.status(f.now.after(Duration::from_secs(11)));
    assert!(st.dry_run_max_duration_reached);
    assert!(!st.dry_run_active);
    // remains ended (no extension)
    f.core.tick(f.now.after(Duration::from_secs(20))).await;
    assert_eq!(f.mock.entries().len(), 1);
}

#[tokio::test]
async fn master_allowlist_removal_still_applies_in_dry_run() {
    let mut f = fx();
    f.send_snapshot(&snapshot(
        1,
        vec![
            body(1, "192.0.2.1/32", Action::Block, 5.0, f.now),
            body(2, "192.0.2.2/32", Action::Block, 5.0, f.now),
        ],
        f.now,
    ))
    .await;
    assert_eq!(f.mock.entries().len(), 2);
    let r = f.send_control(&control(1, true, f.now)).await;
    assert_eq!(r.outcome(), Outcome::Applied);
    // new master allowlist in dry run: the affected block is removed nevertheless.
    let s = BlocklistSnapshot {
        allowlist: vec![net_to_ip_prefix(&net("192.0.2.2/32"))],
        ..snapshot(
            1,
            vec![
                body(1, "192.0.2.1/32", Action::Block, 5.0, f.now),
                body(2, "192.0.2.2/32", Action::Block, 5.0, f.now),
            ],
            f.now,
        )
    };
    f.send_snapshot(&s).await;
    assert_eq!(f.nets(), vec!["192.0.2.1/32"]);
}

#[tokio::test]
async fn leaving_dry_run_without_valid_list_enforces_last_valid_state() {
    let mut f = fx();
    f.send_snapshot(&snapshot(
        1,
        vec![body(1, "192.0.2.1/32", Action::Block, 5.0, f.now)],
        f.now,
    ))
    .await;
    f.send_control(&control(1, true, f.now)).await;
    // snapshot expires (valid_until = +60s); in dry run the existing block stays until its
    // own expiry (+300s), it is not extended and nothing new is set
    let later = f.now.after(Duration::from_secs(120));
    f.now = later;
    f.core.tick(later).await;
    assert_eq!(f.nets(), vec!["192.0.2.1/32"]);
    // dry run is ended, but no valid snapshot is available
    f.send_control(&control(2, false, later)).await;
    assert_eq!(f.nets(), vec!["192.0.2.1/32"]);
    let st = f.core.status(later);
    assert!(st.fallback_active);
    assert_eq!(st.list_state(), ListState::Expired);
    // new valid snapshot replaces the fallback
    f.send_snapshot(&snapshot(
        2,
        vec![body(5, "192.0.2.5/32", Action::Block, 5.0, later)],
        later,
    ))
    .await;
    assert_eq!(f.nets(), vec!["192.0.2.5/32"]);
    assert!(!f.core.status(later).fallback_active);
}

#[tokio::test]
async fn expired_list_keeps_blocks_until_their_own_expiry() {
    let mut f = fx();
    f.send_snapshot(&snapshot(
        1,
        vec![body(1, "192.0.2.1/32", Action::Block, 5.0, f.now)],
        f.now,
    ))
    .await;
    assert_eq!(f.mock.entries().len(), 1);
    // valid_until (+60s) has passed: the block stays, its own expiry is +300s
    let later = f.now.after(Duration::from_secs(120));
    f.core.tick(later).await;
    assert_eq!(f.nets(), vec!["192.0.2.1/32"]);
    let st = f.core.status(later);
    assert!(st.fallback_active);
    assert_eq!(st.list_state(), ListState::Expired);
    // at its own expiry it is removed
    f.core.tick(f.now.after(Duration::from_secs(301))).await;
    assert!(f.mock.entries().is_empty());
}

#[tokio::test]
async fn ipc_end_to_end_with_core() {
    let dir = crate::testutil::TempDir::new();
    let (uid, gid) = {
        let (a, _b) = tokio::net::UnixStream::pair().unwrap();
        let c = a.peer_cred().unwrap();
        (c.uid(), c.gid())
    };
    let sc = ServerConfig {
        socket_path: dir.path().join("run").join("e.sock"),
        peer: ipc::PeerPolicy {
            uid,
            gid: Some(gid),
        },
        max_frame_bytes: 1 << 20,
        io_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(5),
        max_connections: 4,
    };
    let path = sc.socket_path.clone();
    let key = HybridKeyPair::generate().unwrap();
    let mock = MockEnforcer::new();
    let mut core = EnforcerCore::new(mock.clone(), cfg(), key.public_key().clone());
    arm(&mut core, &key, Now::current());
    let server = ipc::Server::bind(sc).unwrap();
    core.set_peer_counter(server.rejected_peers());
    let handler = Arc::new(CoreHandler {
        core: tokio::sync::Mutex::new(core),
    });
    let task = tokio::spawn(server.run(handler));
    let now = Now::current();
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.10/32", Action::Block, 5.0, now)],
        now,
    );
    let signed = sign_snapshot(&key, &s).unwrap();
    let r = ipc::request(
        &path,
        &Request::forward(ForwardKind::Snapshot, signed),
        1 << 20,
        Duration::from_secs(10),
    )
    .await
    .unwrap();
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert_eq!(r.counters.as_ref().unwrap().set_entries, 1);
    assert!(mock.entries().contains_key(&net("192.0.2.10/32")));
    let r = ipc::request(&path, &Request::status(), 1 << 20, Duration::from_secs(5))
        .await
        .unwrap();
    assert_eq!(r.status.unwrap().list_version, 1);
    task.abort();
}

// ---------------------------------------------------------------------
// rollback protection across restarts
// ---------------------------------------------------------------------

#[tokio::test]
async fn rollback_protection_survives_restart() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let new_core = || {
        let mut core = EnforcerCore::new(MockEnforcer::new(), cfg(), key.public_key().clone());
        core.set_state_file(state.clone()).unwrap();
        core
    };

    let mut core = new_core();
    assert_eq!(core.persisted_version(), 0);
    for v in [3, 5] {
        let s = sign_snapshot(&key, &snapshot(v, vec![], now)).unwrap();
        let r = core
            .handle(Request::forward(ForwardKind::Snapshot, s), now)
            .await;
        assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    }
    assert_eq!(core.persisted_version(), 5);
    let mode = std::fs::metadata(&state).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    drop(core);

    // restart: the receiver is empty, version 5 remains the lower bound.
    let mut core = new_core();
    assert_eq!(core.persisted_version(), 5);
    let old = sign_snapshot(&key, &snapshot(4, vec![], now)).unwrap();
    let r = core
        .handle(Request::forward(ForwardKind::Snapshot, old), now)
        .await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
    let old_delta = BlocklistDelta {
        zone_id: ZONE.into(),
        from_version: 1,
        to_version: 2,
        valid_until_ms: now.wall_ms + 60_000,
        master_time_ms: now.wall_ms,
        ops: vec![],
        allowlist: Vec::new(),
    };
    let r = core
        .handle(
            Request::forward(ForwardKind::Delta, sign_delta(&key, &old_delta).unwrap()),
            now,
        )
        .await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid);
    // a delta from version 5 needs a snapshot after the restart.
    let delta = BlocklistDelta {
        from_version: 5,
        to_version: 6,
        ..old_delta
    };
    let r = core
        .handle(
            Request::forward(ForwardKind::Delta, sign_delta(&key, &delta).unwrap()),
            now,
        )
        .await;
    assert_eq!(r.outcome(), Outcome::NeedSnapshot);
    // same and newer versions are accepted.
    for v in [5, 7] {
        let s = sign_snapshot(&key, &snapshot(v, vec![], now)).unwrap();
        let r = core
            .handle(Request::forward(ForwardKind::Snapshot, s), now)
            .await;
        assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    }
    assert_eq!(core.persisted_version(), 7);
}

#[tokio::test]
async fn state_file_for_other_zone_is_ignored_and_corrupt_one_fails() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let mut core = EnforcerCore::new(MockEnforcer::new(), cfg(), key.public_key().clone());
    std::fs::write(&state, "zone=other\nversion=9\n").unwrap();
    core.set_state_file(state.clone()).unwrap();
    assert_eq!(core.persisted_version(), 0);
    std::fs::write(&state, "garbage").unwrap();
    assert!(core.set_state_file(state).is_err());
}

/// Core on `state` after a restart: same master key, no control frame yet.
fn restarted(key: &HybridKeyPair, state: &std::path::Path) -> EnforcerCore<MockEnforcer> {
    let mut core = EnforcerCore::new(MockEnforcer::new(), cfg(), key.public_key().clone());
    core.set_state_file(state.to_path_buf()).unwrap();
    core
}

async fn send_control_frame(
    core: &mut EnforcerCore<MockEnforcer>,
    key: &HybridKeyPair,
    now: Now,
) -> Response {
    let signed = sign_control(key, &control(0, false, now)).unwrap();
    core.handle(Request::forward(ForwardKind::Control, signed), now)
        .await
}

/// Writes an entries file of the current format: `(net, expires_ms)` pairs.
fn write_entries_file(
    dir: &std::path::Path,
    master_dry_run: Option<bool>,
    stored_at_ms: i64,
    entries: &[(&str, i64)],
) {
    let entries: Vec<serde_json::Value> = entries
        .iter()
        .map(|(n, e)| serde_json::json!({"net": n, "expires_ms": e, "score": 5.0}))
        .collect();
    let text = serde_json::json!({
        "zone": ZONE,
        "stored_at_ms": stored_at_ms,
        "master_dry_run": master_dry_run,
        "entries": entries,
    });
    std::fs::write(dir.join(ENTRIES_FILE), text.to_string()).unwrap();
}

/// Core on `state` after a restart with the given configuration; no control frame yet.
fn restarted_with(
    key: &HybridKeyPair,
    state: &std::path::Path,
    c: CoreConfig,
) -> EnforcerCore<MockEnforcer> {
    let mut core = EnforcerCore::new(MockEnforcer::new(), c, key.public_key().clone());
    core.set_state_file(state.to_path_buf()).unwrap();
    core
}

fn backend_nets(core: &EnforcerCore<MockEnforcer>) -> Vec<String> {
    core.backend()
        .entries()
        .keys()
        .map(ToString::to_string)
        .collect()
}

#[tokio::test]
async fn restart_restores_blocks_without_control_when_master_was_not_dry() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let mut before = restarted(&key, &state);
    assert!(send_control_frame(&mut before, &key, now).await.outcome() == Outcome::Applied);
    let s = sign_snapshot(
        &key,
        &snapshot(
            1,
            vec![body(1, "192.0.2.10/32", Action::Block, 5.0, now)],
            now,
        ),
    )
    .unwrap();
    let r = before
        .handle(Request::forward(ForwardKind::Snapshot, s), now)
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    drop(before);

    // restart: no control frame yet, but the master was not in dry run: the block is set.
    let mut after = restarted(&key, &state);
    after.tick(now).await;
    assert_eq!(backend_nets(&after), vec!["192.0.2.10/32"]);
    assert!(after.status(now).fallback_active);
    // control arrives: nothing changes.
    assert!(send_control_frame(&mut after, &key, now).await.outcome() == Outcome::Applied);
    assert_eq!(backend_nets(&after), vec!["192.0.2.10/32"]);
}

#[tokio::test]
async fn reboot_with_master_dry_run_persisted_sets_nothing_without_control() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(true),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let mut core = restarted(&key, &state);
    core.tick(now).await;
    assert!(core.backend().entries().is_empty());
    // the control frame then decides as usual: dry run off, so the restored block is enforced
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
}

#[tokio::test]
async fn reboot_with_local_dry_run_sets_nothing_without_control() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let local = CoreConfig {
        local_dry_run: true,
        ..cfg()
    };
    let mut core = restarted_with(&key, &state, local);
    core.tick(now).await;
    assert!(core.backend().entries().is_empty());
}

#[tokio::test]
async fn reboot_with_older_file_format_keeps_the_fail_safe() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    // no master_dry_run and no stored_at_ms: the format before ADR-0025
    let text = serde_json::json!({
        "zone": ZONE,
        "valid_until_ms": now.wall_ms + 60_000,
        "entries": [{"net": "192.0.2.10/32", "expires_ms": now.wall_ms + 600_000, "score": 5.0}],
    });
    std::fs::write(dir.path().join(ENTRIES_FILE), text.to_string()).unwrap();
    let mut core = restarted(&key, &state);
    core.tick(now).await;
    assert!(core.backend().entries().is_empty());
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
}

#[tokio::test]
async fn lifted_block_disappears_when_a_new_valid_list_arrives() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
    // the master has lifted the block in the meantime: a new valid list without it
    let s = sign_snapshot(&key, &snapshot(1, vec![], now)).unwrap();
    let r = core
        .handle(Request::forward(ForwardKind::Snapshot, s), now)
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert!(core.backend().entries().is_empty());
    assert!(!core.status(now).fallback_active);
}

#[tokio::test]
async fn restored_boot_keeps_new_immediate_blocks_in_fail_safe_dry_run() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let mut core = restarted(&key, &state);
    core.tick(now).await;
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
    let req = ImmediateBlock {
        ip: vec![192, 0, 2, 50],
        scope: BlockScope::Address as i32,
        scenario: "ssh-bruteforce".into(),
        ttl_secs: 60,
    };
    let r = core.handle(Request::immediate(req), now).await;
    assert_eq!(r.outcome(), Outcome::WouldBlock, "{}", r.detail);
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
}

#[tokio::test]
async fn master_dry_run_change_is_persisted_at_once() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let path = dir.path().join(ENTRIES_FILE);
    let mut core = restarted(&key, &state);
    // the master switches dry run on: the flag is written with the control frame
    let signed = sign_control(&key, &control(1, true, now)).unwrap();
    let r = core
        .handle(Request::forward(ForwardKind::Control, signed), now)
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"master_dry_run\":true"), "{text}");
    assert!(text.contains("192.0.2.10/32"), "{text}");
}

#[tokio::test]
async fn clock_behind_the_last_write_holds_restored_blocks() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    // written with a clock one hour ahead of the (wrong) clock after boot
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms + 3_600_000,
        &[("192.0.2.10/32", now.wall_ms + 7_200_000)],
    );
    let path = dir.path().join(ENTRIES_FILE);
    let before = std::fs::read_to_string(&path).unwrap();
    let mut core = restarted(&key, &state);
    core.tick(now).await;
    assert!(core.backend().entries().is_empty());
    // a tick does not delete the entries from the file
    assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
    // once the clock has caught up they are set again, until their own expiry
    core.tick(now.after(Duration::from_secs(3_600 + 1))).await;
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
}

#[tokio::test]
async fn expired_entry_stays_in_the_file_after_a_tick_that_writes_a_change() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms - 1)],
    );
    let path = dir.path().join(ENTRIES_FILE);
    let mut core = restarted(&key, &state);
    // a master dry run is switched on: the file is written, the expired-looking entry stays
    let signed = sign_control(&key, &control(1, true, now)).unwrap();
    core.handle(Request::forward(ForwardKind::Control, signed), now)
        .await;
    core.tick(now.after(Duration::from_secs(1))).await;
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("192.0.2.10/32"), "{text}");
    assert!(text.contains("\"master_dry_run\":true"), "{text}");
    assert!(core.backend().entries().is_empty());
}

#[tokio::test]
async fn restored_blocks_end_at_their_own_expiry_not_at_valid_until() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    // no list is in force any more, but the block itself lasts ten minutes.
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    core.tick(now.after(Duration::from_secs(30))).await;
    assert!(core.backend().entries().contains_key(&net("192.0.2.10/32")));
    core.tick(now.after(Duration::from_secs(601))).await;
    assert!(core.backend().entries().is_empty());
}

#[tokio::test]
async fn expired_persisted_entries_are_not_restored() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms - 1)],
    );
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    assert!(core.backend().entries().is_empty());
    assert!(!core.status(now).fallback_active);
}

#[tokio::test]
async fn persisted_list_is_written_at_most_once_per_interval() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let path = dir.path().join(ENTRIES_FILE);
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);

    // the first list after a start is written at once.
    let first = snapshot(
        1,
        vec![body(1, "192.0.2.10/32", Action::Block, 5.0, now)],
        now,
    );
    let r = core
        .handle(
            Request::forward(ForwardKind::Snapshot, sign_snapshot(&key, &first).unwrap()),
            now,
        )
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("192.0.2.10/32"), "{text}");

    // a second list inside the interval stays in memory: the file keeps the first one.
    let second = BlocklistSnapshot {
        valid_until_ms: now.wall_ms + 120_000,
        ..snapshot(
            2,
            vec![body(2, "192.0.2.20/32", Action::Block, 5.0, now)],
            now,
        )
    };
    let r = core
        .handle(
            Request::forward(ForwardKind::Snapshot, sign_snapshot(&key, &second).unwrap()),
            now,
        )
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("192.0.2.10") && !text.contains("192.0.2.20"),
        "{text}"
    );

    // the periodic tick writes it once the interval has passed, without any new list.
    core.tick(now.after(Duration::from_secs(61))).await;
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(
        text.contains("192.0.2.20") && !text.contains("192.0.2.10"),
        "{text}"
    );
}

#[tokio::test]
async fn restart_keeps_kernel_block_during_fail_safe_dry_run() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let until = now.wall_ms + 60_000;
    write_entries_file(dir.path(), None, now.wall_ms, &[("192.0.2.10/32", until)]);
    let mock = MockEnforcer::new();
    mock.preload(net("192.0.2.10/32"), until);
    let mut core = EnforcerCore::new(mock.clone(), cfg(), key.public_key().clone());
    core.set_state_file(state).unwrap();
    // no control frame: the fail-safe dry run must not remove the entry the kernel holds.
    core.tick(now).await;
    assert!(mock.entries().contains_key(&net("192.0.2.10/32")));
}

#[tokio::test]
async fn corrupt_or_foreign_entries_file_starts_empty() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let until = now.wall_ms + 60_000;
    let path = dir.path().join(ENTRIES_FILE);
    for text in [
        "garbage".to_owned(),
        format!(
            r#"{{"zone":"{ZONE}","valid_until_ms":{until},"entries":[{{"net":"999.0.0.0/8","expires_ms":{until},"score":1.0}}]}}"#
        ),
    ] {
        std::fs::write(&path, text).unwrap();
        let mut core = restarted(&key, &state);
        assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
        assert!(core.backend().entries().is_empty());
    }
    let foreign = format!(
        r#"{{"zone":"other-zone","stored_at_ms":0,"master_dry_run":false,"entries":[{{"net":"192.0.2.10/32","expires_ms":{until},"score":1.0}}]}}"#
    );
    std::fs::write(&path, foreign).unwrap();
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    assert!(core.backend().entries().is_empty());
}

#[tokio::test]
async fn new_protected_address_removes_restored_entry() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let until = now.wall_ms + 60_000;
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", until), ("192.0.2.11/32", until)],
    );
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    assert_eq!(core.backend().entries().len(), 2);
    let r = core
        .handle(
            Request::extra_protected(ExtraProtected {
                addrs: vec![extra_host("192.0.2.10")],
            }),
            now,
        )
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let nets: Vec<String> = core
        .backend()
        .entries()
        .keys()
        .map(ToString::to_string)
        .collect();
    assert_eq!(nets, vec!["192.0.2.11/32"]);
}

#[tokio::test]
async fn new_valid_list_replaces_persisted_state() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        None,
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 300_000)],
    );
    let mut core = restarted(&key, &state);
    assert!(send_control_frame(&mut core, &key, now).await.outcome() == Outcome::Applied);
    let s = sign_snapshot(
        &key,
        &snapshot(
            1,
            vec![body(2, "192.0.2.20/32", Action::Block, 5.0, now)],
            now,
        ),
    )
    .unwrap();
    let r = core
        .handle(Request::forward(ForwardKind::Snapshot, s), now)
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert!(!core.status(now).fallback_active);
    let text = std::fs::read_to_string(dir.path().join(ENTRIES_FILE)).unwrap();
    assert!(
        text.contains("192.0.2.20/32") && !text.contains("192.0.2.10"),
        "{text}"
    );
    drop(core);

    let mut after = restarted(&key, &state);
    assert!(send_control_frame(&mut after, &key, now).await.outcome() == Outcome::Applied);
    let nets: Vec<String> = after
        .backend()
        .entries()
        .keys()
        .map(ToString::to_string)
        .collect();
    assert_eq!(nets, vec!["192.0.2.20/32"]);
}

#[tokio::test]
async fn snapshot_without_control_frame_writes_nothing_until_control_arrives() {
    let mut f = fx_awaiting_control_with(cfg());
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.10/32", Action::Block, 5.0, f.now)],
        f.now,
    );
    let r = f.send_snapshot(&s).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert!(f.mock.entries().is_empty(), "fail-safe: no blocks yet");
    let st = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap();
    assert!(st.dry_run_active);
    assert_eq!(
        st.dry_run_sources,
        vec![DryRunSourceKind::AwaitingControl as i32]
    );
    // control without dry run: now it is set.
    let r = f.send_control(&control(1, false, f.now)).await;
    assert_eq!(r.outcome(), Outcome::Applied);
    assert_eq!(f.nets(), vec!["192.0.2.10/32"]);
}

#[tokio::test]
async fn control_with_master_dry_run_keeps_the_enforcer_silent() {
    let mut f = fx_awaiting_control_with(cfg());
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.10/32", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    f.send_control(&control(1, true, f.now)).await;
    assert!(f.mock.entries().is_empty());
}

fn extra_host(ip: &str) -> ProtectedAddr {
    ProtectedAddr::host(ip.parse().unwrap())
}

async fn set_extra(f: &mut Fx, addrs: Vec<ProtectedAddr>) -> Response {
    f.core
        .handle(Request::extra_protected(ExtraProtected { addrs }), f.now)
        .await
}

#[tokio::test]
async fn extra_protected_addresses_are_cut_out_of_blocks() {
    let mut f = fx();
    let r = set_extra(&mut f, vec![extra_host("198.51.100.9")]).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let s = snapshot(
        1,
        vec![body(1, "198.51.100.0/24", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    let idx = f.entries();
    assert!(
        !idx.covers(&net("198.51.100.9/32")),
        "master address must not be blocked"
    );
    assert!(idx.covers(&net("198.51.100.8/32")));
    // immediate block of the reported master address is rejected.
    let r = f.immediate("198.51.100.9", BlockScope::Address, 120).await;
    assert_eq!(r.outcome(), Outcome::RejectedProtected, "{}", r.detail);
}

#[tokio::test]
async fn extra_protected_rejects_oversized_and_non_host_sets() {
    let mut f = fx();
    let r = set_extra(&mut f, vec![extra_host("203.0.113.1")]).await;
    assert_eq!(r.outcome(), Outcome::Applied);
    // too many entries.
    let many: Vec<ProtectedAddr> = (0..=MAX_EXTRA_PROTECTED as u32)
        .map(|i| extra_host(&format!("198.51.100.{}", i % 256)))
        .collect();
    assert!(many.len() > MAX_EXTRA_PROTECTED);
    let r = set_extra(&mut f, many).await;
    assert_eq!(r.outcome(), Outcome::RejectedLimit, "{}", r.detail);
    // no host prefix (/24 instead of /32) and wrong length.
    let wide = ProtectedAddr {
        ip: vec![198, 51, 100, 0],
        prefix_len: 24,
    };
    let r = set_extra(&mut f, vec![wide]).await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid, "{}", r.detail);
    let short = ProtectedAddr {
        ip: vec![198, 51, 100],
        prefix_len: 32,
    };
    let r = set_extra(&mut f, vec![short]).await;
    assert_eq!(r.outcome(), Outcome::RejectedInvalid, "{}", r.detail);
    // rejected messages leave the previous set unchanged.
    let s = snapshot(
        1,
        vec![body(1, "203.0.113.0/24", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    assert!(!f.entries().covers(&net("203.0.113.1/32")));
}

#[tokio::test]
async fn new_extra_set_replaces_old_and_keeps_derived_protection() {
    let mut f = fx();
    f.core
        .set_derived_protected(vec![net("192.0.2.7/32")], f.now)
        .await;
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.0/24", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    // first set: 198.51.100.9 is protected.
    set_extra(&mut f, vec![extra_host("198.51.100.9")]).await;
    let s2 = snapshot(
        1,
        vec![
            body(1, "192.0.2.0/24", Action::Block, 5.0, f.now),
            body(2, "198.51.100.0/24", Action::Block, 5.0, f.now),
        ],
        f.now,
    );
    f.send_snapshot(&s2).await;
    assert!(!f.entries().covers(&net("198.51.100.9/32")));
    assert!(!f.entries().covers(&net("192.0.2.7/32")));
    // new set replaces the old one: 198.51.100.9 can be blocked again,
    // 203.0.113.4 protected; the derived own address remains protected.
    let r = set_extra(&mut f, vec![extra_host("203.0.113.4")]).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let idx = f.entries();
    assert!(
        idx.covers(&net("198.51.100.9/32")),
        "old extra set must be released"
    );
    assert!(!idx.covers(&net("203.0.113.4/32")));
    assert!(
        !idx.covers(&net("192.0.2.7/32")),
        "derived protection must stay"
    );
}

#[tokio::test]
async fn extra_protected_set_is_shown_in_status() {
    let mut f = fx();
    let r = set_extra(
        &mut f,
        vec![extra_host("198.51.100.9"), extra_host("2001:db8::9")],
    )
    .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let mut shown = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap()
        .extra_protected;
    shown.sort();
    assert_eq!(shown, vec!["198.51.100.9", "2001:db8::9"]);
    // a changed set replaces the shown set
    set_extra(&mut f, vec![extra_host("203.0.113.4")]).await;
    let shown = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap()
        .extra_protected;
    assert_eq!(shown, vec!["203.0.113.4"]);
}

#[test]
fn extra_change_lists_added_and_removed_addresses() {
    let old = vec![net("198.51.100.9/32"), net("203.0.113.1/32")];
    let new = vec![net("203.0.113.1/32"), net("203.0.113.4/32")];
    let (added, removed) = extra_change(&old, &new);
    assert_eq!(added, vec!["203.0.113.4".parse::<IpAddr>().unwrap()]);
    assert_eq!(removed, vec!["198.51.100.9".parse::<IpAddr>().unwrap()]);
    let (added, removed) = extra_change(&old, &old);
    assert!(added.is_empty() && removed.is_empty());
}

#[tokio::test]
async fn sixty_four_extra_addresses_do_not_drop_a_wide_block_under_default_limits() {
    // Default limits of the enforcer (enforce/config.rs), not the small test fixture.
    let limits = crate::enforce::config::LimitsSection::default();
    let mut c = cfg();
    c.max_parts = limits.max_parts;
    c.max_wide_blocks = limits.max_wide_blocks;
    let mut f = fx_with(c);
    // 64 master addresses inside admin_wide 203.0.0.0/16 whose first six host bits differ:
    // this is the largest number of sub-prefixes that 64 addresses can carve out of a /16.
    let addrs: Vec<String> = (0..64u32)
        .map(|i| format!("203.0.{}.{}", i * 4 + 1, (i * 37) % 256))
        .collect();
    let r = set_extra(&mut f, addrs.iter().map(|a| extra_host(a)).collect()).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let mut wide = body(1, "203.0.0.0/16", Action::Block, 5.0, f.now);
    wide.override_class = OverrideClass::AdminWide as i32;
    wide.source = DecisionSource::Manual as i32;
    wide.audit_id = "audit-1".into();
    let r = f.send_snapshot(&snapshot(1, vec![wide], f.now)).await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    assert_eq!(
        counters(&r).rejected_entries,
        0,
        "the wide block must not be dropped"
    );
    let idx = f.entries();
    for a in &addrs {
        assert!(!idx.covers(&net(&format!("{a}/32"))), "{a} must stay open");
    }
    assert!(idx.covers(&net("203.0.200.200/32")));
    assert_eq!(
        f.nets().len(),
        640,
        "parts of the /16 without the 64 addresses"
    );
}

async fn recent_kinds(f: &mut Fx) -> Vec<CaseKind> {
    let st = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap();
    st.recent_cases
        .iter()
        .map(|c| CaseKind::try_from(c.kind).unwrap())
        .collect()
}

#[tokio::test]
async fn cases_are_recorded_once_and_reported_with_the_status() {
    // Budget rejection of a wide entry (max_parts = 1, one protected address inside).
    let mut c = cfg();
    c.max_parts = 1;
    let mut f = fx_with(c);
    f.core
        .set_derived_protected(vec![net("192.0.2.77/32")], f.now)
        .await;
    let s = snapshot(
        1,
        vec![body(1, "192.0.2.0/24", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    // Repeated reconciliations do not record the same case again.
    f.core.tick(f.now).await;
    f.core.tick(f.now).await;
    assert_eq!(recent_kinds(&mut f).await, vec![CaseKind::RejectedBudget]);
    let st = f
        .core
        .handle(Request::status(), f.now)
        .await
        .status
        .unwrap();
    let case = &st.recent_cases[0];
    assert_eq!(case.prefix_len, 24);
    assert_eq!(case.decision_id, vec![1u8; 16]);

    // A cut entry: the protected address 192.0.2.77 is carved out of the block.
    let mut f = fx();
    f.core
        .set_derived_protected(vec![net("192.0.2.77/32")], f.now)
        .await;
    let s = snapshot(
        1,
        vec![body(2, "192.0.2.64/26", Action::Block, 5.0, f.now)],
        f.now,
    );
    f.send_snapshot(&s).await;
    assert!(!f.nets().contains(&"192.0.2.64/26".to_string()));
    assert_eq!(recent_kinds(&mut f).await, vec![CaseKind::Cut]);
}

#[tokio::test]
async fn immediate_rejections_and_dry_run_cases_are_bounded_to_twenty() {
    let mut f = fx();
    f.core
        .set_derived_protected(vec![net("203.0.113.10/32")], f.now)
        .await;
    for _ in 0..25 {
        let r = f.immediate("203.0.113.10", BlockScope::Address, 60).await;
        assert_eq!(r.outcome(), Outcome::RejectedProtected);
    }
    let kinds = recent_kinds(&mut f).await;
    assert_eq!(kinds.len(), crate::enforce::cases::CASE_CAPACITY);
    assert!(kinds
        .iter()
        .all(|k| *k == CaseKind::ImmediateRejectedProtected));
}

#[tokio::test]
async fn dry_run_immediate_block_is_recorded_as_would_block() {
    let mut c = cfg();
    c.local_dry_run = true;
    let mut f = fx_with(c);
    // The dry-run state takes effect at the next reconciliation.
    f.core.tick(f.now).await;
    let r = f.immediate("192.0.2.50", BlockScope::Address, 60).await;
    assert_eq!(r.outcome(), Outcome::WouldBlock);
    assert_eq!(recent_kinds(&mut f).await, vec![CaseKind::WouldBlock]);
}

#[tokio::test]
async fn clock_behind_the_last_write_removes_protected_entries_and_adds_nothing() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms - 1_000,
        &[
            ("192.0.2.10/32", now.wall_ms + 600_000),
            ("192.0.2.20/32", now.wall_ms + 600_000),
        ],
    );
    let mut core = restarted(&key, &state);
    core.tick(now).await;
    assert_eq!(backend_nets(&core).len(), 2);
    core.set_derived_protected(vec![net("192.0.2.10/32")], now)
        .await;
    // The clock is behind the last write: the entries are held, but the protected one leaves.
    let behind = Now {
        wall_ms: now.wall_ms - 60_000,
        ..now
    };
    core.tick(behind).await;
    assert_eq!(backend_nets(&core), vec!["192.0.2.20/32"]);
}

#[tokio::test]
async fn master_dry_run_change_is_written_while_the_clock_is_behind() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    let stored_at = now.wall_ms + 3_600_000;
    write_entries_file(
        dir.path(),
        Some(false),
        stored_at,
        &[("192.0.2.10/32", now.wall_ms + 7_200_000)],
    );
    let path = dir.path().join(ENTRIES_FILE);
    let mut core = restarted(&key, &state);
    // The master switches dry run on while the clock is behind the last write.
    let signed = sign_control(&key, &control(1, true, now)).unwrap();
    let r = core
        .handle(Request::forward(ForwardKind::Control, signed), now)
        .await;
    assert_eq!(r.outcome(), Outcome::Applied, "{}", r.detail);
    let text = std::fs::read_to_string(&path).unwrap();
    assert!(text.contains("\"master_dry_run\":true"), "{text}");
    // The time of the last write is kept: the hold lasts until the clock has caught up.
    assert!(
        text.contains(&format!("\"stored_at_ms\":{stored_at}")),
        "{text}"
    );
}

#[tokio::test]
async fn restored_blocks_are_enforced_and_not_reported_as_dry_run() {
    use crate::testutil::TempDir;
    let dir = TempDir::new();
    let state = dir.path().join("blocklist-state");
    let key = HybridKeyPair::generate().unwrap();
    let now = Now::current();
    write_entries_file(
        dir.path(),
        Some(false),
        now.wall_ms,
        &[("192.0.2.10/32", now.wall_ms + 600_000)],
    );
    let mut core = restarted(&key, &state);
    core.tick(now).await;
    assert_eq!(backend_nets(&core), vec!["192.0.2.10/32"]);
    let st = core.status(now);
    assert!(!st.dry_run_active);
    // The source stays visible: the control frame is still awaited.
    assert!(st
        .dry_run_sources
        .contains(&(DryRunSourceKind::AwaitingControl as i32)));
}
