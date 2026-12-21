//! nftables-Backend über das `nftables`-Crate (JSON über das `nft`-Binary,
//! ohne Shell).
//!
//! Es wird ausschließlich die eigene Tabelle `inet swarmblock` angelegt und
//! verändert: Sets `blocklist_v4`/`blocklist_v6` (`flags interval, timeout`)
//! und je eine Base-Chain im `input`- und im `forward`-Hook (veröffentlichte
//! Docker-Ports laufen über `forward`) mit den Regeln
//! `ip saddr @blocklist_v4 drop` und `ip6 saddr @blocklist_v6 drop`. Gesperrt
//! wird nur eingehender Verkehr (Quelladresse).

use std::borrow::Cow;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use ipnet::IpNet;
use nftables::batch::Batch;
use nftables::expr::{Elem, Expression, NamedExpression, Payload, PayloadField, Prefix};
use nftables::schema::SetType;
use nftables::schema::{
    Chain, Element, FlushObject, NfCmd, NfListObject, NfObject, Rule, Set, SetFlag, SetTypeValue,
    Table,
};
use nftables::stmt::{Match, Operator, Statement};
use nftables::types::{NfChainPolicy, NfChainType, NfFamily, NfHook};

use super::exec::{run, run_ok, Exec, SystemExec};
use super::{diff, remaining_secs, unix_now_ms, Desired, Enforcer, Present};
use crate::error::{ClientError, Result};

/// Name der eigenen Tabelle.
pub const TABLE: &str = "swarmblock";
/// IPv4-Set.
pub const SET_V4: &str = "blocklist_v4";
/// IPv6-Set.
pub const SET_V6: &str = "blocklist_v6";
/// Chain im `input`-Hook.
pub const CHAIN_INPUT: &str = "input";
/// Chain im `forward`-Hook.
pub const CHAIN_FORWARD: &str = "forward";

/// nftables-Backend (ruft `nft` über den absoluten Pfad mit bereinigter
/// Umgebung auf).
pub struct NftBackend {
    program: String,
    exec: Arc<dyn Exec>,
}

impl NftBackend {
    /// Neues Backend mit `nft` unter dem absoluten Pfad `program`.
    #[must_use]
    pub fn new(program: String) -> Self {
        Self::with_exec(program, Arc::new(SystemExec::default()))
    }

    /// Backend mit austauschbarer Ausführung (Tests).
    #[must_use]
    pub fn with_exec(program: String, exec: Arc<dyn Exec>) -> Self {
        Self { program, exec }
    }

    /// Liest die eigene Tabelle (`None`, wenn sie nicht existiert).
    async fn snapshot(&self) -> Result<Option<Vec<NfObject<'static>>>> {
        let out = run(
            &*self.exec,
            &self.program,
            &["-j", "list", "table", "inet", TABLE],
            None,
        )
        .await?;
        if !out.success() {
            if out.stderr.contains("No such file or directory") {
                return Ok(None);
            }
            return Err(ClientError::Backend(format!(
                "nft: list table failed: {}",
                out.stderr.trim()
            )));
        }
        let n: nftables::schema::Nftables<'static> = serde_json::from_str(&out.stdout)
            .map_err(|e| ClientError::Backend(format!("nft: invalid json: {e}")))?;
        Ok(Some(n.objects.into_owned()))
    }

    async fn apply(&self, objects: Vec<NfObject<'static>>) -> Result<()> {
        if objects.is_empty() {
            return Ok(());
        }
        let json = serde_json::to_string(&nftables::schema::Nftables {
            objects: Cow::Owned(objects),
        })
        .map_err(|e| ClientError::Backend(format!("nft: cannot serialize ruleset: {e}")))?;
        run_ok(&*self.exec, &self.program, &["-j", "-f", "-"], Some(&json)).await?;
        Ok(())
    }

    /// Stellt sicher, dass die Infrastruktur vorhanden ist; liefert den Stand.
    async fn ensure(&self) -> Result<Vec<NfObject<'static>>> {
        if let Some(objs) = self.snapshot().await? {
            if infra_ok(&objs) {
                return Ok(objs);
            }
        }
        self.apply(infra_commands()).await?;
        self.snapshot()
            .await?
            .ok_or_else(|| ClientError::Backend("nft: table missing after creation".into()))
    }
}

fn set_name(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => SET_V4,
        IpNet::V6(_) => SET_V6,
    }
}

fn addr_expr(net: &IpNet) -> Expression<'static> {
    if net.prefix_len() == net.max_prefix_len() {
        Expression::String(Cow::Owned(net.addr().to_string()))
    } else {
        Expression::Named(NamedExpression::Prefix(Prefix {
            addr: Box::new(Expression::String(Cow::Owned(net.network().to_string()))),
            len: u32::from(net.prefix_len()),
        }))
    }
}

fn elem_expr(net: &IpNet, timeout: Option<u32>) -> Expression<'static> {
    match timeout {
        None => addr_expr(net),
        Some(t) => Expression::Named(NamedExpression::Elem(Elem {
            val: Box::new(addr_expr(net)),
            timeout: Some(t),
            expires: None,
            comment: None,
            counter: None,
        })),
    }
}

fn table_obj() -> Table<'static> {
    Table {
        family: NfFamily::INet,
        name: Cow::Borrowed(TABLE),
        handle: None,
    }
}

fn set_obj(name: &'static str, ty: SetType) -> Set<'static> {
    Set {
        family: NfFamily::INet,
        table: Cow::Borrowed(TABLE),
        name: Cow::Borrowed(name),
        set_type: SetTypeValue::Single(ty),
        flags: Some(HashSet::from([SetFlag::Interval, SetFlag::Timeout])),
        ..Set::default()
    }
}

fn chain_obj(name: &'static str, hook: NfHook) -> Chain<'static> {
    Chain {
        family: NfFamily::INet,
        table: Cow::Borrowed(TABLE),
        name: Cow::Borrowed(name),
        _type: Some(NfChainType::Filter),
        hook: Some(hook),
        prio: Some(0),
        policy: Some(NfChainPolicy::Accept),
        ..Chain::default()
    }
}

fn drop_rule(chain: &'static str, proto: &'static str, set: &'static str) -> Rule<'static> {
    Rule {
        family: NfFamily::INet,
        table: Cow::Borrowed(TABLE),
        chain: Cow::Borrowed(chain),
        expr: Cow::Owned(vec![
            Statement::Match(Match {
                left: Expression::Named(NamedExpression::Payload(Payload::PayloadField(
                    PayloadField {
                        protocol: Cow::Borrowed(proto),
                        field: Cow::Borrowed("saddr"),
                    },
                ))),
                right: Expression::String(Cow::Owned(format!("@{set}"))),
                op: Operator::EQ,
            }),
            Statement::Drop(None),
        ]),
        ..Rule::default()
    }
}

/// Befehle zum (Neu-)Aufbau der eigenen Infrastruktur (idempotent: `add`,
/// Chains werden vor dem Neuaufbau der Regeln geleert).
#[must_use]
pub fn infra_commands() -> Vec<NfObject<'static>> {
    let mut b = Batch::new();
    b.add(NfListObject::Table(table_obj()));
    b.add(NfListObject::Set(Box::new(set_obj(
        SET_V4,
        SetType::Ipv4Addr,
    ))));
    b.add(NfListObject::Set(Box::new(set_obj(
        SET_V6,
        SetType::Ipv6Addr,
    ))));
    for (name, hook) in [
        (CHAIN_INPUT, NfHook::Input),
        (CHAIN_FORWARD, NfHook::Forward),
    ] {
        b.add(NfListObject::Chain(chain_obj(name, hook)));
        b.add_cmd(NfCmd::Flush(FlushObject::Chain(chain_obj(name, hook))));
        b.add(NfListObject::Rule(drop_rule(name, "ip", SET_V4)));
        b.add(NfListObject::Rule(drop_rule(name, "ip6", SET_V6)));
    }
    b.to_nftables().objects.into_owned()
}

fn is_set_ref(e: &Expression<'_>, set: &str) -> bool {
    matches!(e, Expression::String(s) if s.strip_prefix('@') == Some(set))
}

/// Prüft, ob die Infrastruktur vollständig und unverändert ist.
#[must_use]
pub fn infra_ok(objects: &[NfObject<'_>]) -> bool {
    let mut sets = 0;
    let mut chains = 0;
    let mut rules = HashSet::new();
    for o in objects {
        let NfObject::ListObject(l) = o else { continue };
        match l {
            NfListObject::Set(s) if s.table == TABLE => {
                let want = matches!(s.name.as_ref(), SET_V4 | SET_V6);
                let flags_ok = s.flags.as_ref().is_some_and(|f| {
                    f.contains(&SetFlag::Interval) && f.contains(&SetFlag::Timeout)
                });
                if want && flags_ok {
                    sets += 1;
                }
            }
            NfListObject::Chain(c)
                if c.table == TABLE
                    && ((c.name == CHAIN_INPUT && c.hook == Some(NfHook::Input))
                        || (c.name == CHAIN_FORWARD && c.hook == Some(NfHook::Forward))) =>
            {
                chains += 1;
            }
            NfListObject::Rule(r) if r.table == TABLE => {
                let has_drop = r.expr.iter().any(|s| matches!(s, Statement::Drop(_)));
                for s in r.expr.iter() {
                    if let Statement::Match(m) = s {
                        for set in [SET_V4, SET_V6] {
                            if has_drop && is_set_ref(&m.right, set) {
                                rules.insert((r.chain.to_string(), set));
                            }
                        }
                    }
                }
            }
            _ => {}
        }
    }
    sets == 2
        && chains == 2
        && [CHAIN_INPUT, CHAIN_FORWARD].iter().all(|c| {
            rules.contains(&((*c).to_owned(), SET_V4)) && rules.contains(&((*c).to_owned(), SET_V6))
        })
}

fn element_cmd(add: bool, set: &'static str, elems: Vec<Expression<'static>>) -> NfObject<'static> {
    let el = NfListObject::Element(Element {
        family: NfFamily::INet,
        table: Cow::Borrowed(TABLE),
        name: Cow::Borrowed(set),
        elem: Cow::Owned(elems),
    });
    NfObject::CmdObject(if add {
        NfCmd::Add(el)
    } else {
        NfCmd::Delete(el)
    })
}

/// Baut die Element-Befehle (erst löschen, dann hinzufügen).
#[must_use]
pub fn element_commands(add: &[(IpNet, u32)], del: &[IpNet]) -> Vec<NfObject<'static>> {
    let mut out = Vec::new();
    for set in [SET_V4, SET_V6] {
        let elems: Vec<_> = del
            .iter()
            .filter(|n| set_name(n) == set)
            .map(|n| addr_expr(n))
            .collect();
        if !elems.is_empty() {
            out.push(element_cmd(false, set, elems));
        }
    }
    for set in [SET_V4, SET_V6] {
        let elems: Vec<_> = add
            .iter()
            .filter(|(n, _)| set_name(n) == set)
            .map(|(n, t)| elem_expr(n, Some(*t)))
            .collect();
        if !elems.is_empty() {
            out.push(element_cmd(true, set, elems));
        }
    }
    out
}

fn bounds(net: &IpNet) -> (u128, u128) {
    match net {
        IpNet::V4(n) => (
            u128::from(u32::from(n.network())),
            u128::from(u32::from(n.broadcast())),
        ),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// Entfernt Einträge, die in einem anderen Eintrag enthalten sind
/// (überlappende Intervalle lehnt nftables ab).
#[must_use]
pub fn drop_contained(desired: &[Desired]) -> Vec<Desired> {
    let mut v: Vec<Desired> = desired.to_vec();
    v.sort_by_key(|(n, _)| {
        let (s, _) = bounds(n);
        (matches!(n, IpNet::V6(_)), s, n.prefix_len())
    });
    v.dedup_by_key(|(n, _)| *n);
    let mut out: Vec<Desired> = Vec::with_capacity(v.len());
    let mut last: Option<(bool, u128)> = None; // (is_v6, end)
    for (n, e) in v {
        let (s, end) = bounds(&n);
        let v6 = matches!(n, IpNet::V6(_));
        if let Some((lv6, lend)) = last {
            if lv6 == v6 && s <= lend {
                continue;
            }
        }
        last = Some((v6, end));
        out.push((n, e));
    }
    out
}

fn range_to_net(a: &Expression<'_>, b: &Expression<'_>) -> Option<IpNet> {
    let (Expression::String(a), Expression::String(b)) = (a, b) else {
        return None;
    };
    let (a, b): (IpAddr, IpAddr) = (a.parse().ok()?, b.parse().ok()?);
    let (bits, s, e) = match (a, b) {
        (IpAddr::V4(a), IpAddr::V4(b)) => {
            (32u32, u128::from(u32::from(a)), u128::from(u32::from(b)))
        }
        (IpAddr::V6(a), IpAddr::V6(b)) => (128u32, u128::from(a), u128::from(b)),
        _ => return None,
    };
    let size = e.checked_sub(s)?.checked_add(1).unwrap_or(0);
    let host_bits = if size == 0 {
        bits
    } else if size.is_power_of_two() {
        size.trailing_zeros()
    } else {
        return None;
    };
    if host_bits > bits || (host_bits < 128 && s & ((1u128 << host_bits) - 1) != 0) {
        return None;
    }
    let len = u8::try_from(bits - host_bits).ok()?;
    IpNet::new(a, len).ok()
}

/// Wandelt ein vom `nft`-Binary geliefertes Set-Element in `(Netz, Ablauf)`.
#[must_use]
pub fn parse_element(e: &Expression<'_>, now_ms: i64) -> Option<Present> {
    match e {
        Expression::String(s) => {
            let net = s
                .parse::<IpNet>()
                .ok()
                .or_else(|| s.parse::<IpAddr>().ok().map(IpNet::from))?;
            Some((net, None))
        }
        Expression::Named(NamedExpression::Prefix(p)) => {
            let Expression::String(a) = p.addr.as_ref() else {
                return None;
            };
            let ip: IpAddr = a.parse().ok()?;
            Some((IpNet::new(ip, u8::try_from(p.len).ok()?).ok()?, None))
        }
        Expression::Range(r) => Some((range_to_net(&r.range[0], &r.range[1])?, None)),
        Expression::Named(NamedExpression::Elem(el)) => {
            let (net, _) = parse_element(&el.val, now_ms)?;
            let exp = el
                .expires
                .map(|s| now_ms.saturating_add(i64::from(s) * 1000));
            Some((net, exp))
        }
        _ => None,
    }
}

fn present_from(objects: &[NfObject<'_>], now_ms: i64) -> Vec<Present> {
    let mut out = Vec::new();
    for o in objects {
        if let NfObject::ListObject(NfListObject::Set(s)) = o {
            if s.table == TABLE && (s.name == SET_V4 || s.name == SET_V6) {
                for e in s.elem.iter().flat_map(|c| c.iter()) {
                    if let Some(p) = parse_element(e, now_ms) {
                        out.push(p);
                    } else {
                        tracing::warn!("nft: ignoring unparsable set element");
                    }
                }
            }
        }
    }
    out
}

fn timeout_secs(ttl: Duration) -> u32 {
    let secs = ttl.as_secs() + u64::from(ttl.subsec_nanos() > 0);
    u32::try_from(secs.max(1)).unwrap_or(u32::MAX)
}

impl Enforcer for NftBackend {
    fn name(&self) -> &'static str {
        "nftables"
    }

    async fn sync(&self, desired: &[Desired]) -> Result<()> {
        let now = unix_now_ms();
        let desired = drop_contained(desired);
        let objs = self.ensure().await?;
        let current = present_from(&objs, now);
        let d = diff(&current, &desired);
        let add: Vec<(IpNet, u32)> = d
            .add
            .iter()
            .map(|(n, e)| (*n, remaining_secs(*e, now)))
            .collect();
        self.apply(element_commands(&add, &d.del)).await
    }

    async fn add_temporary(&self, net: IpNet, ttl: Duration) -> Result<()> {
        let now = unix_now_ms();
        let objs = self.ensure().await?;
        let current = present_from(&objs, now);
        if current.iter().any(|(c, _)| c.contains(&net)) {
            return Ok(());
        }
        let del: Vec<IpNet> = current
            .iter()
            .map(|(c, _)| *c)
            .filter(|c| net.contains(c))
            .collect();
        self.apply(element_commands(&[(net, timeout_secs(ttl))], &del))
            .await
    }

    async fn remove(&self, net: IpNet) -> Result<()> {
        let now = unix_now_ms();
        let Some(objs) = self.snapshot().await? else {
            return Ok(());
        };
        let net = norm(net);
        if present_from(&objs, now).iter().any(|(c, _)| *c == net) {
            self.apply(element_commands(&[], &[net])).await?;
        }
        Ok(())
    }

    async fn list(&self) -> Result<Vec<Present>> {
        let now = unix_now_ms();
        Ok(self
            .snapshot()
            .await?
            .map(|o| present_from(&o, now))
            .unwrap_or_default())
    }

    async fn flush_owned(&self) -> Result<()> {
        let mut b = Batch::new();
        b.add(NfListObject::Table(table_obj()));
        b.delete(NfListObject::Table(table_obj()));
        self.apply(b.to_nftables().objects.into_owned()).await
    }
}

fn norm(net: IpNet) -> IpNet {
    net.trunc()
}

#[cfg(test)]
mod tests {
    use super::*;

    const NFT: &str = "/usr/sbin/nft";

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[tokio::test]
    async fn uses_configured_absolute_program_and_stdin_json() {
        use super::super::ipset::fake::{fail, ok, FakeExec};
        let fake = Arc::new(FakeExec::new(|_, args| {
            if args.iter().any(|a| a == "list") {
                fail(1, "Error: No such file or directory")
            } else {
                ok("")
            }
        }));
        let b = NftBackend::with_exec("/opt/bin/nft".into(), fake.clone());
        assert!(b.snapshot().await.unwrap().is_none());
        b.apply(infra_commands()).await.unwrap();
        let calls = fake.calls();
        assert!(fake.programs().iter().all(|p| p == "/opt/bin/nft"));
        assert!(calls.iter().all(|c| c.0 == "nft"));
        assert_eq!(calls[0].1.join(" "), "-j list table inet swarmblock");
        assert_eq!(calls[1].1.join(" "), "-j -f -");
        assert!(calls[1].2.as_deref().unwrap().contains("@blocklist_v4"));
    }

    #[test]
    fn drop_contained_removes_nested() {
        let d = vec![
            (n("192.0.2.5/32"), 1),
            (n("192.0.2.0/24"), 2),
            (n("198.51.100.0/25"), 3),
            (n("2001:db8::1/128"), 4),
            (n("2001:db8::/64"), 5),
            (n("198.51.100.0/25"), 3),
        ];
        let out = drop_contained(&d);
        assert_eq!(
            out,
            vec![
                (n("192.0.2.0/24"), 2),
                (n("198.51.100.0/25"), 3),
                (n("2001:db8::/64"), 5)
            ]
        );
    }

    #[test]
    fn element_json_has_no_shell_and_expected_shape() {
        let cmds = element_commands(
            &[(n("192.0.2.1/32"), 60), (n("2001:db8::/64"), 120)],
            &[n("192.0.2.9/32")],
        );
        assert_eq!(cmds.len(), 3);
        let json = serde_json::to_string(&cmds).unwrap();
        assert!(json.contains("\"blocklist_v4\""));
        assert!(json.contains("\"blocklist_v6\""));
        assert!(json.contains("\"timeout\":60"));
        assert!(json.contains("\"prefix\""));
    }

    #[test]
    fn infra_commands_roundtrip_ok() {
        let cmds = infra_commands();
        let json = serde_json::to_string(&cmds).unwrap();
        assert!(json.contains("@blocklist_v4"));
        assert!(json.contains("\"forward\""));
        assert!(json.contains("\"input\""));
        assert!(!infra_ok(&[]));
    }

    #[test]
    fn parse_elements() {
        let now = 1_000_000;
        let e = Expression::String("192.0.2.1".into());
        assert_eq!(parse_element(&e, now), Some((n("192.0.2.1/32"), None)));
        let p = Expression::Named(NamedExpression::Prefix(Prefix {
            addr: Box::new(Expression::String("192.0.2.0".into())),
            len: 24,
        }));
        assert_eq!(parse_element(&p, now), Some((n("192.0.2.0/24"), None)));
        let el = Expression::Named(NamedExpression::Elem(Elem {
            val: Box::new(p),
            timeout: Some(100),
            expires: Some(10),
            comment: None,
            counter: None,
        }));
        assert_eq!(
            parse_element(&el, now),
            Some((n("192.0.2.0/24"), Some(now + 10_000)))
        );
        let r = Expression::Range(Box::new(nftables::expr::Range {
            range: [
                Expression::String("192.0.2.0".into()),
                Expression::String("192.0.2.255".into()),
            ],
        }));
        assert_eq!(parse_element(&r, now), Some((n("192.0.2.0/24"), None)));
        let bad = Expression::Range(Box::new(nftables::expr::Range {
            range: [
                Expression::String("192.0.2.1".into()),
                Expression::String("192.0.2.9".into()),
            ],
        }));
        assert_eq!(parse_element(&bad, now), None);
    }

    // ---- Integration: braucht root + CAP_NET_ADMIN und das nft-Binary ----

    fn nft_json() -> serde_json::Value {
        let out = std::process::Command::new(NFT)
            .args(["-j", "list", "table", "inet", TABLE])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice(&out.stdout).unwrap()
    }

    fn table_exists() -> bool {
        std::process::Command::new(NFT)
            .args(["-j", "list", "table", "inet", TABLE])
            .output()
            .unwrap()
            .status
            .success()
    }

    fn set_elems(json: &serde_json::Value, set: &str) -> usize {
        json["nftables"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|o| o.get("set"))
            .filter(|s| s["name"] == set)
            .map(|s| s["elem"].as_array().map_or(0, Vec::len))
            .sum()
    }

    #[tokio::test]
    #[ignore = "braucht root und CAP_NET_ADMIN (nur im Container mit --cap-add NET_ADMIN)"]
    async fn nft_end_to_end() {
        let b = NftBackend::new(NFT.into());
        let now = unix_now_ms();
        b.flush_owned().await.unwrap();
        assert!(!table_exists());
        assert!(b.list().await.unwrap().is_empty());

        // sync mit v4/v6, inkl. verschachteltem Eintrag
        let desired = vec![
            (n("192.0.2.1/32"), now + 600_000),
            (n("198.51.100.0/24"), now + 600_000),
            (n("198.51.100.7/32"), now + 600_000),
            (n("2001:db8:1::/64"), now + 600_000),
            (n("2001:db8:2::5/128"), now + 600_000),
        ];
        b.sync(&desired).await.unwrap();
        let json = nft_json();
        assert_eq!(set_elems(&json, SET_V4), 2, "{json}");
        assert_eq!(set_elems(&json, SET_V6), 2, "{json}");
        let text = json.to_string();
        assert!(text.contains("@blocklist_v4") && text.contains("@blocklist_v6"));
        assert!(text.contains("\"forward\"") && text.contains("\"input\""));
        assert!(text.contains("\"drop\""));

        // list zeigt Ablaufzeiten
        let listed = b.list().await.unwrap();
        assert_eq!(listed.len(), 4);
        for (_, exp) in &listed {
            let exp = exp.expect("expires known");
            assert!((exp - (now + 600_000)).abs() < 10_000);
        }

        // Idempotenz
        b.sync(&desired).await.unwrap();
        assert_eq!(b.list().await.unwrap().len(), 4);

        // Entfernen durch sync
        b.sync(&[(n("192.0.2.1/32"), now + 600_000)]).await.unwrap();
        let listed = b.list().await.unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].0, n("192.0.2.1/32"));

        // Verlängerte Ablaufzeit wird erneuert
        b.sync(&[(n("192.0.2.1/32"), now + 1_200_000)])
            .await
            .unwrap();
        let exp = b.list().await.unwrap()[0].1.unwrap();
        assert!((exp - (now + 1_200_000)).abs() < 10_000);

        // temporär, remove
        b.add_temporary(n("203.0.113.9/32"), Duration::from_secs(30))
            .await
            .unwrap();
        b.add_temporary(n("2001:db8:9::1/128"), Duration::from_secs(30))
            .await
            .unwrap();
        assert_eq!(b.list().await.unwrap().len(), 3);
        b.remove(n("203.0.113.9/32")).await.unwrap();
        b.remove(n("203.0.113.9/32")).await.unwrap();
        assert_eq!(b.list().await.unwrap().len(), 2);

        // Kaputte/gelöschte Regeln werden wiederhergestellt
        let st = std::process::Command::new(NFT)
            .args(["flush", "chain", "inet", TABLE, "input"])
            .status()
            .unwrap();
        assert!(st.success());
        b.sync(&[(n("192.0.2.1/32"), now + 1_200_000)])
            .await
            .unwrap();
        assert!(infra_ok(&b.snapshot().await.unwrap().unwrap()));

        // flush_owned entfernt nur die eigene Tabelle
        b.flush_owned().await.unwrap();
        assert!(!table_exists());
        b.flush_owned().await.unwrap();
    }
}
