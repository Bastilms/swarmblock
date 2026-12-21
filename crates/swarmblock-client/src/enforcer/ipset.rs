//! iptables/ipset-Backend (Legacy).
//!
//! Aufruf von `ipset`, `iptables` und `ip6tables` mit fester Argumentliste
//! (keine Shell); Adressen stammen ausschließlich aus formatierten
//! [`IpNet`]-Werten. Eigene Objekte: ipset-Sets `swarmblock4`/`swarmblock6`
//! (`hash:net timeout`) und je eine `DROP`-Regel mit dem Kommentar
//! `swarmblock` in `INPUT` und, falls vorhanden, `DOCKER-USER`.

use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ipnet::IpNet;

use super::exec::{run, run_ok, BinPaths, Exec, SystemExec};
use super::{diff, remaining_secs, unix_now_ms, Desired, Enforcer, Present};
use crate::error::Result;

/// IPv4-Set.
pub const SET_V4: &str = "swarmblock4";
/// IPv6-Set.
pub const SET_V6: &str = "swarmblock6";
/// Kommentar der eigenen Regeln.
pub const COMMENT: &str = "swarmblock";
/// Docker-Chain für Regeln des Betreibers.
pub const DOCKER_USER: &str = "DOCKER-USER";

const ENSURE_INTERVAL: Duration = Duration::from_secs(60);

/// Argumente für `ipset create`.
#[must_use]
pub fn create_args(set: &str, v6: bool, maxelem: u32) -> Vec<String> {
    [
        "create",
        set,
        "hash:net",
        "family",
        if v6 { "inet6" } else { "inet" },
        "timeout",
        "0",
        "maxelem",
        &maxelem.to_string(),
        "-exist",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

/// Regel-Spezifikation (ohne Aktion/Chain) für `-C`/`-I`/`-D`.
#[must_use]
pub fn rule_spec(set: &str) -> Vec<String> {
    [
        "-m",
        "set",
        "--match-set",
        set,
        "src",
        "-m",
        "comment",
        "--comment",
        COMMENT,
        "-j",
        "DROP",
    ]
    .iter()
    .map(|s| (*s).to_owned())
    .collect()
}

fn set_for(net: &IpNet) -> &'static str {
    match net {
        IpNet::V4(_) => SET_V4,
        IpNet::V6(_) => SET_V6,
    }
}

/// Skript für `ipset restore -exist` (erst `del`, dann `add`).
#[must_use]
pub fn restore_script(add: &[(IpNet, u32)], del: &[IpNet]) -> String {
    let mut s = String::new();
    for n in del {
        s.push_str(&format!("del {} {n}\n", set_for(n)));
    }
    for (n, t) in add {
        s.push_str(&format!("add {} {n} timeout {t}\n", set_for(n)));
    }
    s
}

/// Parst die Ausgabe von `ipset save <set>`.
#[must_use]
pub fn parse_save(text: &str, set: &str, now_ms: i64) -> Vec<Present> {
    let mut out = Vec::new();
    for line in text.lines() {
        let t: Vec<&str> = line.split_whitespace().collect();
        if t.len() < 3 || t[0] != "add" || t[1] != set {
            continue;
        }
        let Some(net) = t[2]
            .parse::<IpNet>()
            .ok()
            .or_else(|| t[2].parse::<IpAddr>().ok().map(IpNet::from))
        else {
            continue;
        };
        let exp = t
            .windows(2)
            .find(|w| w[0] == "timeout")
            .and_then(|w| w[1].parse::<i64>().ok())
            .map(|s| now_ms.saturating_add(s.saturating_mul(1000)));
        out.push((net, exp));
    }
    out
}

/// iptables/ipset-Backend.
pub struct IpsetBackend {
    exec: Arc<dyn Exec>,
    bins: BinPaths,
    maxelem: u32,
    last_ensure: Mutex<Option<Instant>>,
}

impl IpsetBackend {
    /// Backend mit echter Prozessausführung; `maxelem` = Obergrenze je Set.
    #[must_use]
    pub fn new(maxelem: u32, bins: BinPaths) -> Self {
        Self::with_exec(Arc::new(SystemExec::default()), maxelem, bins)
    }

    /// Backend mit austauschbarer Ausführung (Tests).
    #[must_use]
    pub fn with_exec(exec: Arc<dyn Exec>, maxelem: u32, bins: BinPaths) -> Self {
        Self {
            exec,
            bins,
            maxelem,
            last_ensure: Mutex::new(None),
        }
    }

    fn ensure_due(&self) -> bool {
        let g = self
            .last_ensure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        g.is_none_or(|t| t.elapsed() >= ENSURE_INTERVAL)
    }

    fn mark_ensured(&self) {
        *self
            .last_ensure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Instant::now());
    }

    async fn chains(&self, tool: &str) -> Result<Vec<&'static str>> {
        let mut v = vec!["INPUT"];
        let out = run(&*self.exec, tool, &["-w", "-S", DOCKER_USER], None).await?;
        if out.success() {
            v.push(DOCKER_USER);
        }
        Ok(v)
    }

    async fn ensure(&self) -> Result<()> {
        if !self.ensure_due() {
            return Ok(());
        }
        for (set, v6) in [(SET_V4, false), (SET_V6, true)] {
            let args = create_args(set, v6, self.maxelem);
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            run_ok(&*self.exec, &self.bins.ipset, &a, None).await?;
        }
        for (tool, set) in [
            (self.bins.iptables.as_str(), SET_V4),
            (self.bins.ip6tables.as_str(), SET_V6),
        ] {
            let spec = rule_spec(set);
            for chain in self.chains(tool).await? {
                let mut check = vec!["-w", "-C", chain];
                check.extend(spec.iter().map(String::as_str));
                if !run(&*self.exec, tool, &check, None).await?.success() {
                    let mut ins = vec!["-w", "-I", chain, "1"];
                    ins.extend(spec.iter().map(String::as_str));
                    run_ok(&*self.exec, tool, &ins, None).await?;
                }
            }
        }
        self.mark_ensured();
        Ok(())
    }

    async fn list_at(&self, now_ms: i64) -> Result<Vec<Present>> {
        let mut out = Vec::new();
        for set in [SET_V4, SET_V6] {
            let res = run(&*self.exec, &self.bins.ipset, &["save", set], None).await?;
            if res.success() {
                out.extend(parse_save(&res.stdout, set, now_ms));
            } else if !res.stderr.contains("does not exist") {
                return Err(crate::error::ClientError::Backend(format!(
                    "ipset save {set} failed: {}",
                    res.stderr.trim()
                )));
            }
        }
        Ok(out)
    }

    async fn restore(&self, script: &str) -> Result<()> {
        if script.is_empty() {
            return Ok(());
        }
        run_ok(
            &*self.exec,
            &self.bins.ipset,
            &["restore", "-exist"],
            Some(script),
        )
        .await?;
        Ok(())
    }
}

impl Enforcer for IpsetBackend {
    fn name(&self) -> &'static str {
        "iptables-ipset"
    }

    async fn sync(&self, desired: &[Desired]) -> Result<()> {
        let now = unix_now_ms();
        self.ensure().await?;
        let current = self.list_at(now).await?;
        let d = diff(&current, desired);
        let add: Vec<(IpNet, u32)> = d
            .add
            .iter()
            .map(|(n, e)| (*n, remaining_secs(*e, now)))
            .collect();
        self.restore(&restore_script(&add, &d.del)).await
    }

    async fn add_temporary(&self, net: IpNet, ttl: Duration) -> Result<()> {
        self.ensure().await?;
        let secs = ttl.as_secs().max(1).min(u64::from(u32::MAX));
        self.restore(&restore_script(
            &[(net, u32::try_from(secs).unwrap_or(u32::MAX))],
            &[],
        ))
        .await
    }

    async fn remove(&self, net: IpNet) -> Result<()> {
        let res = run(
            &*self.exec,
            &self.bins.ipset,
            &["del", set_for(&net), &net.to_string(), "-exist"],
            None,
        )
        .await?;
        if res.success() || res.stderr.contains("does not exist") {
            Ok(())
        } else {
            Err(crate::error::ClientError::Backend(format!(
                "ipset del failed: {}",
                res.stderr.trim()
            )))
        }
    }

    async fn list(&self) -> Result<Vec<Present>> {
        self.list_at(unix_now_ms()).await
    }

    async fn flush_owned(&self) -> Result<()> {
        for (tool, set) in [
            (self.bins.iptables.as_str(), SET_V4),
            (self.bins.ip6tables.as_str(), SET_V6),
        ] {
            let spec = rule_spec(set);
            for chain in self.chains(tool).await? {
                for _ in 0..16 {
                    let mut check = vec!["-w", "-C", chain];
                    check.extend(spec.iter().map(String::as_str));
                    if !run(&*self.exec, tool, &check, None).await?.success() {
                        break;
                    }
                    let mut del = vec!["-w", "-D", chain];
                    del.extend(spec.iter().map(String::as_str));
                    run_ok(&*self.exec, tool, &del, None).await?;
                }
            }
        }
        for set in [SET_V4, SET_V6] {
            for op in ["flush", "destroy"] {
                let res = run(&*self.exec, &self.bins.ipset, &[op, set], None).await?;
                if !res.success() && !res.stderr.contains("does not exist") {
                    return Err(crate::error::ClientError::Backend(format!(
                        "ipset {op} {set} failed: {}",
                        res.stderr.trim()
                    )));
                }
            }
        }
        *self
            .last_ensure
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod fake {
    use std::sync::Mutex;

    use super::super::exec::{Exec, ExecFuture, ExecOutput};

    type Responder = dyn Fn(&str, &[String]) -> ExecOutput + Send + Sync;
    pub type Call = (String, Vec<String>, Option<String>);

    fn base(program: &str) -> &str {
        program.rsplit('/').next().unwrap_or(program)
    }

    /// Zeichnet Aufrufe auf und antwortet über eine Funktion.
    pub struct FakeExec {
        pub calls: Mutex<Vec<Call>>,
        responder: Box<Responder>,
    }

    impl FakeExec {
        pub fn new(f: impl Fn(&str, &[String]) -> ExecOutput + Send + Sync + 'static) -> Self {
            Self {
                calls: Mutex::new(Vec::new()),
                responder: Box::new(f),
            }
        }

        /// Aufrufe mit dem Dateinamen des Programms (ohne Verzeichnis).
        pub fn calls(&self) -> Vec<Call> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| (base(&c.0).to_owned(), c.1.clone(), c.2.clone()))
                .collect()
        }

        /// Die vollständigen Programmpfade aller Aufrufe.
        pub fn programs(&self) -> Vec<String> {
            self.calls
                .lock()
                .unwrap()
                .iter()
                .map(|c| c.0.clone())
                .collect()
        }
    }

    pub fn ok(stdout: &str) -> ExecOutput {
        ExecOutput {
            code: Some(0),
            stdout: stdout.into(),
            stderr: String::new(),
        }
    }

    pub fn fail(code: i32, stderr: &str) -> ExecOutput {
        ExecOutput {
            code: Some(code),
            stdout: String::new(),
            stderr: stderr.into(),
        }
    }

    impl Exec for FakeExec {
        fn run<'a>(
            &'a self,
            program: &'a str,
            args: &'a [String],
            stdin: Option<&'a str>,
        ) -> ExecFuture<'a> {
            self.calls.lock().unwrap().push((
                program.to_owned(),
                args.to_vec(),
                stdin.map(str::to_owned),
            ));
            let out = (self.responder)(base(program), args);
            Box::pin(async move { Ok(out) })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fake::{fail, ok, FakeExec};
    use super::*;

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn argument_lists_are_fixed() {
        assert_eq!(
            create_args(SET_V4, false, 1000).join(" "),
            "create swarmblock4 hash:net family inet timeout 0 maxelem 1000 -exist"
        );
        assert_eq!(
            create_args(SET_V6, true, 5).join(" "),
            "create swarmblock6 hash:net family inet6 timeout 0 maxelem 5 -exist"
        );
        assert_eq!(
            rule_spec(SET_V4).join(" "),
            "-m set --match-set swarmblock4 src -m comment --comment swarmblock -j DROP"
        );
    }

    #[test]
    fn restore_script_uses_only_typed_values() {
        let s = restore_script(
            &[(n("192.0.2.0/24"), 60), (n("2001:db8::1/128"), 10)],
            &[n("198.51.100.1/32")],
        );
        assert_eq!(
            s,
            "del swarmblock4 198.51.100.1/32\nadd swarmblock4 192.0.2.0/24 timeout 60\nadd swarmblock6 2001:db8::1/128 timeout 10\n"
        );
    }

    #[test]
    fn parse_save_output() {
        let text =
            "create swarmblock4 hash:net family inet hashsize 1024 maxelem 65536 timeout 0\n\
                    add swarmblock4 192.0.2.1 timeout 3500\n\
                    add swarmblock4 198.51.100.0/24 timeout 20\n\
                    add other 203.0.113.1\n";
        let v = parse_save(text, SET_V4, 1_000);
        assert_eq!(
            v,
            vec![
                (n("192.0.2.1/32"), Some(3_501_000)),
                (n("198.51.100.0/24"), Some(21_000))
            ]
        );
    }

    #[tokio::test]
    async fn sync_creates_sets_rules_and_restores() {
        let fake = Arc::new(FakeExec::new(|prog, args| {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            match (prog, a.as_slice()) {
                ("ipset", ["save", "swarmblock4"]) => ok("add swarmblock4 192.0.2.9 timeout 100\n"),
                ("ipset", ["save", _]) => ok(""),
                (_, ["-w", "-S", "DOCKER-USER"]) if prog == "iptables" => ok(""),
                (_, ["-w", "-S", "DOCKER-USER"]) => fail(1, "No chain/target/match"),
                (_, ["-w", "-C", ..]) => fail(1, "Bad rule"),
                _ => ok(""),
            }
        }));
        let b = IpsetBackend::with_exec(fake.clone(), 1000, BinPaths::default());
        let now = unix_now_ms();
        b.sync(&[(n("192.0.2.1/32"), now + 60_000)]).await.unwrap();
        let calls = fake.calls();
        let line = |c: &(String, Vec<String>, Option<String>)| format!("{} {}", c.0, c.1.join(" "));
        let lines: Vec<String> = calls.iter().map(line).collect();
        assert!(lines
            .iter()
            .any(|l| l.starts_with("ipset create swarmblock4 hash:net")));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("ipset create swarmblock6 hash:net family inet6")));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("iptables -w -I INPUT 1 -m set")));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("iptables -w -I DOCKER-USER 1 -m set")));
        assert!(lines
            .iter()
            .any(|l| l.starts_with("ip6tables -w -I INPUT 1 -m set --match-set swarmblock6")));
        assert!(!lines
            .iter()
            .any(|l| l.starts_with("ip6tables -w -I DOCKER-USER")));
        let restore = calls
            .iter()
            .find(|c| c.1.first().map(String::as_str) == Some("restore"))
            .unwrap();
        assert_eq!(restore.1, vec!["restore", "-exist"]);
        let script = restore.2.as_ref().unwrap();
        assert!(script.contains("del swarmblock4 192.0.2.9/32\n"));
        assert!(script.contains("add swarmblock4 192.0.2.1/32 timeout 6"));
    }

    #[tokio::test]
    async fn flush_owned_removes_rules_then_sets() {
        let checks = Arc::new(Mutex::new(0));
        let c2 = checks.clone();
        let fake = Arc::new(FakeExec::new(move |prog, args| {
            let a: Vec<&str> = args.iter().map(String::as_str).collect();
            match (prog, a.as_slice()) {
                (_, ["-w", "-S", _]) => fail(1, "no chain"),
                ("iptables", ["-w", "-C", "INPUT", ..]) => {
                    let mut g = c2.lock().unwrap();
                    *g += 1;
                    if *g == 1 {
                        ok("")
                    } else {
                        fail(1, "Bad rule")
                    }
                }
                (_, ["-w", "-C", ..]) => fail(1, "Bad rule"),
                _ => ok(""),
            }
        }));
        let b = IpsetBackend::with_exec(fake.clone(), 10, BinPaths::default());
        b.flush_owned().await.unwrap();
        let lines: Vec<String> = fake
            .calls()
            .iter()
            .map(|c| format!("{} {}", c.0, c.1.join(" ")))
            .collect();
        let del = lines
            .iter()
            .position(|l| l.starts_with("iptables -w -D INPUT"))
            .unwrap();
        let destroy = lines
            .iter()
            .position(|l| l == "ipset destroy swarmblock4")
            .unwrap();
        assert!(del < destroy);
        assert!(lines.iter().any(|l| l == "ipset flush swarmblock6"));
    }

    // ---- Integration (nur wenn ipset/iptables im Image vorhanden sind) ----

    #[tokio::test]
    #[ignore = "braucht root, CAP_NET_ADMIN sowie ipset/iptables/ip6tables"]
    async fn ipset_end_to_end() {
        let have = |p: &str| {
            std::process::Command::new("sh")
                .args(["-c", &format!("command -v {p}")])
                .output()
                .is_ok_and(|o| o.status.success())
        };
        if !(have("ipset") && have("iptables") && have("ip6tables")) {
            eprintln!("ipset/iptables nicht installiert: Integrationstest übersprungen");
            return;
        }
        let b = IpsetBackend::new(1000, BinPaths::default());
        b.flush_owned().await.unwrap();
        let now = unix_now_ms();
        b.sync(&[
            (n("192.0.2.0/24"), now + 600_000),
            (n("2001:db8::/64"), now + 600_000),
        ])
        .await
        .unwrap();
        assert_eq!(b.list().await.unwrap().len(), 2);
        b.sync(&[(n("192.0.2.0/24"), now + 600_000)]).await.unwrap();
        assert_eq!(b.list().await.unwrap().len(), 1);
        b.add_temporary(n("203.0.113.1/32"), Duration::from_secs(30))
            .await
            .unwrap();
        b.remove(n("203.0.113.1/32")).await.unwrap();
        b.flush_owned().await.unwrap();
        assert!(b.list().await.unwrap().is_empty());
    }
}
