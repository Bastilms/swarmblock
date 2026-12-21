//! ufw-Backend (**experimentell**).
//!
//! Aufruf von `ufw` (absoluter Pfad, bereinigte Umgebung) mit fester
//! Argumentliste. Eigene Regeln tragen den Kommentar `swarmblock`. Gelöscht
//! wird nie über die Regelspezifikation (das würde auch identische
//! Admin-Regeln treffen), sondern über `ufw status numbered`: nur Zeilen mit
//! unserem Kommentar werden per Nummer (absteigend, `--force`) entfernt.
//! Einschränkungen: ufw kennt keine TTL (Ablauf wird vom periodischen Abgleich
//! des Enforcer-Kerns erledigt: nicht mehr gewünschte Einträge werden
//! entfernt), keine effizienten großen Listen (hartes Limit
//! [`MAX_ENTRIES`]; darüber Fehler, stattdessen nftables oder ipset nutzen)
//! und keinen Docker-`FORWARD`-Pfad. Das Backend wurde nicht gegen ein echtes
//! ufw getestet, sondern nur gegen eine Attrappe der Ausgabeformate.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ipnet::IpNet;

use super::exec::{run, run_ok, Exec, SystemExec};
use super::{unix_now_ms, Desired, Enforcer, Present};
use crate::error::{ClientError, Result};

/// Kommentar-Marker der eigenen Regeln.
pub const COMMENT: &str = "swarmblock";

/// Hartes Limit eigener Regeln in diesem Backend.
pub const MAX_ENTRIES: usize = 1000;

fn limit_error(n: usize) -> ClientError {
    ClientError::Backend(format!(
        "the ufw backend supports at most {MAX_ENTRIES} entries (requested {n}); \
         use the nftables or iptables (ipset) backend instead"
    ))
}

/// Parst `ufw status numbered` und liefert die eigenen `DENY IN`-Regeln mit
/// ihrer Regelnummer.
#[must_use]
pub fn parse_status(text: &str) -> Vec<(u32, IpNet)> {
    let mut out = Vec::new();
    for line in text.lines() {
        let Some((rule, comment)) = line.split_once('#') else {
            continue;
        };
        if comment.trim() != COMMENT || !rule.contains("DENY IN") {
            continue;
        }
        let Some(number) = rule
            .trim_start()
            .strip_prefix('[')
            .and_then(|r| r.split_once(']'))
            .and_then(|(n, _)| n.trim().parse::<u32>().ok())
        else {
            continue;
        };
        let after = rule.split("DENY IN").nth(1).unwrap_or("");
        let Some(tok) = after.split_whitespace().next() else {
            continue;
        };
        let tok = tok.trim_end_matches("(v6)");
        if let Some(net) = tok
            .parse::<IpNet>()
            .ok()
            .or_else(|| tok.parse::<IpAddr>().ok().map(IpNet::from))
        {
            out.push((number, net));
        }
    }
    out
}

/// ufw-Backend.
pub struct UfwBackend {
    exec: Arc<dyn Exec>,
    program: String,
    expiry: Mutex<BTreeMap<IpNet, i64>>,
}

impl UfwBackend {
    /// Backend mit echter Prozessausführung; `program` ist der absolute Pfad
    /// von `ufw`.
    #[must_use]
    pub fn new(program: String) -> Self {
        Self::with_exec(program, Arc::new(SystemExec::default()))
    }

    /// Backend mit austauschbarer Ausführung (Tests).
    #[must_use]
    pub fn with_exec(program: String, exec: Arc<dyn Exec>) -> Self {
        Self {
            exec,
            program,
            expiry: Mutex::new(BTreeMap::new()),
        }
    }

    fn expiry(&self) -> std::sync::MutexGuard<'_, BTreeMap<IpNet, i64>> {
        self.expiry
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    async fn add(&self, net: IpNet) -> Result<()> {
        let n = net.to_string();
        let ins = run(
            &*self.exec,
            &self.program,
            &["insert", "1", "deny", "from", &n, "comment", COMMENT],
            None,
        )
        .await?;
        if ins.success() {
            return Ok(());
        }
        if ins.stderr.contains("Invalid position") {
            run_ok(
                &*self.exec,
                &self.program,
                &["deny", "from", &n, "comment", COMMENT],
                None,
            )
            .await?;
            return Ok(());
        }
        Err(ClientError::Backend(format!(
            "ufw insert failed: {}",
            ins.stderr.trim()
        )))
    }

    /// Eigene Regeln mit Nummer (frisch aus `ufw status numbered`).
    async fn numbered(&self) -> Result<Vec<(u32, IpNet)>> {
        let out = run_ok(&*self.exec, &self.program, &["status", "numbered"], None).await?;
        Ok(parse_status(&out.stdout))
    }

    async fn current(&self) -> Result<Vec<IpNet>> {
        Ok(self.numbered().await?.into_iter().map(|(_, n)| n).collect())
    }

    /// Löscht die eigenen Regeln, deren Netz `select` erfüllt: nur Zeilen mit
    /// unserem Kommentar, per Nummer, absteigend (die Nummern darunter bleiben
    /// gültig).
    async fn delete_where(&self, select: impl Fn(&IpNet) -> bool) -> Result<()> {
        let mut numbers: Vec<u32> = self
            .numbered()
            .await?
            .into_iter()
            .filter(|(_, n)| select(n))
            .map(|(num, _)| num)
            .collect();
        numbers.sort_unstable_by(|a, b| b.cmp(a));
        for num in numbers {
            run_ok(
                &*self.exec,
                &self.program,
                &["--force", "delete", &num.to_string()],
                None,
            )
            .await?;
        }
        Ok(())
    }
}

impl Enforcer for UfwBackend {
    fn name(&self) -> &'static str {
        "ufw (experimental)"
    }

    async fn sync(&self, desired: &[Desired]) -> Result<()> {
        let want: BTreeMap<IpNet, i64> = desired.iter().copied().collect();
        if want.len() > MAX_ENTRIES {
            return Err(limit_error(want.len()));
        }
        self.delete_where(|n| !want.contains_key(n)).await?;
        let have: BTreeSet<IpNet> = self.current().await?.into_iter().collect();
        for net in want.keys() {
            if !have.contains(net) {
                self.add(*net).await?;
            }
        }
        *self.expiry() = want;
        Ok(())
    }

    async fn add_temporary(&self, net: IpNet, ttl: Duration) -> Result<()> {
        let current = self.current().await?;
        if !current.contains(&net) {
            if current.len() >= MAX_ENTRIES {
                return Err(limit_error(current.len() + 1));
            }
            self.add(net).await?;
        }
        let ttl_ms = i64::try_from(ttl.as_millis()).unwrap_or(i64::MAX);
        self.expiry()
            .insert(net, unix_now_ms().saturating_add(ttl_ms));
        Ok(())
    }

    async fn remove(&self, net: IpNet) -> Result<()> {
        self.delete_where(|n| *n == net).await?;
        self.expiry().remove(&net);
        Ok(())
    }

    async fn list(&self) -> Result<Vec<Present>> {
        let current = self.current().await?;
        let exp = self.expiry();
        Ok(current
            .into_iter()
            .map(|n| (n, exp.get(&n).copied()))
            .collect())
    }

    async fn flush_owned(&self) -> Result<()> {
        self.delete_where(|_| true).await?;
        self.expiry().clear();
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::super::ipset::fake::{fail, ok, FakeExec};
    use super::*;

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    const STATUS: &str = "Status: active\n\n     To                         Action      From\n     --                         ------      ----\n[ 1] Anywhere                   DENY IN     192.0.2.7                  # swarmblock\n[ 2] 22/tcp                     ALLOW IN    Anywhere\n[ 3] Anywhere (v6)              DENY IN     2001:db8::/64              # swarmblock\n[ 4] Anywhere                   DENY IN     198.51.100.1               # other\n";

    #[test]
    fn parses_only_own_deny_rules_with_numbers() {
        assert_eq!(
            parse_status(STATUS),
            vec![(1, n("192.0.2.7/32")), (3, n("2001:db8::/64"))]
        );
    }

    fn lines(fake: &FakeExec) -> Vec<String> {
        fake.calls()
            .iter()
            .map(|c| format!("{} {}", c.0, c.1.join(" ")))
            .collect()
    }

    #[tokio::test]
    async fn sync_deletes_by_number_descending_and_only_own_rules() {
        let fake = Arc::new(FakeExec::new(|_, args| {
            if args.first().map(String::as_str) == Some("status") {
                ok(STATUS)
            } else {
                ok("")
            }
        }));
        let b = UfwBackend::with_exec("/usr/sbin/ufw".into(), fake.clone());
        b.sync(&[(n("203.0.113.0/24"), 5)]).await.unwrap();
        let l = lines(&fake);
        let del: Vec<&String> = l.iter().filter(|x| x.contains("delete")).collect();
        assert_eq!(del, ["ufw --force delete 3", "ufw --force delete 1"]);
        // Fremde Regel [4] und ALLOW [2] bleiben unangetastet; nie per Regelspezifikation.
        assert!(!l.iter().any(|x| x.contains("delete deny")));
        assert!(l.contains(&"ufw insert 1 deny from 203.0.113.0/24 comment swarmblock".to_owned()));
        assert!(fake.programs().iter().all(|p| p == "/usr/sbin/ufw"));
    }

    #[tokio::test]
    async fn sync_keeps_present_rules_and_adds_missing() {
        let fake = Arc::new(FakeExec::new(|_, args| {
            if args.first().map(String::as_str) == Some("status") {
                ok(STATUS)
            } else {
                ok("")
            }
        }));
        let b = UfwBackend::with_exec("/usr/sbin/ufw".into(), fake.clone());
        b.sync(&[(n("192.0.2.7/32"), 5), (n("2001:db8::/64"), 5)])
            .await
            .unwrap();
        let l = lines(&fake);
        assert!(!l
            .iter()
            .any(|x| x.contains("delete") || x.contains("insert")));
    }

    #[tokio::test]
    async fn remove_and_flush_delete_by_number() {
        let fake = Arc::new(FakeExec::new(|_, args| {
            if args.first().map(String::as_str) == Some("status") {
                ok(STATUS)
            } else {
                ok("")
            }
        }));
        let b = UfwBackend::with_exec("/usr/sbin/ufw".into(), fake.clone());
        b.remove(n("192.0.2.7/32")).await.unwrap();
        b.flush_owned().await.unwrap();
        let l = lines(&fake);
        let del: Vec<&String> = l.iter().filter(|x| x.contains("delete")).collect();
        assert_eq!(
            del,
            [
                "ufw --force delete 1",
                "ufw --force delete 3",
                "ufw --force delete 1"
            ]
        );
    }

    #[tokio::test]
    async fn rejects_more_than_the_hard_limit() {
        let fake = Arc::new(FakeExec::new(|_, _| ok("")));
        let b = UfwBackend::with_exec("/usr/sbin/ufw".into(), fake.clone());
        let many: Vec<Desired> = (0..=MAX_ENTRIES as u32)
            .map(|i| {
                (
                    IpNet::from(IpAddr::from([10, 0, (i >> 8) as u8, i as u8])),
                    5,
                )
            })
            .collect();
        let e = b.sync(&many).await.unwrap_err().to_string();
        assert!(e.contains("nftables") && e.contains("1000"), "{e}");
        assert!(fake.calls().is_empty());

        // add_temporary bei vollem Bestand
        let status: String = (1..=MAX_ENTRIES)
            .map(|i| {
                format!(
                    "[{i}] Anywhere   DENY IN   10.{}.{}.1   # swarmblock\n",
                    i / 256,
                    i % 256
                )
            })
            .collect();
        let fake = Arc::new(FakeExec::new(move |_, _| ok(&status)));
        let b = UfwBackend::with_exec("/usr/sbin/ufw".into(), fake);
        assert!(b
            .add_temporary(n("203.0.113.1/32"), Duration::from_secs(5))
            .await
            .is_err());
    }

    #[tokio::test]
    async fn insert_falls_back_on_invalid_position() {
        let fake = Arc::new(FakeExec::new(|_, args| {
            match args.first().map(String::as_str) {
                Some("status") => ok(""),
                Some("insert") => fail(1, "ERROR: Invalid position '1'"),
                _ => ok(""),
            }
        }));
        let b = UfwBackend::with_exec("/usr/sbin/ufw".into(), fake.clone());
        b.add_temporary(n("192.0.2.1/32"), Duration::from_secs(5))
            .await
            .unwrap();
        assert!(fake
            .calls()
            .iter()
            .any(|c| c.1.join(" ") == "deny from 192.0.2.1/32 comment swarmblock"));
    }
}
