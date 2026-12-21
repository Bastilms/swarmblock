//! BSD-pf-Backend (FreeBSD, OpenBSD).
//!
//! Der Agent verwaltet ausschließlich die eigene pf-Tabelle (Standard
//! `swarmblock`). Aufruf von `pfctl` mit absolutem Pfad, fester Argumentliste
//! und geleerter Umgebung (keine Shell); die Adressen stammen ausschließlich
//! aus formatierten [`IpNet`]-Werten und werden über stdin übergeben.
//!
//! * Lesen: `pfctl -t <table> -T show`.
//! * Abgleich: `pfctl -t <table> -T replace -f -` ersetzt die Tabelle atomar
//!   durch die Sollmenge (nur wenn sich etwas ändert).
//! * Dry-Run/Differenz: `-T delete -f -` bzw. `-T add -f -`.
//!
//! Die Regel, die die Tabelle verwendet, liegt beim Administrator, z. B. in
//! `pf.conf`:
//!
//! ```text
//! table <swarmblock> persist
//! block in quick from <swarmblock>
//! ```

use std::collections::BTreeSet;
use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;

use super::exec::{failed, run, run_ok, Exec};
use super::{diff, entry_text, parse_entry, Applied, Backend, Report};
use crate::config::{valid_table_name, PfConfig};
use crate::error::{AgentError, BackendError, Result};

/// Textliste für stdin: ein Eintrag je Zeile.
#[must_use]
pub fn table_text<'a>(nets: impl IntoIterator<Item = &'a IpNet>) -> String {
    let mut s = String::new();
    for n in nets {
        s.push_str(&entry_text(n));
        s.push('\n');
    }
    s
}

/// Argumente von `pfctl` für die Tabelle `table` und die Aktion `action`
/// (`show`, `replace`, `add`, `delete`); `stdin_list` hängt `-f -` an.
#[must_use]
pub fn pfctl_args(table: &str, action: &str, stdin_list: bool) -> Vec<String> {
    let mut a: Vec<String> = ["-t", table, "-T", action]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if stdin_list {
        a.push("-f".into());
        a.push("-".into());
    }
    a
}

/// Ergebnis von [`parse_show`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShowParsed {
    /// Erkannte Einträge.
    pub entries: BTreeSet<IpNet>,
    /// Nicht lesbare Zeilen (z. B. fremde Einträge wie `!1.2.3.0/24`).
    pub unparsable: Vec<String>,
}

/// Parst die Ausgabe von `-T show` (ein Eintrag je Zeile). Nicht lesbare
/// Zeilen führen nicht zum Fehler, sondern werden gesammelt: die Tabelle
/// gehört dem Agent, und `-T replace` setzt sie samt Fremdeinträgen neu.
#[must_use]
pub fn parse_show(out: &str) -> ShowParsed {
    let mut p = ShowParsed::default();
    for line in out.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        match parse_entry(t) {
            Some(net) => {
                p.entries.insert(net);
            }
            None => p.unparsable.push(t.chars().take(80).collect()),
        }
    }
    p
}

/// pf-Backend.
pub struct Pf {
    table: String,
    pfctl: String,
    max_entries: usize,
    exec: Arc<dyn Exec>,
}

impl Pf {
    /// Neues Backend; prüft Tabellennamen und Pfad.
    pub fn new(cfg: &PfConfig, max_entries: usize, exec: Arc<dyn Exec>) -> Result<Self> {
        if !valid_table_name(&cfg.table) {
            return Err(AgentError::Config(format!(
                "invalid pf table name {:?}",
                cfg.table
            )));
        }
        if !std::path::Path::new(&cfg.pfctl).is_absolute() {
            return Err(AgentError::Config(format!(
                "pfctl must be an absolute path (got {:?})",
                cfg.pfctl
            )));
        }
        Ok(Self {
            table: cfg.table.clone(),
            pfctl: cfg.pfctl.clone(),
            max_entries,
            exec,
        })
    }

    /// Liest die Tabelle; nicht lesbare Einträge werden protokolliert.
    async fn show(&self) -> std::result::Result<ShowParsed, BackendError> {
        let args = pfctl_args(&self.table, "show", false);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run(self.exec.as_ref(), &self.pfctl, &refs, None).await?;
        if out.success() {
            let p = parse_show(&out.stdout);
            if !p.unparsable.is_empty() {
                tracing::warn!(
                    "pf table {} holds {} entries that cannot be parsed ({:?}); the next replace removes them",
                    self.table,
                    p.unparsable.len(),
                    p.unparsable.iter().take(3).collect::<Vec<_>>()
                );
            }
            return Ok(p);
        }
        // Eine noch nicht angelegte Tabelle ist leer; `-T replace`/`-T add`
        // legen sie an.
        if out.stderr.to_ascii_lowercase().contains("does not exist") {
            return Ok(ShowParsed::default());
        }
        Err(failed(&self.pfctl, "-T show", &out))
    }

    async fn pfctl(
        &self,
        action: &str,
        stdin_list: Option<&str>,
    ) -> std::result::Result<(), BackendError> {
        let args = pfctl_args(&self.table, action, stdin_list.is_some());
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        run_ok(
            self.exec.as_ref(),
            &self.pfctl,
            &format!("-T {action}"),
            &refs,
            stdin_list,
        )
        .await
        .map(|_| ())
    }
}

#[async_trait]
impl Backend for Pf {
    fn kind(&self) -> &'static str {
        "pf"
    }

    fn max_entries(&self) -> usize {
        self.max_entries
    }

    async fn list(&self) -> std::result::Result<BTreeSet<IpNet>, BackendError> {
        Ok(self.show().await?.entries)
    }

    async fn apply(
        &self,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> std::result::Result<Applied, BackendError> {
        if !remove.is_empty() {
            self.pfctl("delete", Some(&table_text(remove))).await?;
        }
        if !add.is_empty() {
            self.pfctl("add", Some(&table_text(add))).await?;
        }
        Ok(Applied {
            added: add.len(),
            removed: remove.len(),
        })
    }

    /// Atomarer Abgleich über `-T replace` (nur bei Änderungen).
    async fn sync(&self, desired: &BTreeSet<IpNet>) -> std::result::Result<Report, BackendError> {
        if desired.len() > self.max_entries {
            return Err(BackendError::Limit(format!(
                "{} desired entries exceed the limit of {}",
                desired.len(),
                self.max_entries
            )));
        }
        let shown = self.show().await?;
        let d = diff(&shown.entries, desired);
        // Unlesbare Einträge zwingen zum Ersetzen, auch ohne Differenz.
        if !d.add.is_empty() || !d.remove.is_empty() || !shown.unparsable.is_empty() {
            self.pfctl("replace", Some(&table_text(desired))).await?;
        }
        Ok(Report {
            added: d.add.len(),
            removed: d.remove.len(),
            unchanged: d.unchanged,
            total: desired.len(),
            would_block: BTreeSet::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::super::exec::{fail, ok, FakeExec};
    use super::*;

    fn set(items: &[&str]) -> BTreeSet<IpNet> {
        items.iter().map(|s| parse_entry(s).unwrap()).collect()
    }

    fn cfg() -> PfConfig {
        PfConfig {
            table: "swarmblock".into(),
            pfctl: "/sbin/pfctl".into(),
        }
    }

    /// pf-Attrappe: hält die Tabelle, `show` liefert sie, `replace`/`add`/
    /// `delete` verändern sie anhand von stdin.
    fn fake_pf(initial: &[&str]) -> Arc<FakeExec> {
        let table = std::sync::Mutex::new(set(initial));
        Arc::new(FakeExec::new(move |c| {
            let mut t = table.lock().unwrap();
            let action = c.args.get(3).map(String::as_str).unwrap_or_default();
            let parse = |s: &Option<String>| -> BTreeSet<IpNet> {
                s.as_deref()
                    .unwrap_or_default()
                    .lines()
                    .map(|l| parse_entry(l).unwrap())
                    .collect()
            };
            match action {
                "show" => ok(&t
                    .iter()
                    .map(|n| format!("   {}\n", entry_text(n)))
                    .collect::<String>()),
                "replace" => {
                    *t = parse(&c.stdin);
                    ok("")
                }
                "add" => {
                    t.extend(parse(&c.stdin));
                    ok("")
                }
                "delete" => {
                    for n in parse(&c.stdin) {
                        t.remove(&n);
                    }
                    ok("")
                }
                _ => fail("unexpected"),
            }
        }))
    }

    #[test]
    fn args_are_fixed_and_only_name_the_own_table() {
        assert_eq!(
            pfctl_args("swarmblock", "replace", true),
            ["-t", "swarmblock", "-T", "replace", "-f", "-"]
        );
        assert_eq!(
            pfctl_args("swarmblock", "show", false),
            ["-t", "swarmblock", "-T", "show"]
        );
    }

    #[test]
    fn show_output_parsing() {
        let out = "   1.2.3.4\n   10.0.0.0/8\n   2001:db8::/32\n   2001:db8::1\n\n";
        assert_eq!(
            parse_show(out).entries,
            set(&["1.2.3.4", "10.0.0.0/8", "2001:db8::/32", "2001:db8::1"])
        );
        assert!(parse_show(out).unparsable.is_empty());
        let p = parse_show("1.2.3.4\n!1.2.3.0/24\nevil; rm -rf /\n");
        assert_eq!(p.entries, set(&["1.2.3.4"]));
        assert_eq!(p.unparsable, ["!1.2.3.0/24", "evil; rm -rf /"]);
    }

    #[tokio::test]
    async fn unparsable_entries_are_replaced_not_an_error() {
        let table = Arc::new(std::sync::Mutex::new(vec![
            "1.1.1.1".to_owned(),
            "!5.5.5.0/24".to_owned(),
        ]));
        let t2 = table.clone();
        let exec = Arc::new(FakeExec::new(move |c| {
            let mut t = t2.lock().unwrap();
            match c.args[3].as_str() {
                "show" => ok(&t.iter().map(|l| format!("{l}\n")).collect::<String>()),
                "replace" => {
                    *t = c
                        .stdin
                        .as_deref()
                        .unwrap_or_default()
                        .lines()
                        .map(str::to_owned)
                        .collect();
                    ok("")
                }
                _ => fail("unexpected"),
            }
        }));
        let pf = Pf::new(&cfg(), 100, exec.clone()).unwrap();
        // die Sollmenge entspricht den lesbaren Einträgen: trotzdem ersetzen
        let r = pf.sync(&set(&["1.1.1.1"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (0, 0, 1));
        assert_eq!(*table.lock().unwrap(), vec!["1.1.1.1".to_owned()]);
        assert!(exec.calls().iter().any(|c| c.args[3] == "replace"));
        // list() meldet nur die lesbaren Einträge
        table.lock().unwrap().push("junk".into());
        assert_eq!(pf.list().await.unwrap(), set(&["1.1.1.1"]));
    }

    #[test]
    fn constructor_rejects_bad_table_and_relative_path() {
        let exec: Arc<dyn Exec> = fake_pf(&[]);
        let mut c = cfg();
        c.table = "a b".into();
        assert!(Pf::new(&c, 10, exec.clone()).is_err());
        let mut c = cfg();
        c.pfctl = "pfctl".into();
        assert!(Pf::new(&c, 10, exec).is_err());
    }

    #[tokio::test]
    async fn sync_replaces_the_table_atomically_and_only_on_change() {
        let exec = fake_pf(&["9.9.9.9", "1.1.1.1"]);
        let pf = Pf::new(&cfg(), 100, exec.clone()).unwrap();
        let want = set(&["1.1.1.1", "2.2.2.0/24", "2001:db8::/64"]);
        let r = pf.sync(&want).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged, r.total), (2, 1, 1, 3));
        let calls = exec.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0].args[3], "show");
        assert_eq!(calls[1].program, "/sbin/pfctl");
        assert_eq!(
            calls[1].args,
            ["-t", "swarmblock", "-T", "replace", "-f", "-"]
        );
        assert_eq!(
            calls[1].stdin.as_deref(),
            Some("1.1.1.1\n2.2.2.0/24\n2001:db8::/64\n")
        );
        // zweiter Lauf: nur noch `show`
        pf.sync(&want).await.unwrap();
        let calls = exec.calls();
        assert_eq!(calls.len(), 3);
        assert_eq!(calls[2].args[3], "show");
        // jeder Aufruf betrifft nur die eigene Tabelle
        assert!(calls.iter().all(|c| c.args[1] == "swarmblock"));
    }

    #[tokio::test]
    async fn dry_run_only_deletes() {
        let exec = fake_pf(&["9.9.9.9", "1.1.1.1"]);
        let pf = Pf::new(&cfg(), 100, exec.clone()).unwrap();
        let r = pf.sync_dry(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (0, 1, 1));
        assert_eq!(r.would_block, set(&["2.2.2.2"]));
        let calls = exec.calls();
        assert_eq!(calls.len(), 2);
        assert_eq!(
            calls[1].args,
            ["-t", "swarmblock", "-T", "delete", "-f", "-"]
        );
        assert_eq!(calls[1].stdin.as_deref(), Some("9.9.9.9\n"));
        assert!(calls
            .iter()
            .all(|c| c.args[3] != "add" && c.args[3] != "replace"));
    }

    #[tokio::test]
    async fn apply_uses_delete_then_add() {
        let exec = fake_pf(&["9.9.9.9"]);
        let pf = Pf::new(&cfg(), 100, exec.clone()).unwrap();
        let a = pf
            .apply(
                &set(&["2.2.2.2"]).into_iter().collect::<Vec<_>>(),
                &set(&["9.9.9.9"]).into_iter().collect::<Vec<_>>(),
            )
            .await
            .unwrap();
        assert_eq!((a.added, a.removed), (1, 1));
        let acts: Vec<_> = exec.calls().iter().map(|c| c.args[3].clone()).collect();
        assert_eq!(acts, ["delete", "add"]);
    }

    #[tokio::test]
    async fn missing_table_counts_as_empty_other_errors_fail() {
        let exec = Arc::new(FakeExec::new(|c| {
            if c.args[3] == "show" {
                fail("pfctl: Table does not exist.")
            } else {
                ok("")
            }
        }));
        let pf = Pf::new(&cfg(), 100, exec.clone()).unwrap();
        assert!(pf.list().await.unwrap().is_empty());
        let r = pf.sync(&set(&["1.1.1.1"])).await.unwrap();
        assert_eq!(r.added, 1);

        let exec = Arc::new(FakeExec::new(|_| fail("pfctl: /dev/pf: Permission denied")));
        let pf = Pf::new(&cfg(), 100, exec).unwrap();
        assert!(matches!(
            pf.list().await.unwrap_err(),
            BackendError::Failed { .. }
        ));
    }

    #[tokio::test]
    async fn limit_is_enforced_before_any_call() {
        let exec = fake_pf(&[]);
        let pf = Pf::new(&cfg(), 1, exec.clone()).unwrap();
        let e = pf.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap_err();
        assert!(matches!(e, BackendError::Limit(_)));
        assert!(exec.calls().is_empty());
    }
}
