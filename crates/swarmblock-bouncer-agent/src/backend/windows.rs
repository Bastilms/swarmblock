//! Windows-Firewall-Backend.
//!
//! Die Logik (Regelaufteilung, Skript-Erzeugung, Auswertung der Ausgabe) ist
//! plattformunabhängig und wird unter Linux getestet; ausgeführt wird sie nur
//! auf Windows (`cfg(windows)` bei der Auswahl des Backends, siehe
//! [`crate::agent::build_backend`]). Getestet auf echtem Windows ist nichts.
//!
//! # Regeln
//!
//! Je Richtung gibt es Sammelregeln `swarmblock-in-0000`, `swarmblock-in-0001`,
//! … bzw. `swarmblock-out-NNNN` (Aktion `Block`, Gruppe `swarmblock`), jeweils
//! mit höchstens [`MAX_ADDRS_PER_RULE`] `RemoteAddress`-Einträgen. Nur Regeln
//! mit genau diesem Namensschema UND der Gruppe `swarmblock` gelten als eigen;
//! andere (auch solche mit Schema-Namen ohne die Gruppe) werden nie angefasst
//! und nur als Warnung gemeldet. Unbekannte `RemoteAddress`-Werte in eigenen
//! Regeln (`Any`, Bereiche, …) werden protokolliert und beim nächsten
//! Schreiben ersetzt.
//! Bestehende Einträge bleiben in ihrer Regel, neue füllen freie Plätze oder
//! eine neue Regel; leere Regeln werden gelöscht.
//!
//! # Aufruf
//!
//! `powershell.exe -NoProfile -NonInteractive -EncodedCommand <Base64 UTF-16LE>`
//! mit absolutem Pfad und geleerter Umgebung (keine Shell). Das Skript besteht
//! aus festen Bausteinen; einzige variable Teile sind Regelnamen aus
//! [`rule_name`] (Richtung + Zahl) und Adressen aus formatierten [`IpNet`]-Werten
//! (Zeichen `0-9 a-f : . /`), zusätzlich vor dem Einbau geprüft.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use async_trait::async_trait;
use ipnet::IpNet;

use super::exec::{failed, run, Exec};
use super::{diff, entry_text, parse_entry, Applied, Backend, Report};
use crate::config::{is_windows_absolute, Direction, WindowsFirewallConfig};
use crate::error::{AgentError, BackendError, Result};

/// Namenspräfix und Gruppe der eigenen Regeln.
pub const RULE_PREFIX: &str = "swarmblock";
/// Höchstzahl Adressen je Regel. Windows erlaubt mehr; die Grenze hält die
/// Kommandozeile (`-EncodedCommand`, Limit ~32 000 Zeichen) auch bei IPv6-
/// Adressen sicher darunter.
pub const MAX_ADDRS_PER_RULE: usize = 200;
/// Größe eines Skript-Stapels in Zeichen (vor UTF-16/Base64, Faktor ~2,7).
pub const SCRIPT_BUDGET: usize = 11_000;

const PS_PREAMBLE: &str = "$ErrorActionPreference = 'Stop'\n";

/// Festes Skript, das die Regeln `swarmblock-*` samt `RemoteAddress` ausgibt:
/// `R<TAB>Name<TAB>Gruppe` je Regel und `A<TAB>Name<TAB>Adresse` je Adresse.
pub const LIST_SCRIPT: &str = "$ErrorActionPreference = 'Stop'\n\
$rules = @(Get-NetFirewallRule -Name 'swarmblock-*' -ErrorAction SilentlyContinue)\n\
foreach ($r in $rules) {\n\
  $n = $r.Name\n\
  Write-Output (\"R`t\" + $n + \"`t\" + $r.Group)\n\
  $f = $r | Get-NetFirewallAddressFilter\n\
  foreach ($a in @($f.RemoteAddress)) { Write-Output (\"A`t\" + $n + \"`t\" + $a) }\n\
}\n";

/// Regelname: `swarmblock-in-0001` / `swarmblock-out-0001`.
#[must_use]
pub fn rule_name(dir: Direction, idx: usize) -> String {
    let d = match dir {
        Direction::Inbound => "in",
        Direction::Outbound => "out",
    };
    format!("{RULE_PREFIX}-{d}-{idx:04}")
}

/// Zerlegt einen eigenen Regelnamen strikt; alles andere ist fremd.
#[must_use]
pub fn parse_rule_name(name: &str) -> Option<(Direction, usize)> {
    let rest = name.strip_prefix(RULE_PREFIX)?.strip_prefix('-')?;
    let (dir, num) = if let Some(n) = rest.strip_prefix("in-") {
        (Direction::Inbound, n)
    } else {
        (Direction::Outbound, rest.strip_prefix("out-")?)
    };
    if num.len() != 4 || !num.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Some((dir, num.parse().ok()?))
}

/// Base64 (Standardalphabet, mit Padding).
#[must_use]
pub fn base64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                out.push(char::from(T[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Wert für `-EncodedCommand`: Base64 des UTF-16LE-Skripts.
#[must_use]
pub fn encode_command(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    base64(&bytes)
}

/// Argumente von `powershell.exe` für ein Skript.
#[must_use]
pub fn powershell_args(script: &str) -> Vec<String> {
    vec![
        "-NoProfile".into(),
        "-NonInteractive".into(),
        "-EncodedCommand".into(),
        encode_command(script),
    ]
}

fn safe_addr(net: &IpNet) -> std::result::Result<String, BackendError> {
    let t = entry_text(net);
    if t.bytes()
        .all(|b| b.is_ascii_hexdigit() || matches!(b, b':' | b'.' | b'/'))
    {
        Ok(t)
    } else {
        Err(BackendError::Output {
            program: "powershell".into(),
            detail: format!("refusing unexpected address text {t:?}"),
        })
    }
}

fn addr_list(nets: &BTreeSet<IpNet>) -> std::result::Result<String, BackendError> {
    let items: std::result::Result<Vec<String>, _> = nets
        .iter()
        .map(|n| safe_addr(n).map(|a| format!("'{a}'")))
        .collect();
    Ok(format!("@({})", items?.join(",")))
}

/// Eine Änderung an einer Regel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleOp {
    /// Neue Regel.
    New(Direction, usize, BTreeSet<IpNet>),
    /// `RemoteAddress` einer Regel ersetzen.
    Set(Direction, usize, BTreeSet<IpNet>),
    /// Regel löschen.
    Remove(Direction, usize),
}

impl RuleOp {
    /// PowerShell-Anweisung für diese Änderung.
    pub fn statement(&self) -> std::result::Result<String, BackendError> {
        Ok(match self {
            Self::New(d, i, nets) => {
                let n = rule_name(*d, *i);
                let dir = match d {
                    Direction::Inbound => "Inbound",
                    Direction::Outbound => "Outbound",
                };
                format!(
                    "New-NetFirewallRule -Name '{n}' -DisplayName '{n}' -Group '{RULE_PREFIX}' \
-Direction {dir} -Action Block -Profile Any -Protocol Any -Enabled True -RemoteAddress {} | Out-Null\n",
                    addr_list(nets)?
                )
            }
            Self::Set(d, i, nets) => format!(
                "Set-NetFirewallRule -Name '{}' -RemoteAddress {}\n",
                rule_name(*d, *i),
                addr_list(nets)?
            ),
            Self::Remove(d, i) => {
                format!("Remove-NetFirewallRule -Name '{}'\n", rule_name(*d, *i))
            }
        })
    }
}

/// Plant die Änderungen einer Richtung. `current`: eigene Regeln (Index →
/// Adressen). Ohne `allow_add` kommen keine neuen Adressen hinzu (Dry-Run).
#[must_use]
pub fn plan_direction(
    dir: Direction,
    current: &BTreeMap<usize, BTreeSet<IpNet>>,
    desired: &BTreeSet<IpNet>,
    allow_add: bool,
) -> Vec<RuleOp> {
    let target: BTreeSet<IpNet> = if allow_add {
        desired.clone()
    } else {
        let present: BTreeSet<IpNet> = current.values().flatten().copied().collect();
        desired.intersection(&present).copied().collect()
    };
    // Bestehende Adressen bleiben in ihrer Regel (bis zur Höchstzahl).
    let mut placed: BTreeSet<IpNet> = BTreeSet::new();
    let mut next: BTreeMap<usize, BTreeSet<IpNet>> = BTreeMap::new();
    for (idx, set) in current {
        let mut keep = BTreeSet::new();
        for n in set {
            if keep.len() < MAX_ADDRS_PER_RULE && target.contains(n) && placed.insert(*n) {
                keep.insert(*n);
            }
        }
        next.insert(*idx, keep);
    }
    // Rest auf freie Plätze, dann in neue Regeln.
    let mut pool: Vec<IpNet> = target.difference(&placed).copied().collect();
    pool.reverse();
    for set in next.values_mut() {
        while set.len() < MAX_ADDRS_PER_RULE {
            let Some(n) = pool.pop() else { break };
            set.insert(n);
        }
    }
    let mut idx = 0usize;
    while !pool.is_empty() {
        while next.contains_key(&idx) {
            idx += 1;
        }
        let mut set = BTreeSet::new();
        while set.len() < MAX_ADDRS_PER_RULE {
            let Some(n) = pool.pop() else { break };
            set.insert(n);
        }
        next.insert(idx, set);
    }
    let mut ops = Vec::new();
    for (idx, set) in &next {
        match current.get(idx) {
            Some(_) if set.is_empty() => ops.push(RuleOp::Remove(dir, *idx)),
            Some(old) if old != set => ops.push(RuleOp::Set(dir, *idx, set.clone())),
            Some(_) => {}
            None if !set.is_empty() => ops.push(RuleOp::New(dir, *idx, set.clone())),
            None => {}
        }
    }
    ops
}

/// Fasst Anweisungen zu Skripten zusammen, die jeweils unter
/// [`SCRIPT_BUDGET`] Zeichen bleiben.
pub fn batch_scripts(stmts: &[String]) -> std::result::Result<Vec<String>, BackendError> {
    let mut out = Vec::new();
    let mut cur = String::from(PS_PREAMBLE);
    for s in stmts {
        if PS_PREAMBLE.len() + s.len() > SCRIPT_BUDGET {
            return Err(BackendError::Limit(format!(
                "a single firewall statement of {} characters exceeds the script budget",
                s.len()
            )));
        }
        if cur.len() > PS_PREAMBLE.len() && cur.len() + s.len() > SCRIPT_BUDGET {
            out.push(std::mem::replace(&mut cur, String::from(PS_PREAMBLE)));
        }
        cur.push_str(s);
    }
    if cur.len() > PS_PREAMBLE.len() {
        out.push(cur);
    }
    Ok(out)
}

/// Wandelt eine Subnetzmaske (`255.255.255.0`) in die Präfixlänge.
fn mask_to_prefix(mask: &str) -> Option<u8> {
    let m: std::net::Ipv4Addr = mask.parse().ok()?;
    let bits = u32::from(m);
    let ones = bits.leading_ones();
    if bits.checked_shl(ones).unwrap_or(0) != 0 {
        return None;
    }
    u8::try_from(ones).ok()
}

/// Parst eine `RemoteAddress` aus `Get-NetFirewallAddressFilter`: Host,
/// `a.b.c.d/Maske` (IPv4) oder `adresse/Präfix`. `Any`, Bereiche und
/// Schlüsselwörter sind für eigene Regeln ein Fehler.
pub fn parse_remote_address(text: &str) -> Option<IpNet> {
    let t = text.trim();
    if let Some((addr, rest)) = t.split_once('/') {
        if rest.contains('.') {
            let ip: std::net::Ipv4Addr = addr.parse().ok()?;
            let len = mask_to_prefix(rest)?;
            return IpNet::new(ip.into(), len)
                .ok()
                .map(swarmblock_core::net::normalize_net);
        }
    }
    parse_entry(t)
}

/// Eigene Regeln: (Richtung, Index) → Adressen.
pub type OwnRules = BTreeMap<(Direction, usize), BTreeSet<IpNet>>;

/// Ergebnis von [`parse_listing`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Listing {
    /// Eigene Regeln (Richtung, Index) → erkannte Adressen.
    pub rules: OwnRules,
    /// Namen fremder Regeln (`swarmblock-*`, aber nicht nach Schema und
    /// Gruppe `swarmblock`).
    pub foreign: BTreeSet<String>,
    /// Eigene Regeln mit unbekannten `RemoteAddress`-Werten; sie werden beim
    /// nächsten Schreiben neu gesetzt.
    pub dirty: BTreeSet<(Direction, usize)>,
    /// Die unbekannten Werte (gekürzt, für das Log).
    pub unknown_addresses: Vec<String>,
}

/// Wertet die Ausgabe von [`LIST_SCRIPT`] aus. Eigen ist nur, was dem
/// Namensschema entspricht und die Gruppe [`RULE_PREFIX`] trägt. Unbekannte
/// Adresswerte in eigenen Regeln sind kein Fehler (sonst bliebe der Abgleich
/// dauerhaft blockiert), sondern werden gemerkt ([`Listing::dirty`]).
pub fn parse_listing(out: &str) -> std::result::Result<Listing, BackendError> {
    let bad = |d: String| BackendError::Output {
        program: "powershell".into(),
        detail: d,
    };
    let mut l = Listing::default();
    for line in out.lines() {
        let line = line.trim_end_matches('\r');
        if line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.as_slice() {
            ["R", name] | ["R", name, _] => {
                let group = parts.get(2).copied().unwrap_or("");
                match parse_rule_name(name) {
                    Some(k) if group == RULE_PREFIX => {
                        l.rules.entry(k).or_default();
                    }
                    _ => {
                        l.foreign.insert((*name).to_owned());
                    }
                }
            }
            ["A", name, addr] => {
                // Adressen fremder Regeln und unbekannter Namen bleiben außen vor.
                let Some(k) = parse_rule_name(name).filter(|k| l.rules.contains_key(k)) else {
                    continue;
                };
                if let Some(net) = parse_remote_address(addr) {
                    l.rules.entry(k).or_default().insert(net);
                } else {
                    l.dirty.insert(k);
                    l.unknown_addresses.push(format!(
                        "{name}: {}",
                        addr.chars().take(60).collect::<String>()
                    ));
                }
            }
            _ => return Err(bad(format!("unexpected line {line:?}"))),
        }
    }
    Ok(l)
}

/// Windows-Firewall-Backend.
pub struct WindowsFirewall {
    powershell: String,
    directions: Vec<Direction>,
    max_entries: usize,
    exec: Arc<dyn Exec>,
}

impl WindowsFirewall {
    /// Neues Backend; prüft den Pfad.
    pub fn new(
        cfg: &WindowsFirewallConfig,
        max_entries: usize,
        exec: Arc<dyn Exec>,
    ) -> Result<Self> {
        if !is_windows_absolute(&cfg.powershell) {
            return Err(AgentError::Config(format!(
                "powershell must be an absolute path (got {:?})",
                cfg.powershell
            )));
        }
        if cfg.directions.is_empty() {
            return Err(AgentError::Config("directions must not be empty".into()));
        }
        Ok(Self {
            powershell: cfg.powershell.clone(),
            directions: cfg.directions.clone(),
            max_entries,
            exec,
        })
    }

    async fn script(
        &self,
        script: &str,
        action: &str,
    ) -> std::result::Result<String, BackendError> {
        let args = powershell_args(script);
        let refs: Vec<&str> = args.iter().map(String::as_str).collect();
        let out = run(self.exec.as_ref(), &self.powershell, &refs, None).await?;
        if out.success() {
            Ok(out.stdout)
        } else {
            Err(failed(&self.powershell, action, &out))
        }
    }

    async fn read_rules(&self) -> std::result::Result<Listing, BackendError> {
        let out = self.script(LIST_SCRIPT, "list rules").await?;
        let l = parse_listing(&out)?;
        if !l.foreign.is_empty() {
            tracing::warn!(
                "{} firewall rule(s) named swarmblock-* are not ours (wrong name scheme or group) and are left alone: {:?}",
                l.foreign.len(),
                l.foreign.iter().take(5).collect::<Vec<_>>()
            );
        }
        if !l.unknown_addresses.is_empty() {
            tracing::warn!(
                "{} unknown RemoteAddress value(s) in our own rules ({:?}); the rules are rewritten with the next change",
                l.unknown_addresses.len(),
                l.unknown_addresses.iter().take(3).collect::<Vec<_>>()
            );
        }
        Ok(l)
    }

    /// Schreibt die Änderungen auf Grundlage eines gelesenen Listings.
    async fn apply_to(
        &self,
        listing: &Listing,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> std::result::Result<Applied, BackendError> {
        let rules = &listing.rules;
        let mut desired: BTreeSet<IpNet> = rules.values().flatten().copied().collect();
        for r in remove {
            desired.remove(r);
        }
        desired.extend(add.iter().copied());
        let mut ops = Vec::new();
        // Regeln nicht (mehr) konfigurierter Richtungen sind eigen und werden entfernt.
        for ((dir, idx), _) in rules
            .iter()
            .filter(|((d, _), _)| !self.directions.contains(d))
        {
            ops.push(RuleOp::Remove(*dir, *idx));
        }
        for dir in &self.directions {
            let current: BTreeMap<usize, BTreeSet<IpNet>> = rules
                .iter()
                .filter(|((d, _), _)| d == dir)
                .map(|((_, i), s)| (*i, s.clone()))
                .collect();
            let planned = plan_direction(*dir, &current, &desired, !add.is_empty());
            // Eigene Regeln mit unbekannten Adressen werden auch ohne
            // Differenz der erkannten Adressen neu gesetzt.
            let covered: BTreeSet<usize> = planned
                .iter()
                .map(|op| match op {
                    RuleOp::New(_, i, _) | RuleOp::Set(_, i, _) | RuleOp::Remove(_, i) => *i,
                })
                .collect();
            for (d, i) in &listing.dirty {
                if d == dir && !covered.contains(i) {
                    match current.get(i) {
                        Some(set) if !set.is_empty() => {
                            ops.push(RuleOp::Set(*dir, *i, set.clone()));
                        }
                        Some(_) => ops.push(RuleOp::Remove(*dir, *i)),
                        None => {}
                    }
                }
            }
            ops.extend(planned);
        }
        let stmts: std::result::Result<Vec<String>, _> =
            ops.iter().map(RuleOp::statement).collect();
        for script in batch_scripts(&stmts?)? {
            self.script(&script, "update rules").await?;
        }
        Ok(Applied {
            added: add.len(),
            removed: remove.len(),
        })
    }
}

#[async_trait]
impl Backend for WindowsFirewall {
    fn kind(&self) -> &'static str {
        "windows_firewall"
    }

    fn max_entries(&self) -> usize {
        self.max_entries
    }

    async fn list(&self) -> std::result::Result<BTreeSet<IpNet>, BackendError> {
        Ok(self
            .read_rules()
            .await?
            .rules
            .into_values()
            .flatten()
            .collect())
    }

    async fn apply(
        &self,
        add: &[IpNet],
        remove: &[IpNet],
    ) -> std::result::Result<Applied, BackendError> {
        let listing = self.read_rules().await?;
        self.apply_to(&listing, add, remove).await
    }

    /// Wie der Standardabgleich, liest die Regeln aber nur einmal und schreibt
    /// auch ohne Differenz, wenn eigene Regeln unbekannte Adressen enthalten.
    async fn sync(&self, desired: &BTreeSet<IpNet>) -> std::result::Result<Report, BackendError> {
        if desired.len() > self.max_entries {
            return Err(BackendError::Limit(format!(
                "{} desired entries exceed the limit of {}",
                desired.len(),
                self.max_entries
            )));
        }
        let listing = self.read_rules().await?;
        let current: BTreeSet<IpNet> = listing.rules.values().flatten().copied().collect();
        let d = diff(&current, desired);
        let done = if d.add.is_empty() && d.remove.is_empty() && listing.dirty.is_empty() {
            Applied::default()
        } else {
            self.apply_to(&listing, &d.add, &d.remove).await?
        };
        Ok(Report {
            added: done.added,
            removed: done.removed,
            unchanged: d.unchanged,
            total: d.unchanged + done.added + (d.remove.len() - done.removed.min(d.remove.len())),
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

    fn many(n: usize) -> BTreeSet<IpNet> {
        (0..n)
            .map(|i| {
                parse_entry(&format!(
                    "10.{}.{}.{}",
                    (i >> 16) & 255,
                    (i >> 8) & 255,
                    i & 255
                ))
                .unwrap()
            })
            .collect()
    }

    fn decode_b64(s: &str) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buf = 0u32;
        let mut bits = 0;
        for c in s.bytes().filter(|c| *c != b'=') {
            let v = match c {
                b'A'..=b'Z' => c - b'A',
                b'a'..=b'z' => c - b'a' + 26,
                b'0'..=b'9' => c - b'0' + 52,
                b'+' => 62,
                b'/' => 63,
                _ => panic!("bad base64"),
            };
            buf = (buf << 6) | u32::from(v);
            bits += 6;
            if bits >= 8 {
                bits -= 8;
                out.push(u8::try_from((buf >> bits) & 0xff).unwrap());
            }
        }
        out
    }

    fn decode_script(arg: &str) -> String {
        let bytes = decode_b64(arg);
        let units: Vec<u16> = bytes
            .chunks(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .collect();
        String::from_utf16(&units).unwrap()
    }

    #[test]
    fn base64_known_vectors() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
        assert_eq!(decode_script(&encode_command("Get-X 'ä'\n")), "Get-X 'ä'\n");
    }

    #[test]
    fn rule_names_roundtrip_and_foreign_names_are_rejected() {
        assert_eq!(rule_name(Direction::Inbound, 7), "swarmblock-in-0007");
        assert_eq!(
            parse_rule_name("swarmblock-out-0012"),
            Some((Direction::Outbound, 12))
        );
        for bad in [
            "swarmblock-in-7",
            "swarmblock-in-0001x",
            "swarmblock-both-0001",
            "swarmblock-in-00 1",
            "swarmblock-",
            "other-in-0001",
            "swarmblock-in-+001",
        ] {
            assert_eq!(parse_rule_name(bad), None, "{bad}");
        }
    }

    #[test]
    fn plan_splits_into_rules_of_at_most_the_limit() {
        let want = many(MAX_ADDRS_PER_RULE * 2 + 5);
        assert_eq!(want.len(), MAX_ADDRS_PER_RULE * 2 + 5);
        let ops = plan_direction(Direction::Inbound, &BTreeMap::new(), &want, true);
        assert_eq!(ops.len(), 3);
        let mut seen = BTreeSet::new();
        for (i, op) in ops.iter().enumerate() {
            let RuleOp::New(Direction::Inbound, idx, nets) = op else {
                panic!("expected New, got {op:?}");
            };
            assert_eq!(*idx, i);
            assert!(nets.len() <= MAX_ADDRS_PER_RULE);
            seen.extend(nets.iter().copied());
        }
        assert_eq!(seen, want);
    }

    #[test]
    fn plan_keeps_existing_entries_in_place() {
        let mut cur = BTreeMap::new();
        cur.insert(0, set(&["1.1.1.1", "2.2.2.2"]));
        cur.insert(1, set(&["3.3.3.3"]));
        // 2.2.2.2 entfällt, 4.4.4.4 kommt hinzu
        let ops = plan_direction(
            Direction::Inbound,
            &cur,
            &set(&["1.1.1.1", "3.3.3.3", "4.4.4.4"]),
            true,
        );
        assert_eq!(
            ops,
            vec![RuleOp::Set(
                Direction::Inbound,
                0,
                set(&["1.1.1.1", "4.4.4.4"])
            )]
        );
        // Regel 1 wird leer → gelöscht
        let ops = plan_direction(
            Direction::Inbound,
            &cur,
            &set(&["1.1.1.1", "2.2.2.2"]),
            true,
        );
        assert_eq!(ops, vec![RuleOp::Remove(Direction::Inbound, 1)]);
        // nichts zu tun
        assert!(plan_direction(
            Direction::Inbound,
            &cur,
            &set(&["1.1.1.1", "2.2.2.2", "3.3.3.3"]),
            true
        )
        .is_empty());
    }

    #[test]
    fn plan_without_add_never_introduces_new_entries() {
        let mut cur = BTreeMap::new();
        cur.insert(0, set(&["1.1.1.1", "2.2.2.2"]));
        let ops = plan_direction(
            Direction::Inbound,
            &cur,
            &set(&["1.1.1.1", "9.9.9.9"]),
            false,
        );
        assert_eq!(
            ops,
            vec![RuleOp::Set(Direction::Inbound, 0, set(&["1.1.1.1"]))]
        );
        let ops = plan_direction(Direction::Inbound, &cur, &set(&["9.9.9.9"]), false);
        assert_eq!(ops, vec![RuleOp::Remove(Direction::Inbound, 0)]);
    }

    #[test]
    fn statements_are_fixed_templates_with_validated_values() {
        let s = RuleOp::New(
            Direction::Outbound,
            3,
            set(&["1.2.3.4", "10.0.0.0/8", "2001:db8::/32"]),
        )
        .statement()
        .unwrap();
        assert_eq!(
            s,
            "New-NetFirewallRule -Name 'swarmblock-out-0003' -DisplayName 'swarmblock-out-0003' \
-Group 'swarmblock' -Direction Outbound -Action Block -Profile Any -Protocol Any -Enabled True \
-RemoteAddress @('1.2.3.4','10.0.0.0/8','2001:db8::/32') | Out-Null\n"
        );
        assert_eq!(
            RuleOp::Set(Direction::Inbound, 1, set(&["1.2.3.4"]))
                .statement()
                .unwrap(),
            "Set-NetFirewallRule -Name 'swarmblock-in-0001' -RemoteAddress @('1.2.3.4')\n"
        );
        assert_eq!(
            RuleOp::Remove(Direction::Inbound, 1).statement().unwrap(),
            "Remove-NetFirewallRule -Name 'swarmblock-in-0001'\n"
        );
    }

    #[test]
    fn injection_attempts_never_reach_a_script() {
        // Fremdtext lässt sich nicht als `IpNet` darstellen.
        for evil in [
            "1.2.3.4'; Remove-NetFirewallRule *; '",
            "1.2.3.4\"; calc; \"",
            "1.2.3.4 | calc",
            "$(calc)",
            "`n calc",
            "1.2.3.4,0.0.0.0/0",
        ] {
            assert!(parse_entry(evil).is_none(), "{evil}");
            assert!(parse_remote_address(evil).is_none(), "{evil}");
        }
        // Und die Ausgabe des Listings mit Fremdtext wird abgewiesen.
        let evil_listing =
            "R\tswarmblock-in-0000\tswarmblock\nA\tswarmblock-in-0000\t1.2.3.4'; calc; '\n";
        let l = parse_listing(evil_listing).unwrap();
        assert!(l.rules[&(Direction::Inbound, 0)].is_empty());
        assert!(l.dirty.contains(&(Direction::Inbound, 0)));
        // Alle erzeugten Skripte enthalten nur Zeichen aus den festen Vorlagen.
        let st = RuleOp::New(Direction::Inbound, 0, many(MAX_ADDRS_PER_RULE))
            .statement()
            .unwrap();
        assert!(st
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || " -@(),'./:\n|".contains(c)));
    }

    #[test]
    fn scripts_are_batched_below_the_command_line_limit() {
        let stmts: Vec<String> = (0..60)
            .map(|i| {
                RuleOp::New(Direction::Inbound, i, many(MAX_ADDRS_PER_RULE))
                    .statement()
                    .unwrap()
            })
            .collect();
        let scripts = batch_scripts(&stmts).unwrap();
        assert!(scripts.len() > 1);
        for s in &scripts {
            assert!(s.len() <= SCRIPT_BUDGET);
            assert!(s.starts_with("$ErrorActionPreference = 'Stop'"));
            let arg = powershell_args(s).pop().unwrap();
            assert!(arg.len() < 30_000, "{}", arg.len());
        }
        assert_eq!(
            scripts
                .iter()
                .map(|s| s.matches("New-NetFirewallRule").count())
                .sum::<usize>(),
            60
        );
        // Worst case: volle IPv6-Adressen mit Präfix passen in eine Regel.
        let v6: BTreeSet<IpNet> = (0..MAX_ADDRS_PER_RULE)
            .map(|i| {
                format!("2001:db8:abcd:ef{i:02x}:1234:5678:9abc:def0/128")
                    .parse()
                    .unwrap()
            })
            .collect();
        let st = RuleOp::New(Direction::Outbound, 9999, v6)
            .statement()
            .unwrap();
        assert!(batch_scripts(&[st]).is_ok());
        // Eine einzelne, zu große Anweisung wird abgewiesen.
        assert!(batch_scripts(&["x".repeat(SCRIPT_BUDGET)]).is_err());
    }

    #[test]
    fn listing_parsing_handles_windows_formats() {
        let out = "R\tswarmblock-in-0000\tswarmblock\r\n\
A\tswarmblock-in-0000\t1.2.3.4\r\n\
A\tswarmblock-in-0000\t10.0.0.0/255.0.0.0\r\n\
A\tswarmblock-in-0000\t2001:db8::/32\r\n\
R\tswarmblock-in-0001\tswarmblock\r\n\
R\tswarmblock-evil\t\r\n\
A\tswarmblock-evil\tAny\r\n";
        let l = parse_listing(out).unwrap();
        assert_eq!(l.foreign.len(), 1);
        assert!(l.dirty.is_empty());
        assert_eq!(
            l.rules[&(Direction::Inbound, 0)],
            set(&["1.2.3.4", "10.0.0.0/8", "2001:db8::/32"])
        );
        assert!(l.rules[&(Direction::Inbound, 1)].is_empty());
        assert_eq!(l.rules.len(), 2);
        // `Any`/Bereiche in eigener Regel: kein Fehler, die Regel wird neu gesetzt
        for bad in [
            "Any",
            "1.2.3.4-1.2.3.9",
            "LocalSubnet",
            "10.0.0.0/255.0.255.0",
        ] {
            let t = format!(
                "R\tswarmblock-in-0000\tswarmblock\nA\tswarmblock-in-0000\t1.1.1.1\nA\tswarmblock-in-0000\t{bad}\n"
            );
            let l = parse_listing(&t).unwrap();
            assert_eq!(
                l.rules[&(Direction::Inbound, 0)],
                set(&["1.1.1.1"]),
                "{bad}"
            );
            assert!(l.dirty.contains(&(Direction::Inbound, 0)), "{bad}");
            assert_eq!(l.unknown_addresses.len(), 1);
        }
        assert!(parse_listing("garbage\n").is_err());
    }

    #[test]
    fn rules_with_schema_names_but_without_our_group_are_foreign() {
        let out = "R\tswarmblock-in-0000\tOtherGroup\nA\tswarmblock-in-0000\tAny\n\
R\tswarmblock-in-0001\t\nA\tswarmblock-in-0001\t9.9.9.9\n\
R\tswarmblock-in-0002\tswarmblock\nA\tswarmblock-in-0002\t1.1.1.1\n";
        let l = parse_listing(out).unwrap();
        assert_eq!(l.foreign.len(), 2);
        assert_eq!(l.rules.len(), 1);
        assert_eq!(l.rules[&(Direction::Inbound, 2)], set(&["1.1.1.1"]));
        assert!(l.dirty.is_empty());
    }

    #[tokio::test]
    async fn unknown_addresses_in_own_rules_are_replaced_on_the_next_sync() {
        let exec = fake(
            "R\tswarmblock-in-0000\tswarmblock\nA\tswarmblock-in-0000\t1.1.1.1\nA\tswarmblock-in-0000\tAny\n\
R\tswarmblock-in-0001\tswarmblock\nA\tswarmblock-in-0001\tLocalSubnet\n\
R\tswarmblock-in-0002\tOther\nA\tswarmblock-in-0002\tAny\n",
        );
        let fw = WindowsFirewall::new(&cfg(vec![Direction::Inbound]), 1000, exec.clone()).unwrap();
        // Sollmenge = erkannte Menge: ohne Differenz würde nichts geschrieben,
        // wegen der unbekannten Werte werden die Regeln trotzdem neu gesetzt.
        let r = fw.sync(&set(&["1.1.1.1"])).await.unwrap();
        assert_eq!((r.added, r.removed, r.unchanged), (0, 0, 1));
        let scripts = scripts_of(&exec);
        assert_eq!(scripts.len(), 2);
        let w = &scripts[1];
        assert!(w.contains(
            "Set-NetFirewallRule -Name 'swarmblock-in-0000' -RemoteAddress @('1.1.1.1')"
        ));
        assert!(w.contains("Remove-NetFirewallRule -Name 'swarmblock-in-0001'"));
        assert!(!w.contains("swarmblock-in-0002"));
    }

    fn cfg(dirs: Vec<Direction>) -> WindowsFirewallConfig {
        WindowsFirewallConfig {
            powershell: r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe".into(),
            directions: dirs,
        }
    }

    /// Attrappe: antwortet auf das Listing mit `listing`, nimmt Skripte an.
    fn fake(listing: &'static str) -> Arc<FakeExec> {
        Arc::new(FakeExec::new(move |c| {
            let script = decode_script(c.args.last().unwrap());
            if script == LIST_SCRIPT {
                ok(listing)
            } else if script.contains("Fail-Me") {
                fail("x")
            } else {
                ok("")
            }
        }))
    }

    fn scripts_of(exec: &FakeExec) -> Vec<String> {
        exec.calls()
            .iter()
            .map(|c| decode_script(c.args.last().unwrap()))
            .collect()
    }

    #[tokio::test]
    async fn sync_creates_rules_per_direction_with_fixed_invocation() {
        let exec = fake("");
        let fw = WindowsFirewall::new(
            &cfg(vec![Direction::Inbound, Direction::Outbound]),
            1000,
            exec.clone(),
        )
        .unwrap();
        let r = fw.sync(&set(&["1.2.3.4", "5.6.7.0/24"])).await.unwrap();
        assert_eq!((r.added, r.removed), (2, 0));
        // Lesen, ein Schreib-Stapel
        let calls = exec.calls();
        assert_eq!(calls.len(), 2);
        for c in &calls {
            assert_eq!(
                c.program,
                r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe"
            );
            assert_eq!(
                &c.args[..3],
                ["-NoProfile", "-NonInteractive", "-EncodedCommand"]
            );
            assert_eq!(c.args.len(), 4);
            assert!(c.stdin.is_none());
        }
        let s = &scripts_of(&exec)[1];
        assert!(s.contains("-Name 'swarmblock-in-0000'") && s.contains("-Direction Inbound"));
        assert!(s.contains("-Name 'swarmblock-out-0000'") && s.contains("-Direction Outbound"));
        assert!(s.contains("@('1.2.3.4','5.6.7.0/24')"));
    }

    #[tokio::test]
    async fn dry_run_only_shrinks_or_removes() {
        let exec = fake(
            "R\tswarmblock-in-0000\tswarmblock\nA\tswarmblock-in-0000\t1.1.1.1\nA\tswarmblock-in-0000\t9.9.9.9\n\
R\tswarmblock-in-0001\tswarmblock\nA\tswarmblock-in-0001\t8.8.8.8\n",
        );
        let fw = WindowsFirewall::new(&cfg(vec![Direction::Inbound]), 1000, exec.clone()).unwrap();
        let r = fw.sync_dry(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap();
        assert_eq!((r.added, r.removed), (0, 2));
        assert_eq!(r.would_block, set(&["2.2.2.2"]));
        let scripts = scripts_of(&exec);
        assert_eq!(scripts.len(), 3);
        let w = &scripts[2];
        assert!(w.contains(
            "Set-NetFirewallRule -Name 'swarmblock-in-0000' -RemoteAddress @('1.1.1.1')"
        ));
        assert!(w.contains("Remove-NetFirewallRule -Name 'swarmblock-in-0001'"));
        assert!(!w.contains("New-NetFirewallRule") && !w.contains("2.2.2.2"));
    }

    #[tokio::test]
    async fn rules_of_unconfigured_directions_are_removed_and_foreign_rules_ignored() {
        let exec = fake(
            "R\tswarmblock-out-0000\tswarmblock\nA\tswarmblock-out-0000\t1.1.1.1\nR\tswarmblock-manual\nA\tswarmblock-manual\tAny\n\
R\tswarmblock-in-0000\tswarmblock\nA\tswarmblock-in-0000\t1.1.1.1\n",
        );
        let fw = WindowsFirewall::new(&cfg(vec![Direction::Inbound]), 1000, exec.clone()).unwrap();
        fw.apply(&[], &set(&["9.9.9.9"]).into_iter().collect::<Vec<_>>())
            .await
            .unwrap();
        let scripts = scripts_of(&exec);
        let w = scripts.last().unwrap();
        assert!(w.contains("Remove-NetFirewallRule -Name 'swarmblock-out-0000'"));
        assert!(!w.contains("swarmblock-manual"));
        assert!(!w.contains("swarmblock-in-0000"));
    }

    #[tokio::test]
    async fn failures_surface_and_limit_applies() {
        let exec = Arc::new(FakeExec::new(|_| fail("Access is denied")));
        let fw = WindowsFirewall::new(&cfg(vec![Direction::Inbound]), 1, exec).unwrap();
        assert!(matches!(
            fw.list().await.unwrap_err(),
            BackendError::Failed { .. }
        ));
        assert!(matches!(
            fw.sync(&set(&["1.1.1.1", "2.2.2.2"])).await.unwrap_err(),
            BackendError::Limit(_)
        ));
        let exec: Arc<dyn Exec> = fake("");
        let mut c = cfg(vec![Direction::Inbound]);
        c.powershell = "powershell.exe".into();
        assert!(WindowsFirewall::new(&c, 1, exec).is_err());
    }
}
