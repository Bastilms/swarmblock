//! journald-Quelle über den Subprozess `journalctl -o json --follow`.
//!
//! Der Prozess wird ohne Shell mit festen Argumenten gestartet; Unit-Namen
//! werden validiert und als einzelne Argumente (`-u <unit>`) übergeben. Beim
//! Neustart wird mit `--after-cursor=<cursor>` fortgesetzt (statt `--cursor`,
//! das den Eintrag am Cursor erneut liefern würde), sonst mit `--since=now`.
//!
//! Herkunft: die Quellkennung `journald:<unit>` stammt aus `_SYSTEMD_UNIT`
//! (von journald gesetzt, nicht vom Prozess fälschbar), nicht aus
//! `SYSLOG_IDENTIFIER`. Einträge ohne `_SYSTEMD_UNIT` oder mit anderem
//! `_TRANSPORT` als `journal`/`syslog`/`stdout` werden verworfen.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use serde_json::Value;
use time::OffsetDateTime;
use tokio::io::BufReader;
use tokio::process::Command;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use super::{read_line_limited, LineRead, LogLine, SourceTrust};
use crate::error::{ClientError, Result};
use crate::scenario::{normalize_unit, validate_unit};
use crate::state::{OffsetRecord, OffsetStore};

const MAX_JSON_LINE: usize = 256 * 1024;
const MAX_MESSAGE_LEN: usize = 16 * 1024;
const MAX_CURSOR_LEN: usize = 512;
const ALLOWED_TRANSPORTS: [&str; 3] = ["journal", "syslog", "stdout"];
const CURSOR_SAVE_EVERY: u32 = 64;

/// Konfiguration der journald-Quelle.
#[derive(Debug, Clone)]
pub struct JournaldConfig {
    /// Pfad zu `journalctl`.
    pub program: PathBuf,
    /// Zu lesende Units (leer: nicht erlaubt).
    pub units: Vec<String>,
}

impl JournaldConfig {
    /// Konfiguration mit `journalctl` unter dem absoluten Pfad `program`.
    #[must_use]
    pub fn new(units: Vec<String>, program: PathBuf) -> Self {
        Self { program, units }
    }

    /// Schlüssel für den persistierten Cursor.
    #[must_use]
    pub fn state_key(&self) -> String {
        let mut units: Vec<&str> = self.units.iter().map(|u| normalize_unit(u)).collect();
        units.sort_unstable();
        format!("journald:{}", units.join(","))
    }
}

/// Prüft einen journald-Cursor (`[A-Za-z0-9;=_-]`, ≤ 512 Zeichen).
pub fn validate_cursor(cursor: &str) -> Result<()> {
    let ok = !cursor.is_empty()
        && cursor.len() <= MAX_CURSOR_LEN
        && cursor
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b';' | b'=' | b'_' | b'-'));
    if ok {
        Ok(())
    } else {
        Err(ClientError::Invalid("invalid journald cursor"))
    }
}

/// Baut die Argumentliste für `journalctl` (ohne Programmnamen).
pub fn journalctl_args(units: &[String], cursor: Option<&str>) -> Result<Vec<String>> {
    if units.is_empty() {
        return Err(ClientError::Config("journald: no units configured".into()));
    }
    let mut args: Vec<String> = ["-o", "json", "--follow", "--no-tail", "--no-pager"]
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    match cursor {
        Some(c) => {
            validate_cursor(c)?;
            args.push(format!("--after-cursor={c}"));
        }
        None => args.push("--since=now".to_owned()),
    }
    for unit in units {
        validate_unit(unit)?;
        args.push("-u".to_owned());
        args.push(unit.clone());
    }
    Ok(args)
}

/// Geparster journald-Eintrag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JournalEntry {
    /// `MESSAGE`.
    pub message: String,
    /// `_SYSTEMD_UNIT`.
    pub unit: String,
    /// `SYSLOG_IDENTIFIER`.
    pub identifier: Option<String>,
    /// `_TRANSPORT`.
    pub transport: String,
    /// `__CURSOR`.
    pub cursor: Option<String>,
    /// `_PID`.
    pub pid: Option<String>,
    /// `_UID`.
    pub uid: Option<String>,
}

fn str_field(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    map.get(key).and_then(Value::as_str).map(str::to_owned)
}

/// Parst eine JSON-Zeile von `journalctl -o json`. `Ok(None)`: Eintrag wird
/// absichtlich ignoriert (kein String-`MESSAGE`, keine Unit, fremder Transport).
pub fn parse_journal_line(line: &str) -> Result<Option<JournalEntry>> {
    let value: Value = serde_json::from_str(line)
        .map_err(|e| ClientError::Malformed(format!("journal json: {e}")))?;
    let Some(map) = value.as_object() else {
        return Err(ClientError::Malformed("journal json: not an object".into()));
    };
    let Some(message) = str_field(map, "MESSAGE") else {
        return Ok(None);
    };
    let (Some(unit), Some(transport)) = (
        str_field(map, "_SYSTEMD_UNIT"),
        str_field(map, "_TRANSPORT"),
    ) else {
        return Ok(None);
    };
    if !ALLOWED_TRANSPORTS.contains(&transport.as_str()) || validate_unit(&unit).is_err() {
        return Ok(None);
    }
    Ok(Some(JournalEntry {
        message,
        unit,
        identifier: str_field(map, "SYSLOG_IDENTIFIER"),
        transport,
        cursor: str_field(map, "__CURSOR").filter(|c| validate_cursor(c).is_ok()),
        pid: str_field(map, "_PID"),
        uid: str_field(map, "_UID"),
    }))
}

impl JournalEntry {
    /// Wandelt den Eintrag in eine [`LogLine`]; `None` bei zu langer Meldung.
    #[must_use]
    pub fn into_log_line(self, received_at: OffsetDateTime) -> Option<LogLine> {
        if self.message.len() > MAX_MESSAGE_LEN {
            return None;
        }
        let mut fields = BTreeMap::new();
        fields.insert("_SYSTEMD_UNIT".to_owned(), self.unit.clone());
        fields.insert("_TRANSPORT".to_owned(), self.transport);
        for (k, v) in [
            ("SYSLOG_IDENTIFIER", self.identifier),
            ("_PID", self.pid),
            ("_UID", self.uid),
        ] {
            if let Some(v) = v {
                fields.insert(k.to_owned(), v);
            }
        }
        Some(LogLine {
            source_id: format!("journald:{}", normalize_unit(&self.unit)),
            text: self.message,
            fields: Some(fields),
            received_at,
            trust: SourceTrust::Journald,
        })
    }
}

/// Läuft bis `shutdown` oder bis `tx` geschlossen ist; startet `journalctl`
/// mit exponentiellem Backoff (1 s bis 60 s) neu, wenn der Prozess endet.
pub async fn run<S: OffsetStore>(
    cfg: JournaldConfig,
    store: Arc<S>,
    tx: mpsc::Sender<LogLine>,
    mut shutdown: watch::Receiver<bool>,
) -> Result<()> {
    let key = cfg.state_key();
    // Argumente einmal vorab validieren (Fehlkonfiguration früh melden).
    journalctl_args(&cfg.units, None)?;
    let mut backoff = Duration::from_secs(1);
    loop {
        let cursor = store.load_offset(&key).await?.and_then(|r| r.cursor);
        let args = journalctl_args(&cfg.units, cursor.as_deref())?;
        let started = tokio::time::Instant::now();
        match run_once(&cfg, &args, &key, store.as_ref(), &tx, &mut shutdown).await {
            Ok(true) => return Ok(()),
            Ok(false) => warn!("journalctl exited, restarting"),
            Err(e) => warn!(error = %e, "journalctl failed, restarting"),
        }
        if started.elapsed() > Duration::from_secs(60) {
            backoff = Duration::from_secs(1);
        }
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return Ok(());
                }
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(60));
    }
}

/// Ein Prozesslauf; `Ok(true)` bei Shutdown/geschlossenem Kanal.
async fn run_once<S: OffsetStore>(
    cfg: &JournaldConfig,
    args: &[String],
    key: &str,
    store: &S,
    tx: &mpsc::Sender<LogLine>,
    shutdown: &mut watch::Receiver<bool>,
) -> Result<bool> {
    let mut cmd = Command::new(&cfg.program);
    crate::enforcer::exec::sanitize_env(&mut cmd);
    let mut child = cmd
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| ClientError::Config("journalctl has no stdout".into()))?;
    let mut reader = BufReader::new(stdout);
    let mut last_cursor: Option<String> = None;
    let mut unsaved = 0u32;
    let finished = loop {
        let read = tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    break true;
                }
                continue;
            }
            r = read_line_limited(&mut reader, MAX_JSON_LINE) => r?,
        };
        match read {
            LineRead::Eof => break false,
            LineRead::TooLong => warn!("journal line too long, discarded"),
            LineRead::Line(bytes) => {
                let Ok(text) = std::str::from_utf8(&bytes) else {
                    continue;
                };
                match parse_journal_line(text) {
                    Ok(Some(entry)) => {
                        let cursor = entry.cursor.clone();
                        if let Some(line) = entry.into_log_line(OffsetDateTime::now_utc()) {
                            if tx.send(line).await.is_err() {
                                break true;
                            }
                        }
                        if cursor.is_some() {
                            last_cursor = cursor;
                            unsaved += 1;
                        }
                    }
                    Ok(None) => debug!("journal entry ignored"),
                    Err(e) => warn!(error = %e, "unparsable journal line"),
                }
                if unsaved >= CURSOR_SAVE_EVERY {
                    save_cursor(store, key, last_cursor.as_deref()).await;
                    unsaved = 0;
                }
            }
        }
    };
    if unsaved > 0 {
        save_cursor(store, key, last_cursor.as_deref()).await;
    }
    let _ = child.start_kill();
    Ok(finished)
}

async fn save_cursor<S: OffsetStore>(store: &S, key: &str, cursor: Option<&str>) {
    let Some(cursor) = cursor else { return };
    let rec = OffsetRecord {
        inode: 0,
        offset: 0,
        cursor: Some(cursor.to_owned()),
    };
    if let Err(e) = store.save_offset(key, &rec).await {
        warn!(error = %e, "cannot persist journald cursor");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = r#"{"__CURSOR":"s=abc;i=1;b=2;m=3;t=4;x=5","_TRANSPORT":"syslog","_SYSTEMD_UNIT":"sshd.service","SYSLOG_IDENTIFIER":"sshd","_PID":"812","_UID":"0","MESSAGE":"Failed password for invalid user x from 45.33.32.156 port 22 ssh2","PRIORITY":"5"}"#;

    #[test]
    fn parses_sshd_entry() {
        let e = parse_journal_line(SSHD).unwrap().unwrap();
        assert_eq!(e.unit, "sshd.service");
        assert_eq!(e.cursor.as_deref(), Some("s=abc;i=1;b=2;m=3;t=4;x=5"));
        let line = e.into_log_line(OffsetDateTime::now_utc()).unwrap();
        assert_eq!(line.source_id, "journald:sshd");
        assert_eq!(line.trust, SourceTrust::Journald);
        assert!(line.text.starts_with("Failed password"));
        let f = line.fields.unwrap();
        assert_eq!(f["SYSLOG_IDENTIFIER"], "sshd");
        assert_eq!(f["_UID"], "0");
    }

    #[test]
    fn ignores_unusable_entries() {
        // MESSAGE als Byte-Array (nicht UTF-8).
        let bin = r#"{"_TRANSPORT":"journal","_SYSTEMD_UNIT":"a.service","MESSAGE":[1,2,3]}"#;
        assert_eq!(parse_journal_line(bin).unwrap(), None);
        // Keine Unit (z. B. von beliebigem Nutzerprozess ohne Unit).
        let nounit = r#"{"_TRANSPORT":"syslog","SYSLOG_IDENTIFIER":"sshd","MESSAGE":"x"}"#;
        assert_eq!(parse_journal_line(nounit).unwrap(), None);
        // Fremder Transport (z. B. kernel/audit).
        let kern = r#"{"_TRANSPORT":"kernel","_SYSTEMD_UNIT":"a.service","MESSAGE":"x"}"#;
        assert_eq!(parse_journal_line(kern).unwrap(), None);
        assert!(parse_journal_line("not json").is_err());
        assert!(parse_journal_line("[1]").is_err());
    }

    #[test]
    fn invalid_cursor_is_dropped() {
        let l = r#"{"__CURSOR":"a b;rm","_TRANSPORT":"journal","_SYSTEMD_UNIT":"a.service","MESSAGE":"x"}"#;
        assert_eq!(parse_journal_line(l).unwrap().unwrap().cursor, None);
    }

    #[test]
    fn builds_fixed_argument_list() {
        let units = vec!["sshd.service".to_owned(), "nginx".to_owned()];
        let args = journalctl_args(&units, None).unwrap();
        assert_eq!(
            args,
            [
                "-o",
                "json",
                "--follow",
                "--no-tail",
                "--no-pager",
                "--since=now",
                "-u",
                "sshd.service",
                "-u",
                "nginx"
            ]
        );
        let args = journalctl_args(&units, Some("s=a;i=1")).unwrap();
        assert!(args.contains(&"--after-cursor=s=a;i=1".to_owned()));
        assert!(!args.iter().any(|a| a.starts_with("--since")));
    }

    #[test]
    fn rejects_dangerous_arguments() {
        assert!(journalctl_args(&[], None).is_err());
        for bad in ["--output=export", "-x", "a b", "a;b", "$(id)", ""] {
            assert!(journalctl_args(&[bad.to_owned()], None).is_err(), "{bad}");
        }
        let ok = vec!["sshd".to_owned()];
        for bad in ["a b", "x\n", ""] {
            assert!(journalctl_args(&ok, Some(bad)).is_err(), "{bad}");
        }
    }

    #[test]
    fn state_key_is_order_independent() {
        let a = JournaldConfig::new(
            vec!["b.service".into(), "a".into()],
            "/usr/bin/journalctl".into(),
        );
        assert_eq!(a.state_key(), "journald:a,b");
    }
}
