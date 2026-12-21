//! Datei-Tailer mit Rotations-/Truncate-Erkennung und persistenten Offsets.
//!
//! * Geöffnet wird mit `O_NOFOLLOW|O_NONBLOCK` (Symlinks werden abgelehnt,
//!   FIFOs blockieren nicht); danach werden per `fstat` am Handle nur reguläre
//!   Dateien akzeptiert.
//! * `SourceTrust::LocalFile` nur, wenn root oder die eigene Prozess-UID
//!   Eigentümer ist und weder `g+w` noch `o+w` gesetzt ist; sonst wird die
//!   Datei weiter gelesen, aber mit [`SourceTrust::LocalFileUntrusted`]
//!   markiert (keine lokale Sofortsperre) und die Begründung protokolliert.
//! * Erster Start ohne gespeicherten Offset: Lesebeginn am Dateiende (keine
//!   Wiedergabe alter Logs). Erscheint die Datei erst später, oder wechselt der
//!   Inode (Rotation), wird die neue Datei ab Anfang gelesen; der Rest der alten
//!   Datei wird vorher noch ausgelesen (eine unterbrochene letzte Zeile ohne
//!   `\n` geht dabei verloren). Wechselte der Inode während das Programm stand,
//!   wird ebenfalls ab Anfang der neuen Datei gelesen. Ist die Datei kleiner als
//!   der Offset (Truncate), geht es bei 0 weiter.
//! * Zeilen länger als `max_line_len` werden verworfen (Warnung, Zähler). Im
//!   CRI-Format wird dabei auch der Assembler informiert: eine überlange
//!   Rohzeile (`P`-Teil) setzt ihren Strom in den Verwerfen-Zustand, sodass
//!   alle Teile bis einschließlich des nächsten `F` entfallen und der Rest
//!   nie als eigenständige Zeile erscheint.
//! * Im CRI-Format gilt der Zeitstempel der Zeile als Ereigniszeit (nicht die
//!   Lesezeit); Zeilen älter als `max_line_age` werden verworfen und gezählt,
//!   Zeitstempel weiter als 60 s in der Zukunft durch die Lesezeit ersetzt.
//! * Der persistierte Offset zeigt hinter die letzte vollständige Zeile.

use std::collections::BTreeMap;
use std::io::SeekFrom;
use std::os::unix::fs::MetadataExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use notify::{RecursiveMode, Watcher};
use time::OffsetDateTime;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};
use tokio::sync::{mpsc, watch};
use tracing::warn;

use super::cri::CriAssembler;
use super::{effective_time, LogLine, SourceTrust, DEFAULT_MAX_LINE_AGE};
use crate::error::{ClientError, Result};
use crate::state::{OffsetRecord, OffsetStore};

const READ_CHUNK: usize = 64 * 1024;
/// Obergrenze für den CRI-Zeilenkopf (`<ts> stderr P `).
const CRI_HEAD_MAX: usize = 64;
const MAX_BYTES_PER_POLL: u64 = 8 * 1024 * 1024;

/// Konfiguration des Tailers.
#[derive(Debug, Clone)]
pub struct FileTailerConfig {
    /// Pfad der Logdatei (absolut).
    pub path: PathBuf,
    /// Maximale Zeilenlänge in Bytes.
    pub max_line_len: usize,
    /// Fallback-Intervall, falls `notify` keine Ereignisse liefert.
    pub poll_interval: Duration,
    /// Abweichende Quellkennung (Standard: `file:<pfad>`); der Offset-Schlüssel
    /// bleibt `file:<pfad>`.
    pub source_id: Option<String>,
    /// Feste Vertrauensstufe statt der aus Eigentümer/Rechten abgeleiteten
    /// (Container-Logs: [`SourceTrust::Container`]).
    pub trust: Option<SourceTrust>,
    /// Datei im CRI-Format (`<ts> <stream> <F|P> <text>`, siehe
    /// [`super::cri`]); sonst Rohtext.
    pub cri: bool,
    /// Ohne gespeicherten Offset am Dateianfang beginnen (für Dateien, die
    /// erst nach dem Start entstanden sind) statt am Ende.
    pub from_start: bool,
    /// Höchstalter einer CRI-Zeile (nach deren Zeitstempel); ältere werden
    /// verworfen. Ohne Wirkung für Rohtext-Dateien.
    pub max_line_age: Duration,
}

impl FileTailerConfig {
    /// Standardwerte: 8 KiB Zeilenlimit, 1 s Fallback-Intervall.
    #[must_use]
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            max_line_len: 8192,
            poll_interval: Duration::from_secs(1),
            source_id: None,
            trust: None,
            cri: false,
            from_start: false,
            max_line_age: DEFAULT_MAX_LINE_AGE,
        }
    }
}

/// Tailer für eine Datei.
pub struct FileTailer<S: OffsetStore> {
    cfg: FileTailerConfig,
    store: Arc<S>,
    key: String,
    source_id: String,
    file: Option<File>,
    inode: u64,
    trust: SourceTrust,
    read_pos: u64,
    committed: u64,
    saved: Option<(u64, u64)>,
    partial: Vec<u8>,
    discarding: bool,
    initialized: bool,
    more_pending: bool,
    dropped_too_long: u64,
    dropped_too_old: u64,
    cri: Option<CriAssembler>,
}

struct Opened {
    file: File,
    inode: u64,
    len: u64,
    trust: SourceTrust,
}

/// Vertrauensstufe aus Eigentümer und Rechten: `LocalFile` nur, wenn root oder
/// die eigene Prozess-UID Eigentümer ist und weder `g+w` noch `o+w` gesetzt ist.
fn trust_for(path: &std::path::Path, meta: &std::fs::Metadata) -> SourceTrust {
    let (uid, mode) = (meta.uid(), meta.mode());
    let euid = crate::fsutil::process_euid();
    let reason = if uid != 0 && uid != euid {
        Some(format!("owned by uid {uid} (not root or uid {euid})"))
    } else if mode & 0o022 != 0 {
        Some(format!(
            "group- or world-writable (mode {:o})",
            mode & 0o7777
        ))
    } else {
        None
    };
    match reason {
        None => SourceTrust::LocalFile,
        Some(why) => {
            warn!(path = %path.display(), "log file {why}: reduced trust, no immediate blocks");
            SourceTrust::LocalFileUntrusted
        }
    }
}

async fn open_regular(path: &std::path::Path) -> Result<Option<Opened>> {
    // O_NOFOLLOW: kein Folgen von Symlinks; O_NONBLOCK: das Öffnen eines FIFOs
    // blockiert nicht. Danach per fstat am Handle nur reguläre Dateien.
    let file = match File::options()
        .read(true)
        .custom_flags(crate::fsutil::o_nofollow_nonblock())
        .open(path)
        .await
    {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) if e.raw_os_error() == Some(rustix::io::Errno::LOOP.raw_os_error()) => {
            return Err(ClientError::Config(format!(
                "{} is a symlink, not a regular file (symlinks are not followed)",
                path.display()
            )))
        }
        Err(e) => return Err(e.into()),
    };
    let meta = file.metadata().await?;
    if !meta.is_file() {
        return Err(ClientError::Config(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    let trust = trust_for(path, &meta);
    Ok(Some(Opened {
        file,
        inode: meta.ino(),
        len: meta.len(),
        trust,
    }))
}

impl<S: OffsetStore> FileTailer<S> {
    /// Erzeugt einen Tailer (öffnet erst beim ersten `poll_once`).
    #[must_use]
    pub fn new(cfg: FileTailerConfig, store: Arc<S>) -> Self {
        let key = format!("file:{}", cfg.path.display());
        let cri = cfg.cri.then(|| CriAssembler::new(cfg.max_line_len));
        Self {
            source_id: cfg.source_id.clone().unwrap_or_else(|| key.clone()),
            key,
            cfg,
            store,
            file: None,
            inode: 0,
            trust: SourceTrust::LocalFile,
            read_pos: 0,
            committed: 0,
            saved: None,
            partial: Vec::new(),
            discarding: false,
            initialized: false,
            more_pending: false,
            dropped_too_long: 0,
            dropped_too_old: 0,
            cri,
        }
    }

    /// Anzahl wegen Überlänge verworfener Zeilen.
    #[must_use]
    pub fn dropped_too_long(&self) -> u64 {
        self.dropped_too_long
    }

    /// Anzahl wegen zu hohen Alters (Zeitstempel) verworfener Zeilen.
    #[must_use]
    pub fn dropped_too_old(&self) -> u64 {
        self.dropped_too_old
    }

    async fn attach(&mut self, opened: Opened, start: u64) -> Result<()> {
        let Opened {
            mut file,
            inode,
            trust,
            ..
        } = opened;
        file.seek(SeekFrom::Start(start)).await?;
        self.file = Some(file);
        self.inode = inode;
        self.trust = self.cfg.trust.unwrap_or(trust);
        self.read_pos = start;
        self.committed = start;
        self.reset_line_state();
        Ok(())
    }

    /// Größte rohe Zeile; im CRI-Format kommt der Kopf (Zeitstempel, Strom,
    /// Marker) hinzu, das Limit des Textes prüft der Assembler.
    fn raw_limit(&self) -> usize {
        self.cfg.max_line_len + if self.cfg.cri { CRI_HEAD_MAX } else { 0 }
    }

    fn reset_line_state(&mut self) {
        self.partial.clear();
        self.discarding = false;
        if let Some(c) = &mut self.cri {
            c.reset();
        }
    }

    async fn initialize(&mut self) -> Result<()> {
        match open_regular(&self.cfg.path).await? {
            None => {}
            Some(opened) => {
                let start = match self.store.load_offset(&self.key).await? {
                    Some(r) if r.inode == opened.inode && r.offset <= opened.len => r.offset,
                    Some(_) => 0,
                    None if self.cfg.from_start => 0,
                    None => opened.len,
                };
                self.attach(opened, start).await?;
            }
        }
        self.initialized = true;
        Ok(())
    }

    /// Liest alle neu hinzugekommenen vollständigen Zeilen.
    pub async fn poll_once(&mut self) -> Result<Vec<LogLine>> {
        if !self.initialized {
            self.initialize().await?;
        }
        let mut out = Vec::new();
        self.more_pending = false;
        match tokio::fs::symlink_metadata(&self.cfg.path).await {
            Ok(m) if m.is_file() => {
                if self.file.is_some() && m.ino() != self.inode {
                    // Rotation: Rest der alten Datei lesen, dann neue ab Anfang.
                    self.read_available(&mut out).await?;
                    self.file = None;
                }
                if self.file.is_none() {
                    if let Some(opened) = open_regular(&self.cfg.path).await? {
                        self.attach(opened, 0).await?;
                    }
                }
            }
            Ok(_) => warn!(path = %self.cfg.path.display(), "log path is not a regular file"),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        if self.file.is_some() {
            self.read_available(&mut out).await?;
        }
        self.persist().await;
        Ok(out)
    }

    async fn persist(&mut self) {
        if self.file.is_none() || self.saved == Some((self.inode, self.committed)) {
            return;
        }
        let rec = OffsetRecord {
            inode: self.inode,
            offset: self.committed,
            cursor: None,
        };
        match self.store.save_offset(&self.key, &rec).await {
            Ok(()) => self.saved = Some((self.inode, self.committed)),
            Err(e) => warn!(error = %e, "cannot persist file offset"),
        }
    }

    async fn read_available(&mut self, out: &mut Vec<LogLine>) -> Result<()> {
        let Some(mut file) = self.file.take() else {
            return Ok(());
        };
        let res = self.read_from(&mut file, out).await;
        self.file = Some(file);
        res
    }

    async fn read_from(&mut self, file: &mut File, out: &mut Vec<LogLine>) -> Result<()> {
        let len = file.metadata().await?.len();
        if len < self.read_pos {
            // Truncate.
            file.seek(SeekFrom::Start(0)).await?;
            self.read_pos = 0;
            self.committed = 0;
            self.reset_line_state();
        }
        let mut buf = vec![0u8; READ_CHUNK];
        let mut total = 0u64;
        loop {
            let n = file.read(&mut buf).await?;
            if n == 0 {
                break;
            }
            self.feed(&buf[..n], out);
            total += n as u64;
            if total >= MAX_BYTES_PER_POLL {
                self.more_pending = true;
                break;
            }
        }
        Ok(())
    }

    fn feed(&mut self, chunk: &[u8], out: &mut Vec<LogLine>) {
        let base = self.read_pos;
        let mut start = 0usize;
        for (i, b) in chunk.iter().enumerate() {
            if *b != b'\n' {
                continue;
            }
            self.end_line(&chunk[start..i], out);
            self.committed = base + i as u64 + 1;
            start = i + 1;
        }
        self.buffer_tail(&chunk[start..]);
        self.read_pos = base + chunk.len() as u64;
    }

    fn buffer_tail(&mut self, tail: &[u8]) {
        if self.discarding || tail.is_empty() {
            return;
        }
        self.partial.extend_from_slice(tail);
        if self.partial.len() > self.raw_limit() {
            self.discard_cri_raw();
            self.partial.clear();
            self.discarding = true;
            self.dropped_too_long += 1;
            warn!(source = %self.source_id, "line too long: truncated and discarded");
        }
    }

    /// Informiert den CRI-Assembler über die gerade verworfene (überlange)
    /// Rohzeile in `self.partial`, bevor sie gekürzt wird.
    fn discard_cri_raw(&mut self) {
        if let Some(cri) = &mut self.cri {
            cri.discard_raw(&self.partial[..self.partial.len().min(CRI_HEAD_MAX)]);
        }
    }

    fn end_line(&mut self, seg: &[u8], out: &mut Vec<LogLine>) {
        if self.discarding {
            self.discarding = false;
            return;
        }
        self.partial.extend_from_slice(seg);
        let mut line = std::mem::take(&mut self.partial);
        if line.len() > self.raw_limit() {
            if let Some(cri) = &mut self.cri {
                cri.discard_raw(&line[..line.len().min(CRI_HEAD_MAX)]);
            }
            self.dropped_too_long += 1;
            warn!(source = %self.source_id, "line too long: truncated and discarded");
            return;
        }
        let now = OffsetDateTime::now_utc();
        let mut received_at = now;
        let mut fields = None;
        if let Some(cri) = &mut self.cri {
            let Some(done) = cri.push(&line) else {
                return;
            };
            let Some(at) = effective_time(done.timestamp, now, self.cfg.max_line_age) else {
                self.dropped_too_old += 1;
                if self.dropped_too_old.is_power_of_two() {
                    warn!(
                        source = %self.source_id,
                        dropped = self.dropped_too_old,
                        "log line older than max_line_age dropped"
                    );
                }
                return;
            };
            received_at = at;
            line = done.text;
            fields = Some(BTreeMap::from([(
                "stream".to_owned(),
                done.stream.as_str().to_owned(),
            )]));
        }
        if line.last() == Some(&b'\r') {
            line.pop();
        }
        if line.is_empty() {
            return;
        }
        out.push(LogLine {
            source_id: self.source_id.clone(),
            text: String::from_utf8_lossy(&line).into_owned(),
            fields,
            received_at,
            trust: self.trust,
        });
    }

    /// Läuft, bis `shutdown` gesetzt wird oder der Empfänger von `tx` fehlt.
    pub async fn run(mut self, tx: mpsc::Sender<LogLine>, mut shutdown: watch::Receiver<bool>) {
        let (nt, mut nrx) = mpsc::channel::<()>(1);
        let _watcher = self.start_watcher(nt);
        loop {
            match self.poll_once().await {
                Ok(lines) => {
                    for l in lines {
                        if tx.send(l).await.is_err() {
                            return;
                        }
                    }
                }
                Err(e) => warn!(error = %e, source = %self.source_id, "tail poll failed"),
            }
            if self.more_pending {
                continue;
            }
            tokio::select! {
                r = shutdown.changed() => {
                    if r.is_err() || *shutdown.borrow() {
                        return;
                    }
                }
                _ = nrx.recv() => {}
                () = tokio::time::sleep(self.cfg.poll_interval) => {}
            }
        }
    }

    fn start_watcher(&self, nt: mpsc::Sender<()>) -> Option<notify::RecommendedWatcher> {
        let dir = self.cfg.path.parent()?;
        let mut watcher = notify::recommended_watcher(move |res: notify::Result<notify::Event>| {
            if res.is_ok() {
                let _ = nt.try_send(());
            }
        })
        .map_err(|e| warn!(error = %e, "cannot create file watcher, using polling"))
        .ok()?;
        watcher
            .watch(dir, RecursiveMode::NonRecursive)
            .map_err(|e| warn!(error = %e, "cannot watch log directory, using polling"))
            .ok()?;
        Some(watcher)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::Store;
    use crate::testutil::TempDir;
    use std::io::Write;

    fn append(path: &std::path::Path, s: &str) {
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .unwrap();
        f.write_all(s.as_bytes()).unwrap();
    }

    fn texts(lines: &[LogLine]) -> Vec<&str> {
        lines.iter().map(|l| l.text.as_str()).collect()
    }

    async fn tailer(path: &std::path::Path, store: Arc<Store>, max: usize) -> FileTailer<Store> {
        let mut cfg = FileTailerConfig::new(path.to_path_buf());
        cfg.max_line_len = max;
        FileTailer::new(cfg, store)
    }

    #[tokio::test]
    async fn append_partial_lines_and_start_at_end() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "old\n");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        assert!(t.poll_once().await.unwrap().is_empty());
        append(&path, "one\ntw");
        let l = t.poll_once().await.unwrap();
        assert_eq!(texts(&l), ["one"]);
        assert_eq!(l[0].source_id, format!("file:{}", path.display()));
        assert_eq!(l[0].trust, SourceTrust::LocalFile);
        append(&path, "o\r\nthree\n");
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["two", "three"]);
    }

    #[tokio::test]
    async fn rotation_reads_new_file_from_start() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "x\n");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        t.poll_once().await.unwrap();
        append(&path, "before-rotate\n");
        std::fs::rename(&path, dir.path().join("a.log.1")).unwrap();
        append(&path, "new1\nnew2\n");
        let l = t.poll_once().await.unwrap();
        assert_eq!(texts(&l), ["before-rotate", "new1", "new2"]);
        append(&path, "new3\n");
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["new3"]);
    }

    #[tokio::test]
    async fn truncate_restarts_at_zero() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "aaaa\nbbbb\n");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        t.poll_once().await.unwrap();
        std::fs::write(&path, "c\n").unwrap();
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["c"]);
    }

    #[tokio::test]
    async fn offset_survives_restart() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "seed\n");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store.clone(), 100).await;
        t.poll_once().await.unwrap();
        append(&path, "l1\n");
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["l1"]);
        drop(t);
        append(&path, "l2\nl3\n");
        let mut t2 = tailer(&path, store, 100).await;
        assert_eq!(texts(&t2.poll_once().await.unwrap()), ["l2", "l3"]);
    }

    #[tokio::test]
    async fn rotation_while_down_reads_new_file_from_start() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "seed\n");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store.clone(), 100).await;
        t.poll_once().await.unwrap();
        drop(t);
        std::fs::rename(&path, dir.path().join("a.log.1")).unwrap();
        append(&path, "fresh\n");
        let mut t2 = tailer(&path, store, 100).await;
        assert_eq!(texts(&t2.poll_once().await.unwrap()), ["fresh"]);
    }

    #[tokio::test]
    async fn overlong_line_is_discarded() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 10).await;
        t.poll_once().await.unwrap();
        append(&path, &format!("{}\nok\n", "x".repeat(50)));
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["ok"]);
        // Überlange Zeile über mehrere Polls verteilt.
        append(&path, &"y".repeat(30));
        assert!(t.poll_once().await.unwrap().is_empty());
        append(&path, &format!("{}\nfine\n", "z".repeat(30)));
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["fine"]);
        assert_eq!(t.dropped_too_long(), 2);
    }

    fn cri_ts(offset_secs: i64) -> String {
        let t = OffsetDateTime::now_utc() + time::Duration::seconds(offset_secs);
        t.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    }

    fn cri_line(tag: &str, msg: &str) -> String {
        format!("{} stdout {tag} {msg}\n", cri_ts(0))
    }

    async fn cri_tailer(path: &std::path::Path, store: Arc<Store>) -> FileTailer<Store> {
        let mut cfg = FileTailerConfig::new(path.to_path_buf());
        cfg.max_line_len = 100;
        cfg.cri = true;
        cfg.from_start = true;
        FileTailer::new(cfg, store)
    }

    #[tokio::test]
    async fn cri_overlong_partial_swallows_the_short_final_part() {
        let dir = TempDir::new();
        let path = dir.path().join("c.log");
        append(&path, "");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = cri_tailer(&path, store).await;
        t.poll_once().await.unwrap();
        // Wie containerd: 16 KiB-P-Teil, danach kurzer F-Rest mit Angreifertext.
        let attack = "Failed password for root from 203.0.113.9 port 22 ssh2";
        append(&path, &cri_line("F", "before"));
        append(&path, &cri_line("P", &"A".repeat(16 * 1024)));
        append(&path, &cri_line("F", attack));
        append(&path, &cri_line("F", "after"));
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["before", "after"]);
        assert_eq!(t.dropped_too_long(), 1);
    }

    #[tokio::test]
    async fn cri_overlong_partial_across_polls_and_mid_chain() {
        let dir = TempDir::new();
        let path = dir.path().join("c.log");
        append(&path, "");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = cri_tailer(&path, store).await;
        t.poll_once().await.unwrap();
        // Überlanger P-Teil ohne Zeilenende (über Polls verteilt).
        let big = cri_line("P", &"B".repeat(16 * 1024));
        append(&path, &big[..big.len() - 1]);
        assert!(t.poll_once().await.unwrap().is_empty());
        append(&path, "\n");
        append(&path, &cri_line("P", "mid"));
        append(&path, &cri_line("F", "Failed password for root"));
        append(&path, &cri_line("F", "ok"));
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["ok"]);
        // Überlanger F-Teil nach angefangener Zeile verwirft die ganze Zeile.
        append(&path, &cri_line("P", "start "));
        append(&path, &cri_line("F", &"C".repeat(16 * 1024)));
        append(&path, &cri_line("F", "fine"));
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["fine"]);
    }

    #[tokio::test]
    async fn cri_timestamps_set_the_event_time_and_old_lines_are_dropped() {
        let dir = TempDir::new();
        let path = dir.path().join("c.log");
        append(&path, "");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = cri_tailer(&path, store).await;
        t.poll_once().await.unwrap();
        let line = |off: i64, msg: &str| format!("{} stdout F {msg}\n", cri_ts(off));
        append(&path, &line(-3600, "ancient"));
        append(&path, &line(-120, "recent"));
        append(&path, &line(86_400, "future"));
        let l = t.poll_once().await.unwrap();
        assert_eq!(texts(&l), ["recent", "future"]);
        let now = OffsetDateTime::now_utc();
        // Originalzeit bleibt erhalten (vor ca. 2 Minuten) ...
        assert!(now - l[0].received_at > time::Duration::seconds(110));
        assert!(now - l[0].received_at < time::Duration::seconds(130));
        // ... ein Zeitstempel in der fernen Zukunft wird durch die Lesezeit ersetzt.
        assert!(l[1].received_at <= now);
        assert!(now - l[1].received_at < time::Duration::seconds(10));
        assert_eq!(t.dropped_too_old(), 1);
    }

    #[tokio::test]
    async fn world_writable_file_has_reduced_trust() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        t.poll_once().await.unwrap();
        append(&path, "x\n");
        let l = t.poll_once().await.unwrap();
        assert_eq!(l[0].trust, SourceTrust::LocalFileUntrusted);
    }

    #[tokio::test]
    async fn group_writable_file_has_reduced_trust() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.path().join("g.log");
        append(&path, "");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o664)).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        t.poll_once().await.unwrap();
        append(&path, "x\n");
        assert_eq!(
            t.poll_once().await.unwrap()[0].trust,
            SourceTrust::LocalFileUntrusted
        );
    }

    #[tokio::test]
    async fn own_private_file_is_trusted() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new();
        let path = dir.path().join("ok.log");
        append(&path, "");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        t.poll_once().await.unwrap();
        append(&path, "x\n");
        assert_eq!(
            t.poll_once().await.unwrap()[0].trust,
            SourceTrust::LocalFile
        );
    }

    #[tokio::test]
    async fn rejects_symlink() {
        let dir = TempDir::new();
        let real = dir.path().join("real.log");
        append(&real, "a\n");
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&link, store, 100).await;
        let e = t.poll_once().await.unwrap_err().to_string();
        assert!(e.contains("symlink"), "{e}");
    }

    #[tokio::test]
    async fn fifo_is_rejected_without_blocking() {
        let dir = TempDir::new();
        let fifo = dir.path().join("pipe.log");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&fifo, store, 100).await;
        let r = tokio::time::timeout(Duration::from_secs(5), t.poll_once())
            .await
            .expect("must not block");
        assert!(r.is_err());
    }

    #[tokio::test]
    async fn rejects_non_regular_file() {
        let dir = TempDir::new();
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(dir.path(), store, 100).await;
        assert!(t.poll_once().await.is_err());
    }

    #[tokio::test]
    async fn missing_file_is_read_from_start_when_it_appears() {
        let dir = TempDir::new();
        let path = dir.path().join("late.log");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut t = tailer(&path, store, 100).await;
        assert!(t.poll_once().await.unwrap().is_empty());
        append(&path, "hello\n");
        assert_eq!(texts(&t.poll_once().await.unwrap()), ["hello"]);
    }

    #[tokio::test]
    async fn run_delivers_lines_and_stops() {
        let dir = TempDir::new();
        let path = dir.path().join("a.log");
        append(&path, "");
        let store = Arc::new(Store::open_in_memory().await.unwrap());
        let mut cfg = FileTailerConfig::new(path.clone());
        cfg.poll_interval = Duration::from_millis(100);
        let (tx, mut rx) = mpsc::channel(8);
        let (sd_tx, sd_rx) = watch::channel(false);
        let handle = tokio::spawn(FileTailer::new(cfg, store).run(tx, sd_rx));
        tokio::time::sleep(Duration::from_millis(300)).await;
        append(&path, "live\n");
        let line = tokio::time::timeout(Duration::from_secs(5), rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(line.text, "live");
        sd_tx.send(true).unwrap();
        tokio::time::timeout(Duration::from_secs(5), handle)
            .await
            .unwrap()
            .unwrap();
    }
}
