//! Docker-Reader: der einzige Prozess mit Zugriff auf den Docker-Socket.
//!
//! Der Zugriff auf den Docker-Socket ist faktisch root-Zugriff. Deshalb läuft
//! das Lesen der Container-Logs in diesem eigenen, minimal berechtigten
//! Prozess (`swarmblock-client docker-reader`, Benutzer in der Gruppe
//! `docker`), der nichts anderes tut als:
//!
//! 1. regelmäßig die laufenden Container aufzulisten (`GET /containers/json`)
//!    und davon nur die zu verfolgen, auf die ein konfigurierter Selektor
//!    passt (exakter Name oder exaktes Label `schlüssel=wert`; kein „alle“);
//!    Die Liste wird je Selektor mit einem serverseitigen Filter (`name`/`label`)
//!    und Obergrenze angefordert, damit nicht alle Container des Hosts
//!    geholt werden; die Auswahl wird danach clientseitig exakt geprüft.
//!    **Label-Selektoren sind von jedem fälschbar, der auf diesem Docker-Host
//!    Container anlegen darf** (ein Container mit dem Label wird mitgelesen);
//!    exakte Containernamen sind vorzuziehen.
//! 2. deren Logs (`stdout`/`stderr`, mit Zeitstempeln) zu folgen. Ein neu
//!    angelegter Container mit gleichem Namen hat eine neue ID und wird als
//!    neuer Container verfolgt (ab dem letzten Durchlauf); ein neu gestarteter
//!    Container (gleiche ID) wird ab dem letzten gesehenen Zeitstempel
//!    fortgesetzt, ohne Zeilen doppelt zu liefern. Der Docker-Zeitstempel
//!    einer Zeile wird mitgegeben (`ts_ms`). Je Container gilt ein
//!    Token-Bucket (`max_lines_per_sec_per_container`): der Überschuss wird
//!    verworfen und gezählt, damit ein lauter Container die gemeinsame
//!    Warteschlange nicht füllt. Container mit TTY liefern einen Roh-Strom
//!    ohne Multiplex-Rahmen (bollard: `LogOutput::Console`); er wird hier
//!    zeilenweise (`\n`) zusammengesetzt, jede Zeile beginnt wie sonst mit dem
//!    Zeitstempel. Eine in mehrere Teile gesplittete Langzeile lässt sich im
//!    Roh-Strom nicht erkennen: ein mittendrin stehender Zeitstempel bleibt
//!    Text (unkritisch: der Containerinhalt ist ohnehin nicht vertrauenswürdig);
//! 3. die Zeilen als Rahmen (`u32` Länge + JSON, siehe
//!    [`crate::source::docker::WireLine`]) über einen Unix-Socket an den
//!    Daemon weiterzureichen. Der Socket nimmt nur Verbindungen des
//!    Dienstbenutzers an (`SO_PEERCRED`), jeweils nur eine zugleich. Die
//!    Warteschlange ist beschränkt: nimmt der Daemon nicht ab (oder ist er
//!    nicht verbunden), werden die Docker-Log-Ströme angehalten statt Zeilen
//!    zu puffern oder zu verwerfen.
//!
//! Der Reader gibt dem Daemon keinen Zugriff auf irgendeine Docker-Funktion;
//! es gibt keine Anfragen vom Daemon an den Reader.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicI64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bollard::container::LogOutput;
use bollard::query_parameters::{ListContainersOptionsBuilder, LogsOptionsBuilder};
use bollard::{ClientVersion, Docker};
use futures_util::StreamExt;
use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;
use tokio::io::AsyncReadExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{mpsc, Mutex};
use tokio::task::JoinHandle;
use tracing::{info, warn};

use crate::config::{ClientConfig, DockerContainer, DockerSection};
use crate::error::{ClientError, Result};
use crate::ipc::{write_frame, PeerPolicy};
use crate::source::docker::{WireLine, MAX_LINE_LEN};

const SCAN_INTERVAL: Duration = Duration::from_secs(5);
/// Fest gewählte API-Version (Docker 20.10 und neuer); die verwendeten
/// Endpunkte (`/containers/json`, `/containers/{id}/logs`) sind seitdem stabil.
const API_VERSION: ClientVersion = ClientVersion {
    major_version: 1,
    minor_version: 41,
};
const DOCKER_TIMEOUT_SECS: u64 = 30;
const WRITE_TIMEOUT: Duration = Duration::from_secs(30);
/// Warteschlange zwischen Docker-Strömen und Daemon-Verbindung (Zeilen).
const QUEUE: usize = 1024;
/// Höchstzahl gleichzeitig verfolgter Container.
const MAX_FOLLOWERS: usize = 256;
/// Obergrenze der Antwort je Listenanfrage (neueste passende Container).
const LIST_LIMIT: i32 = 256;
/// Platz für den Zeitstempel-Kopf einer Roh-Zeile (TTY).
const RAW_HEAD_MAX: usize = 48;
/// Ab so vielen gemerkten Containern werden beendete verworfen.
const MAX_REMEMBERED: usize = 1024;

/// Auswahl eines Containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Match {
    /// Exakter Containername.
    Name(String),
    /// Exaktes Label.
    Label(String, String),
}

/// Ein Selektor mit logischem Quellnamen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Selector {
    /// Auswahl.
    pub kind: Match,
    /// Logischer Quellname.
    pub source_name: String,
}

impl Selector {
    /// Aus dem Konfigurationseintrag (bereits validiert).
    #[must_use]
    pub fn from_config(c: &DockerContainer) -> Option<Self> {
        let source_name = c.effective_source_name()?.to_owned();
        let kind = match (&c.name, &c.label) {
            (Some(n), None) => Match::Name(n.clone()),
            (None, Some(l)) => {
                let (k, v) = l.split_once('=')?;
                Match::Label(k.to_owned(), v.to_owned())
            }
            _ => return None,
        };
        Some(Self { kind, source_name })
    }

    /// Serverseitiger Filter für `GET /containers/json` (grobe Vorauswahl;
    /// die exakte Prüfung macht [`Selector::matches`]).
    #[must_use]
    pub fn api_filters(&self) -> HashMap<String, Vec<String>> {
        let (key, value) = match &self.kind {
            Match::Name(n) => ("name", format!("^/{}$", regex_escape(n))),
            Match::Label(k, v) => ("label", format!("{k}={v}")),
        };
        HashMap::from([(key.to_owned(), vec![value])])
    }

    fn matches(&self, names: &[String], labels: Option<&HashMap<String, String>>) -> bool {
        match &self.kind {
            // Nur der eigene Name (`/name`), nicht Link-Aliase (`/a/name`).
            Match::Name(n) => names
                .iter()
                .any(|x| x.strip_prefix('/') == Some(n.as_str())),
            Match::Label(k, v) => labels.is_some_and(|m| m.get(k).is_some_and(|x| x == v)),
        }
    }
}

/// Maskiert Zeichen mit Bedeutung in einem regulären Ausdruck (Docker-Filter
/// `name` ist ein Regex).
fn regex_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if !(c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            out.push('\\');
        }
        out.push(c);
    }
    out
}

/// Konfiguration des Readers.
#[derive(Debug, Clone)]
pub struct ReaderConfig {
    /// Socket des Docker-Daemons.
    pub docker_socket: PathBuf,
    /// Socket, auf dem der Reader lauscht.
    pub reader_socket: PathBuf,
    /// UID des Daemons (einziger erlaubter Peer).
    pub peer_uid: u32,
    /// Selektoren.
    pub selectors: Vec<Selector>,
    /// Abstand der Container-Listen.
    pub scan_interval: Duration,
    /// Höchstzahl Zeilen pro Sekunde und Container (Überschuss verworfen).
    pub max_lines_per_sec_per_container: u32,
}

impl ReaderConfig {
    /// Leitet die Konfiguration aus dem Abschnitt `sources.docker` ab.
    pub fn from_section(d: &DockerSection, peer_uid: u32) -> Result<Self> {
        let selectors = d
            .containers
            .iter()
            .map(|c| {
                Selector::from_config(c)
                    .ok_or_else(|| ClientError::Config("invalid docker container entry".into()))
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(Self {
            docker_socket: d.docker_socket.clone(),
            reader_socket: d.reader_socket.clone(),
            peer_uid,
            selectors,
            scan_interval: SCAN_INTERVAL,
            max_lines_per_sec_per_container: d.max_lines_per_sec_per_container,
        })
    }
}

// ---------------------------------------------------------------------
// Zeilen aus Docker-Rahmen
// ---------------------------------------------------------------------

/// Setzt den Inhalt der Docker-Log-Rahmen eines Stroms zu Zeilen zusammen.
///
/// Mit `timestamps=1` beginnt jeder Rahmen mit `<RFC3339Nano> `. Ein Rahmen
/// endet mit `\n`, außer er ist der Teil einer sehr langen Zeile; der nächste
/// Rahmen setzt sie dann fort (mit eigenem Zeitstempel, der entfernt wird).
/// Rahmen ohne gültigen Zeitstempel werden verworfen.
#[derive(Debug)]
pub struct FrameAssembler {
    max_len: usize,
    buf: Vec<u8>,
    discarding: bool,
    /// Wegen Überlänge verworfene Zeilen.
    pub dropped_too_long: u64,
    /// Rahmen ohne gültigen Zeitstempel.
    pub dropped_malformed: u64,
}

impl FrameAssembler {
    /// Neuer Assembler (Limit in Bytes je Zeile).
    #[must_use]
    pub fn new(max_len: usize) -> Self {
        Self {
            max_len,
            buf: Vec::new(),
            discarding: false,
            dropped_too_long: 0,
            dropped_malformed: 0,
        }
    }

    fn split_timestamp(frame: &[u8]) -> Option<(i64, &[u8])> {
        let sp = frame.iter().position(|b| *b == b' ')?;
        let text = std::str::from_utf8(&frame[..sp]).ok()?;
        if text.len() < 20 || text.len() > 40 {
            return None;
        }
        let ts = OffsetDateTime::parse(text, &Rfc3339).ok()?;
        let nanos = i64::try_from(ts.unix_timestamp_nanos()).ok()?;
        Some((nanos, &frame[sp + 1..]))
    }

    fn append(&mut self, piece: &[u8]) {
        if self.discarding {
            return;
        }
        if self.buf.len() + piece.len() > self.max_len {
            self.buf.clear();
            self.discarding = true;
            self.dropped_too_long += 1;
        } else {
            self.buf.extend_from_slice(piece);
        }
    }

    /// Verarbeitet einen Rahmen; liefert `(Zeitstempel in ns, Zeile)` für jede
    /// abgeschlossene, nicht leere Zeile.
    pub fn push(&mut self, frame: &[u8]) -> Vec<(i64, Vec<u8>)> {
        let Some((ts, content)) = Self::split_timestamp(frame) else {
            self.dropped_malformed += 1;
            self.buf.clear();
            self.discarding = false;
            return Vec::new();
        };
        let mut out = Vec::new();
        let mut rest = content;
        while let Some(i) = rest.iter().position(|b| *b == b'\n') {
            self.append(&rest[..i]);
            rest = &rest[i + 1..];
            let was_discarding = std::mem::take(&mut self.discarding);
            let mut line = std::mem::take(&mut self.buf);
            if was_discarding {
                continue;
            }
            if line.last() == Some(&b'\r') {
                line.pop();
            }
            if !line.is_empty() {
                out.push((ts, line));
            }
        }
        self.append(rest);
        out
    }
}

/// Setzt den Roh-Strom eines TTY-Containers zu Zeilen (mit `\n`) zusammen.
#[derive(Debug)]
struct RawLines {
    max_len: usize,
    buf: Vec<u8>,
    discarding: bool,
    /// Wegen Überlänge verworfene Zeilen.
    dropped_too_long: u64,
}

impl RawLines {
    fn new(max_len: usize) -> Self {
        Self {
            max_len,
            buf: Vec::new(),
            discarding: false,
            dropped_too_long: 0,
        }
    }

    /// Liefert die in `chunk` abgeschlossenen Zeilen (jeweils mit `\n`).
    fn push(&mut self, chunk: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut rest = chunk;
        while let Some(i) = rest.iter().position(|b| *b == b'\n') {
            if !self.discarding {
                if self.buf.len() + i < self.max_len {
                    self.buf.extend_from_slice(&rest[..=i]);
                    out.push(std::mem::take(&mut self.buf));
                } else {
                    self.dropped_too_long += 1;
                }
            }
            self.buf.clear();
            self.discarding = false;
            rest = &rest[i + 1..];
        }
        if !self.discarding && !rest.is_empty() {
            if self.buf.len() + rest.len() > self.max_len {
                self.buf.clear();
                self.discarding = true;
                self.dropped_too_long += 1;
            } else {
                self.buf.extend_from_slice(rest);
            }
        }
        out
    }
}

/// Token-Bucket je Container: `rate` Zeilen pro Sekunde, Burst eine Sekunde.
#[derive(Debug)]
struct TokenBucket {
    rate: f64,
    capacity: f64,
    tokens: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_per_sec: u32, now: Instant) -> Self {
        let rate = f64::from(rate_per_sec.max(1));
        Self {
            rate,
            capacity: rate,
            tokens: rate,
            last: now,
        }
    }

    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + elapsed * self.rate).min(self.capacity);
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// Wandelt eine Zeile in den Text der Leitung; `None`, wenn sie nach der
/// Umwandlung (`from_utf8_lossy` bläht ungültige Bytes auf je 3 Bytes auf) das
/// Längenlimit des Daemons überschreitet (der Daemon würde sonst still
/// verwerfen).
fn wire_text(line: &[u8]) -> Option<String> {
    let s = String::from_utf8_lossy(line);
    (s.len() <= MAX_LINE_LEN).then(|| s.into_owned())
}

/// Zählt Verwürfe und warnt bei Zweierpotenzen (gedrosselt).
fn note_drop(counter: &mut u64, container: &str, what: &str) {
    *counter += 1;
    if counter.is_power_of_two() {
        warn!(container, dropped = *counter, "docker reader: {what}");
    }
}

// ---------------------------------------------------------------------
// Folgen eines Containers
// ---------------------------------------------------------------------

struct Follower {
    last_ns: Arc<AtomicI64>,
    handle: JoinHandle<()>,
}

struct FollowCtx {
    docker: Docker,
    id: String,
    name: String,
    src: String,
    last_ns: Arc<AtomicI64>,
    tx: mpsc::Sender<Vec<u8>>,
    max_lines_per_sec: u32,
}

async fn follow(ctx: FollowCtx) {
    let threshold = ctx.last_ns.load(Ordering::Relaxed);
    let since = i32::try_from((threshold / 1_000_000_000).max(0)).unwrap_or(i32::MAX);
    let opts = LogsOptionsBuilder::new()
        .follow(true)
        .stdout(true)
        .stderr(true)
        .timestamps(true)
        .since(since)
        .tail("all")
        .build();
    let mut stream = std::pin::pin!(ctx.docker.logs(&ctx.id, Some(opts)));
    let mut asm = [
        FrameAssembler::new(MAX_LINE_LEN),
        FrameAssembler::new(MAX_LINE_LEN),
    ];
    // Roh-Strom von TTY-Containern: Zeilen mit Zeitstempel-Kopf.
    let mut raw = RawLines::new(MAX_LINE_LEN + RAW_HEAD_MAX);
    let mut tty_warned = false;
    let mut bucket = TokenBucket::new(ctx.max_lines_per_sec, Instant::now());
    let (mut rate_dropped, mut oversize_dropped, mut raw_dropped) = (0u64, 0u64, 0u64);
    while let Some(item) = stream.next().await {
        let (idx, lines) = match item {
            Ok(LogOutput::StdOut { message }) => (0, asm[0].push(&message)),
            Ok(LogOutput::StdErr { message }) => (1, asm[1].push(&message)),
            Ok(LogOutput::Console { message }) => {
                if !tty_warned {
                    tty_warned = true;
                    info!(container = %ctx.name, "container has a TTY: reading the raw log stream");
                }
                let lines = raw
                    .push(&message)
                    .iter()
                    .flat_map(|l| asm[0].push(l))
                    .collect();
                while raw_dropped < raw.dropped_too_long {
                    note_drop(&mut raw_dropped, &ctx.name, "overlong TTY line dropped");
                }
                (0, lines)
            }
            Ok(LogOutput::StdIn { .. }) => continue,
            Err(e) => {
                warn!(container = %ctx.name, "docker log stream ended with an error: {e}");
                return;
            }
        };
        for (ts, line) in lines {
            if ts < threshold {
                continue;
            }
            ctx.last_ns.fetch_max(ts, Ordering::Relaxed);
            if !bucket.allow(Instant::now()) {
                note_drop(
                    &mut rate_dropped,
                    &ctx.name,
                    "rate limit exceeded, lines dropped",
                );
                continue;
            }
            let Some(msg) = wire_text(&line) else {
                note_drop(
                    &mut oversize_dropped,
                    &ctx.name,
                    "overlong line (after UTF-8 conversion) dropped",
                );
                continue;
            };
            let wire = WireLine {
                src: ctx.src.clone(),
                ctr: ctx.name.clone(),
                stream: if idx == 0 { "stdout" } else { "stderr" }.to_owned(),
                msg,
                ts_ms: ts / 1_000_000,
            };
            let Ok(frame) = serde_json::to_vec(&wire) else {
                continue;
            };
            // Backpressure: blockiert, solange der Daemon nicht abnimmt.
            if ctx.tx.send(frame).await.is_err() {
                return;
            }
        }
    }
}

fn now_ns() -> i64 {
    i64::try_from(OffsetDateTime::now_utc().unix_timestamp_nanos()).unwrap_or(i64::MAX)
}

fn connect(path: &std::path::Path) -> Result<Docker> {
    let p = path
        .to_str()
        .ok_or_else(|| ClientError::Config("docker_socket is not valid UTF-8".into()))?;
    Docker::connect_with_unix(p, DOCKER_TIMEOUT_SECS, &API_VERSION)
        .map_err(|e| ClientError::Config(format!("cannot use docker socket {p}: {e}")))
}

/// Listet die Container, folgt neue und beendet Verwaiste.
async fn scan(
    cfg: &ReaderConfig,
    docker: &Docker,
    followers: &mut HashMap<String, Follower>,
    last_scan_ns: &mut i64,
    tx: &mpsc::Sender<Vec<u8>>,
) -> std::result::Result<(), bollard::errors::Error> {
    let scan_started = now_ns();
    // Je Selektor mit serverseitigem Filter und Obergrenze, dann vereinigt.
    let mut list = Vec::new();
    let mut listed = HashSet::new();
    for sel in &cfg.selectors {
        let opts = ListContainersOptionsBuilder::new()
            .all(false)
            .limit(LIST_LIMIT)
            .filters(&sel.api_filters())
            .build();
        for c in docker.list_containers(Some(opts)).await? {
            if c.id.as_ref().is_some_and(|id| listed.insert(id.clone())) {
                list.push(c);
            }
        }
    }
    let mut seen = Vec::new();
    for c in &list {
        let (Some(id), Some(names)) = (c.id.as_ref(), c.names.as_ref()) else {
            continue;
        };
        let Some(sel) = cfg
            .selectors
            .iter()
            .find(|s| s.matches(names, c.labels.as_ref()))
        else {
            continue;
        };
        seen.push(id.clone());
        let name = names
            .iter()
            .find_map(|n| n.strip_prefix('/').filter(|n| !n.contains('/')))
            .unwrap_or("?")
            .to_owned();
        let last_ns = match followers.get(id) {
            Some(f) if !f.handle.is_finished() => continue,
            // Neu gestarteter Container: ab dem letzten gesehenen Zeitstempel.
            Some(f) => f.last_ns.clone(),
            // Neu aufgetauchter Container: ab dem letzten Durchlauf (alte Logs
            // früherer Läufe werden nicht wiedergegeben).
            None => {
                if followers
                    .values()
                    .filter(|f| !f.handle.is_finished())
                    .count()
                    >= MAX_FOLLOWERS
                {
                    warn!("too many containers, ignoring {name}");
                    continue;
                }
                Arc::new(AtomicI64::new(last_scan_ns.saturating_sub(1_000_000_000)))
            }
        };
        info!(container = %name, "following container logs");
        let handle = tokio::spawn(follow(FollowCtx {
            docker: docker.clone(),
            id: id.clone(),
            name,
            src: sel.source_name.clone(),
            last_ns: last_ns.clone(),
            tx: tx.clone(),
            max_lines_per_sec: cfg.max_lines_per_sec_per_container,
        }));
        followers.insert(id.clone(), Follower { last_ns, handle });
    }
    // Beendete, nicht mehr gelistete Container werden erst bei vielen Einträgen
    // vergessen: ein schneller Neustart soll am letzten Zeitstempel ansetzen.
    if followers.len() > MAX_REMEMBERED {
        followers.retain(|id, f| seen.contains(id) || !f.handle.is_finished());
    }
    *last_scan_ns = scan_started;
    Ok(())
}

// ---------------------------------------------------------------------
// Socket zum Daemon
// ---------------------------------------------------------------------

struct Outbound {
    rx: mpsc::Receiver<Vec<u8>>,
    /// Zuletzt entnommener, noch nicht vollständig geschriebener Rahmen.
    pending: Option<Vec<u8>>,
}

async fn serve_peer(mut stream: UnixStream, out: &Mutex<Outbound>) {
    // Immer nur ein Daemon; weitere Verbindungen werden abgewiesen.
    let Ok(mut out) = out.try_lock() else {
        warn!("second connection to the reader socket rejected");
        return;
    };
    let mut probe = [0u8; 1];
    loop {
        let frame = match out.pending.take() {
            Some(f) => f,
            None => tokio::select! {
                f = out.rx.recv() => match f {
                    Some(f) => f,
                    None => return,
                },
                // Der Daemon sendet nichts; Lesen liefert nur das Ende.
                _ = stream.read(&mut probe) => return,
            },
        };
        let sent = tokio::time::timeout(WRITE_TIMEOUT, write_frame(&mut stream, &frame)).await;
        if !matches!(sent, Ok(Ok(()))) {
            out.pending = Some(frame);
            return;
        }
    }
}

async fn accept_loop(listener: UnixListener, peer: PeerPolicy, out: Arc<Mutex<Outbound>>) {
    loop {
        let stream = match listener.accept().await {
            Ok((s, _)) => s,
            Err(e) => {
                warn!("reader accept failed: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let allowed = match stream.peer_cred() {
            Ok(c) => peer.allows(c.uid(), c.gid()),
            Err(e) => {
                warn!("reader peer credentials unavailable: {e}");
                false
            }
        };
        if !allowed {
            warn!("connection from unauthorized peer rejected");
            continue;
        }
        let out = out.clone();
        tokio::spawn(async move { serve_peer(stream, &out).await });
    }
}

/// Startet den Reader und läuft bis `shutdown`.
pub async fn run(cfg: ReaderConfig, shutdown: impl Future<Output = ()>) -> Result<()> {
    if cfg.selectors.is_empty() {
        return Err(ClientError::Config(
            "no docker containers configured".into(),
        ));
    }
    crate::ipc::prepare_socket(&cfg.reader_socket)?;
    let listener = UnixListener::bind(&cfg.reader_socket)?;
    std::fs::set_permissions(&cfg.reader_socket, std::fs::Permissions::from_mode(0o660))?;
    let (tx, rx) = mpsc::channel::<Vec<u8>>(QUEUE);
    let out = Arc::new(Mutex::new(Outbound { rx, pending: None }));
    let server = tokio::spawn(accept_loop(
        listener,
        PeerPolicy {
            uid: cfg.peer_uid,
            gid: None,
        },
        out,
    ));
    info!(
        "docker reader started (socket {}, {} selector(s))",
        cfg.reader_socket.display(),
        cfg.selectors.len()
    );
    let mut followers: HashMap<String, Follower> = HashMap::new();
    let mut last_scan_ns = now_ns();
    let mut docker: Option<Docker> = None;
    let mut healthy = true;
    let scanning = async {
        loop {
            if docker.is_none() {
                match connect(&cfg.docker_socket) {
                    Ok(d) => docker = Some(d),
                    Err(e) => {
                        if healthy {
                            warn!("{e}");
                        }
                        healthy = false;
                    }
                }
            }
            if let Some(d) = &docker {
                match scan(&cfg, d, &mut followers, &mut last_scan_ns, &tx).await {
                    Ok(()) => healthy = true,
                    Err(e) => {
                        if healthy {
                            warn!("cannot list docker containers: {e}");
                        }
                        healthy = false;
                    }
                }
            }
            tokio::time::sleep(cfg.scan_interval).await;
        }
    };
    tokio::select! {
        () = scanning => {}
        () = shutdown => info!("shutdown requested"),
    }
    server.abort();
    for f in followers.values() {
        f.handle.abort();
    }
    let _ = std::fs::remove_file(&cfg.reader_socket);
    Ok(())
}

/// Einstieg für `swarmblock-client docker-reader`.
pub async fn run_from_config(cfg: ClientConfig, shutdown: impl Future<Output = ()>) -> Result<()> {
    let section = cfg
        .sources
        .docker
        .as_ref()
        .ok_or_else(|| ClientError::Config("sources.docker is not configured".into()))?;
    let daemon = crate::enroll::resolve_owner(&cfg.service_user)?;
    if crate::fsutil::process_euid() == 0 {
        warn!("the docker reader runs as root; prefer a dedicated user in the docker group");
    }
    run(ReaderConfig::from_section(section, daemon.uid)?, shutdown).await
}

#[cfg(test)]
mod tests {
    use super::*;

    const T1: &str = "2024-05-01T10:20:30.000000001Z";
    const T2: &str = "2024-05-01T10:20:31.000000002Z";

    fn frame(ts: &str, content: &str) -> Vec<u8> {
        format!("{ts} {content}").into_bytes()
    }

    fn texts(v: &[(i64, Vec<u8>)]) -> Vec<String> {
        v.iter()
            .map(|(_, l)| String::from_utf8_lossy(l).into_owned())
            .collect()
    }

    #[test]
    fn single_and_multiple_lines_per_frame() {
        let mut a = FrameAssembler::new(100);
        let o = a.push(&frame(T1, "hello\n"));
        assert_eq!(texts(&o), ["hello"]);
        assert_eq!(o[0].0, 1_714_558_830_000_000_001);
        assert_eq!(texts(&a.push(&frame(T2, "a\nb\r\n\n"))), ["a", "b"]);
    }

    #[test]
    fn long_lines_are_continued_across_frames() {
        let mut a = FrameAssembler::new(100);
        assert!(a.push(&frame(T1, "Failed pass")).is_empty());
        assert!(a.push(&frame(T1, "word for ")).is_empty());
        assert_eq!(
            texts(&a.push(&frame(T2, "root\n"))),
            ["Failed password for root"]
        );
    }

    #[test]
    fn overlong_lines_are_dropped() {
        let mut a = FrameAssembler::new(8);
        assert!(a.push(&frame(T1, "12345")).is_empty());
        assert!(a.push(&frame(T1, "67890")).is_empty());
        assert!(a.push(&frame(T1, "tail\n")).is_empty());
        assert_eq!(a.dropped_too_long, 1);
        assert_eq!(texts(&a.push(&frame(T1, "ok\n"))), ["ok"]);
    }

    #[test]
    fn frames_without_valid_timestamp_are_dropped() {
        let mut a = FrameAssembler::new(100);
        for bad in [
            "no-timestamp\n",
            "yesterday x\n",
            "",
            "2024-05-01T10:20:30Z",
        ] {
            assert!(a.push(bad.as_bytes()).is_empty(), "{bad:?}");
        }
        assert_eq!(a.dropped_malformed, 4);
        // Ein halb aufgebauter Zustand überlebt einen kaputten Rahmen nicht.
        assert!(a.push(&frame(T1, "part")).is_empty());
        assert!(a.push(b"garbage\n").is_empty());
        assert_eq!(texts(&a.push(&frame(T1, "x\n"))), ["x"]);
    }

    #[test]
    fn api_filters_are_exact_and_escaped() {
        let by_name = Selector {
            kind: Match::Name("my.web-1_a".into()),
            source_name: "w".into(),
        };
        assert_eq!(
            by_name.api_filters(),
            HashMap::from([("name".to_owned(), vec![r"^/my\.web-1_a$".to_owned()])])
        );
        let by_label = Selector {
            kind: Match::Label("app".into(), "ng.inx".into()),
            source_name: "n".into(),
        };
        assert_eq!(
            by_label.api_filters(),
            HashMap::from([("label".to_owned(), vec!["app=ng.inx".to_owned()])])
        );
    }

    /// Direktiven einer Konfigurationsdatei ohne Kommentare.
    fn directives(text: &'static str) -> Vec<&'static str> {
        text.lines()
            .map(str::trim)
            .filter(|l| !l.starts_with('#') && !l.is_empty())
            .collect()
    }

    #[test]
    fn reader_unit_is_hardened() {
        let u = directives(include_str!(
            "../packaging/systemd/swarmblock-docker-reader.service"
        ));
        for want in [
            "MemoryMax=256M",
            "TasksMax=64",
            "LimitNOFILE=1024",
            "SystemCallFilter=~@privileged @resources",
            "User=swarmblock-docker",
            "Group=swarmblock-docker",
            "SupplementaryGroups=docker",
            "NoNewPrivileges=yes",
            "RestrictAddressFamilies=AF_UNIX",
        ] {
            assert!(u.contains(&want), "missing {want}");
        }
        // Nicht in der Gruppe des Daemons/Enforcers.
        assert!(!u.contains(&"Group=swarmblock"));
        assert!(!u
            .iter()
            .any(|l| l.starts_with("SupplementaryGroups") && l.contains("swarmblock")));
    }

    #[test]
    fn sysusers_matches_the_reader_group() {
        let conf = directives(include_str!(
            "../../../packaging/sysusers.d/swarmblock.conf"
        ));
        fn fields(l: &str) -> Vec<&str> {
            l.split_whitespace().take(3).collect()
        }
        // Der Daemon ist Mitglied der Reader-Gruppe (Zugriff auf den Socket) ...
        assert!(conf
            .iter()
            .any(|l| fields(l) == ["m", "swarmblock", "swarmblock-docker"]));
        // ... der Reader selbst nicht in der Gruppe swarmblock.
        assert!(!conf
            .iter()
            .any(|l| fields(l) == ["m", "swarmblock-docker", "swarmblock"]));
        // Die Gruppe docker wird bewusst NICHT in sysusers.d deklariert (der RPM-Builder würde
        // daraus eine harte Abhängigkeit machen). Die Mitgliedschaft setzt das Post-Install-Skript.
        assert!(!conf
            .iter()
            .any(|l| fields(l) == ["m", "swarmblock-docker", "docker"]));
        let postinst = include_str!("../../../packaging/client/scripts/postinst");
        assert!(
            postinst.contains("usermod -aG docker swarmblock-docker"),
            "postinst must add swarmblock-docker to group docker"
        );
    }

    #[test]
    fn token_bucket_limits_a_burst_and_refills() {
        let t0 = Instant::now();
        let mut b = TokenBucket::new(10, t0);
        let allowed = (0..50).filter(|_| b.allow(t0)).count();
        assert_eq!(allowed, 10);
        // Nach 0,5 s sind 5 Tokens nachgewachsen.
        let t1 = t0 + Duration::from_millis(500);
        assert_eq!((0..50).filter(|_| b.allow(t1)).count(), 5);
        // Nach langer Pause höchstens eine Sekunde Burst.
        let t2 = t1 + Duration::from_secs(3600);
        assert_eq!((0..50).filter(|_| b.allow(t2)).count(), 10);
    }

    #[test]
    fn oversized_text_after_utf8_conversion_is_rejected() {
        assert_eq!(wire_text(b"plain").as_deref(), Some("plain"));
        // 3000 ungültige Bytes werden zu 9000 Bytes (3 je U+FFFD).
        assert!(wire_text(&[0xFF; 3000]).is_none());
        assert!(wire_text(&[0xFF; 2000]).is_some());
        assert!(wire_text(&vec![b'a'; MAX_LINE_LEN]).is_some());
        assert!(wire_text(&vec![b'a'; MAX_LINE_LEN + 1]).is_none());
    }

    #[test]
    fn raw_tty_stream_is_split_into_lines() {
        let mut r = RawLines::new(40);
        assert!(r.push(b"2024 par").is_empty());
        let out = r.push(b"t one\r\n2024 two\n2024 th");
        assert_eq!(out, [b"2024 part one\r\n".to_vec(), b"2024 two\n".to_vec()]);
        assert_eq!(r.push(b"ree\n"), [b"2024 three\n".to_vec()]);
        // Überlange Zeile (auch über mehrere Stücke) wird bis `\n` verworfen.
        assert!(r.push(&[b'x'; 30]).is_empty());
        assert!(r.push(&[b'y'; 30]).is_empty());
        assert_eq!(r.push(b"zz\nok\n"), [b"ok\n".to_vec()]);
        assert_eq!(r.dropped_too_long, 1);
        // Überlange, in einem Stück abgeschlossene Zeile.
        let mut long = vec![b'q'; 50];
        long.extend_from_slice(b"\nnext\n");
        assert_eq!(r.push(&long), [b"next\n".to_vec()]);
        assert_eq!(r.dropped_too_long, 2);
        // Aus Roh-Zeilen werden über den FrameAssembler normale Zeilen.
        let mut a = FrameAssembler::new(100);
        let line = format!("{T1} hello\r\n").into_bytes();
        assert_eq!(texts(&a.push(&line)), ["hello"]);
    }

    #[test]
    fn selectors_match_exactly() {
        let by_name = Selector {
            kind: Match::Name("web".into()),
            source_name: "web".into(),
        };
        let names = |v: &[&str]| v.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>();
        assert!(by_name.matches(&names(&["/web"]), None));
        assert!(!by_name.matches(&names(&["/web2"]), None));
        assert!(!by_name.matches(&names(&["/other/web"]), None));
        assert!(!by_name.matches(&names(&["web"]), None));
        let by_label = Selector {
            kind: Match::Label("app".into(), "nginx".into()),
            source_name: "nginx".into(),
        };
        let labels = HashMap::from([("app".to_owned(), "nginx".to_owned())]);
        assert!(by_label.matches(&names(&["/x"]), Some(&labels)));
        assert!(!by_label.matches(&names(&["/x"]), None));
        let other = HashMap::from([("app".to_owned(), "nginx2".to_owned())]);
        assert!(!by_label.matches(&names(&["/x"]), Some(&other)));
    }
}
