//! Lokale IPC zwischen unprivilegiertem Parser-/Netzwerkprozess und dem
//! privilegierten Enforcer-Prozess (TECH_STACK.md 2.2, "Privilegientrennung").
//!
//! # Format
//!
//! Unix-Socket (Modus 0660, Verzeichnis 0750), Peer-Prüfung über
//! `SO_PEERCRED`. Jeder Rahmen ist `u32` (Big-Endian, Länge) gefolgt von der
//! prost-Kodierung einer [`Request`] (Client → Enforcer) bzw. [`Response`]
//! (Enforcer → Client). Eine Verbindung darf mehrere Anfragen nacheinander
//! stellen. Rahmen über `max_frame_bytes` werden abgelehnt; Leerlauf und
//! Teilübertragungen laufen in Timeouts.
//!
//! Der Parser reicht die vom Master empfangenen signierten Nachrichten
//! unverändert durch ([`ForwardSigned`]); die Prüfung erfolgt im Enforcer.
//! Es gibt kein Feld, das Prüfungen abschwächt.

use std::future::Future;
use std::io;
use std::net::IpAddr;
use std::os::unix::fs::{FileTypeExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use prost::Message;
use swarmblock_proto::v1::Signed;
use thiserror::Error;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::Semaphore;

use crate::error::{ClientError, Result};

/// Standard-Rahmenlimit (32 MiB, für Snapshots).
pub const DEFAULT_MAX_FRAME_BYTES: usize = 32 * 1024 * 1024;

// ---------------------------------------------------------------------
// Nachrichten
// ---------------------------------------------------------------------

/// Art der durchgereichten signierten Nachricht.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ForwardKind {
    /// Ungültig.
    Unspecified = 0,
    /// `BlocklistSnapshot`.
    Snapshot = 1,
    /// `BlocklistDelta`.
    Delta = 2,
    /// `ControlInfo`.
    Control = 3,
}

/// Signierte Master-Nachricht, unverändert durchgereicht.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ForwardSigned {
    /// Art der Nachricht ([`ForwardKind`]).
    #[prost(enumeration = "ForwardKind", tag = "1")]
    pub kind: i32,
    /// Signierter Umschlag des Masters.
    #[prost(message, optional, tag = "2")]
    pub signed: Option<Signed>,
}

/// Breite einer lokalen Sofortsperre.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum BlockScope {
    /// Einzeladresse (/32 bzw. /128).
    Address = 0,
    /// IPv6: das /64 der Adresse (nur wenn das Szenario es verlangt).
    V6Slash64 = 1,
}

/// Lokale Sofortsperre.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ImmediateBlock {
    /// Adresse: 4 (IPv4) oder 16 (IPv6) Byte.
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    /// Breite ([`BlockScope`]).
    #[prost(enumeration = "BlockScope", tag = "2")]
    pub scope: i32,
    /// Name des auslösenden Szenarios (nur für Log/Status).
    #[prost(string, tag = "3")]
    pub scenario: String,
    /// Gewünschte Lebensdauer in Sekunden (wird gedeckelt).
    #[prost(uint32, tag = "4")]
    pub ttl_secs: u32,
}

/// Eine vom unprivilegierten Daemon aufgelöste, zusätzlich zu schützende Adresse.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ProtectedAddr {
    /// Adresse: 4 (IPv4) oder 16 (IPv6) Byte.
    #[prost(bytes = "vec", tag = "1")]
    pub ip: Vec<u8>,
    /// Präfixlänge; muss 32 (IPv4) bzw. 128 (IPv6) sein.
    #[prost(uint32, tag = "2")]
    pub prefix_len: u32,
}

impl ProtectedAddr {
    /// Einzelne Host-Adresse (`/32` bzw. `/128`).
    #[must_use]
    pub fn host(ip: IpAddr) -> Self {
        let (bytes, prefix_len) = match ip {
            IpAddr::V4(a) => (a.octets().to_vec(), 32),
            IpAddr::V6(a) => (a.octets().to_vec(), 128),
        };
        Self {
            ip: bytes,
            prefix_len,
        }
    }
}

/// Vom Daemon aufgelöste Master-Adressen. Der Enforcer nimmt sie nur additiv
/// in die geschützte Menge auf; jede Nachricht ersetzt die vorherige Menge.
#[derive(Clone, PartialEq, prost::Message)]
pub struct ExtraProtected {
    /// Geschützte Adressen (höchstens 64, nur Host-Präfixe).
    #[prost(message, repeated, tag = "1")]
    pub addrs: Vec<ProtectedAddr>,
}

/// Statusabfrage.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusRequest {}

/// Anfrage an den Enforcer.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Request {
    /// Inhalt.
    #[prost(oneof = "request::Body", tags = "1, 2, 3, 4")]
    pub body: Option<request::Body>,
}

/// Varianten von [`Request`].
pub mod request {
    use super::{ExtraProtected, ForwardSigned, ImmediateBlock, StatusRequest};

    /// Inhalt einer Anfrage.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        /// Signierte Blockliste/Steuerinformation.
        #[prost(message, tag = "1")]
        Forward(ForwardSigned),
        /// Lokale Sofortsperre.
        #[prost(message, tag = "2")]
        ImmediateBlock(ImmediateBlock),
        /// Statusabfrage.
        #[prost(message, tag = "3")]
        Status(StatusRequest),
        /// Vom Daemon aufgelöste Master-Adressen (nur zusätzlicher Schutz).
        #[prost(message, tag = "4")]
        ExtraProtected(ExtraProtected),
    }
}

impl Request {
    /// Signierte Nachricht weiterreichen.
    #[must_use]
    pub fn forward(kind: ForwardKind, signed: Signed) -> Self {
        Self {
            body: Some(request::Body::Forward(ForwardSigned {
                kind: kind as i32,
                signed: Some(signed),
            })),
        }
    }

    /// Lokale Sofortsperre anfordern.
    #[must_use]
    pub fn immediate(b: ImmediateBlock) -> Self {
        Self {
            body: Some(request::Body::ImmediateBlock(b)),
        }
    }

    /// Vom Daemon aufgelöste Master-Adressen melden.
    #[must_use]
    pub fn extra_protected(e: ExtraProtected) -> Self {
        Self {
            body: Some(request::Body::ExtraProtected(e)),
        }
    }

    /// Statusabfrage.
    #[must_use]
    pub fn status() -> Self {
        Self {
            body: Some(request::Body::Status(StatusRequest {})),
        }
    }
}

/// Ergebnis einer Anfrage.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Outcome {
    /// Nicht gesetzt.
    Unspecified = 0,
    /// Angewendet (Forward) bzw. beantwortet (Status).
    Applied = 1,
    /// Sperre gesetzt.
    Blocked = 2,
    /// Dry-Run: Sperre wäre erfolgt.
    WouldBlock = 3,
    /// Bereits gesperrt.
    AlreadyBlocked = 4,
    /// Anfrage/Adresse/Nachricht ungültig.
    RejectedInvalid = 10,
    /// Präfix zu breit.
    RejectedTooWide = 11,
    /// Adresse ist durch Never-Block/Allowlist/Allow-Override geschützt.
    RejectedProtected = 12,
    /// Ratenbegrenzung.
    RejectedRateLimit = 13,
    /// Mengenbegrenzung.
    RejectedLimit = 14,
    /// Signatur-/Schlüsselprüfung fehlgeschlagen.
    RejectedSignature = 15,
    /// Delta passt nicht: Snapshot nötig.
    NeedSnapshot = 16,
    /// Interner Fehler (z. B. Backend).
    Error = 20,
}

/// Zähler des Enforcers (kumulativ bzw. Momentwerte, siehe Feldnamen).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Counters {
    /// Gesetzte lokale Sofortsperren (kumulativ).
    #[prost(uint64, tag = "1")]
    pub immediate_blocked: u64,
    /// Abgelehnte Sofortsperren, ungültig/zu breit (kumulativ).
    #[prost(uint64, tag = "2")]
    pub immediate_rejected_invalid: u64,
    /// Abgelehnte Sofortsperren, geschützt (kumulativ).
    #[prost(uint64, tag = "3")]
    pub immediate_rejected_protected: u64,
    /// Abgelehnte Sofortsperren, Rate/Menge (kumulativ).
    #[prost(uint64, tag = "4")]
    pub immediate_rejected_limit: u64,
    /// Im Dry-Run "würde sperren" (kumulativ, neu aufgetretene Einträge und Sofortsperren).
    #[prost(uint64, tag = "5")]
    pub would_block_total: u64,
    /// Im Dry-Run aktuell ausstehende "würde sperren"-Einträge (Momentwert).
    #[prost(uint64, tag = "6")]
    pub would_block_current: u64,
    /// Im Dry-Run "würde abgelehnt" (kumulativ).
    #[prost(uint64, tag = "7")]
    pub would_reject_total: u64,
    /// Beim letzten Abgleich ausgeschnittene Einträge (Momentwert).
    #[prost(uint64, tag = "8")]
    pub cut_entries: u64,
    /// Beim letzten Abgleich abgelehnte Einträge (Teilpräfix-Budget, Momentwert).
    #[prost(uint64, tag = "9")]
    pub rejected_entries: u64,
    /// Beim letzten Abgleich wegen der Grenze für breite Blocks abgelehnte Einträge (Momentwert).
    #[prost(uint64, tag = "10")]
    pub rejected_wide_blocks: u64,
    /// Beim letzten Abgleich wegen der Set-Obergrenze verdrängte Einträge (Momentwert).
    #[prost(uint64, tag = "11")]
    pub evicted_set_entries: u64,
    /// Einträge im Backend nach dem letzten Abgleich (Momentwert).
    #[prost(uint64, tag = "12")]
    pub set_entries: u64,
    /// Angenommene signierte Nachrichten (kumulativ).
    #[prost(uint64, tag = "13")]
    pub forwards_accepted: u64,
    /// Abgelehnte signierte Nachrichten (kumulativ).
    #[prost(uint64, tag = "14")]
    pub forwards_rejected: u64,
    /// Einzeln verworfene ungültige Einträge in signierten Listen (kumulativ).
    #[prost(uint64, tag = "15")]
    pub discarded_entries: u64,
    /// Vom Empfänger wegen `max_entries` verdrängte Entscheidungen (kumulativ).
    #[prost(uint64, tag = "16")]
    pub receiver_evicted: u64,
    /// Fehlgeschlagene Backend-Abgleiche (kumulativ).
    #[prost(uint64, tag = "17")]
    pub sync_errors: u64,
    /// Von der IPC abgewiesene Peers (kumulativ).
    #[prost(uint64, tag = "18")]
    pub peers_rejected: u64,
}

/// Quelle eines wirksamen Dry-Runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum DryRunSourceKind {
    /// Nicht gesetzt.
    Unspecified = 0,
    /// Lokaler Schalter.
    Local = 1,
    /// Master-global.
    MasterGlobal = 2,
    /// Zone.
    Zone = 3,
    /// Master-Schalter für diesen Client.
    Target = 4,
    /// Noch kein gültiges Control-Frame empfangen (fail-safe Dry-Run).
    AwaitingControl = 5,
}

/// Zustand der Blockliste.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ListState {
    /// Nie ein gültiger Stand empfangen.
    Empty = 0,
    /// Gültig.
    Valid = 1,
    /// `valid_until` abgelaufen.
    Expired = 2,
}

/// Status des Enforcers.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusInfo {
    /// Name des Backends.
    #[prost(string, tag = "1")]
    pub backend: String,
    /// Dry-Run wirksam.
    #[prost(bool, tag = "2")]
    pub dry_run_active: bool,
    /// Quellen des Dry-Runs ([`DryRunSourceKind`]).
    #[prost(enumeration = "DryRunSourceKind", repeated, packed = "true", tag = "3")]
    pub dry_run_sources: Vec<i32>,
    /// Alarm: signierte Dry-Run-Information abgelaufen, Master unerreichbar.
    #[prost(bool, tag = "4")]
    pub dry_run_control_expired: bool,
    /// Dry-Run wurde durch die konfigurierte Höchstdauer beendet.
    #[prost(bool, tag = "5")]
    pub dry_run_max_duration_reached: bool,
    /// Zustand der Blockliste ([`ListState`]).
    #[prost(enumeration = "ListState", tag = "6")]
    pub list_state: i32,
    /// Version der Blockliste (0 = keine).
    #[prost(uint64, tag = "7")]
    pub list_version: u64,
    /// Lokale Sofortsperren (aktiv).
    #[prost(uint64, tag = "8")]
    pub local_entries: u64,
    /// Größe der geschützten Menge.
    #[prost(uint64, tag = "9")]
    pub protected_entries: u64,
    /// Es wird der zuletzt gültige Stand durchgesetzt (nach Dry-Run-Ende ohne gültigen Snapshot).
    #[prost(bool, tag = "10")]
    pub fallback_active: bool,
}

/// Antwort des Enforcers.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Response {
    /// Ergebnis ([`Outcome`]).
    #[prost(enumeration = "Outcome", tag = "1")]
    pub outcome: i32,
    /// Erläuterung (nur Diagnose).
    #[prost(string, tag = "2")]
    pub detail: String,
    /// Zähler.
    #[prost(message, optional, tag = "3")]
    pub counters: Option<Counters>,
    /// Status (nur bei Statusabfragen).
    #[prost(message, optional, tag = "4")]
    pub status: Option<StatusInfo>,
}

impl Response {
    /// Antwort ohne Zähler.
    #[must_use]
    pub fn simple(outcome: Outcome, detail: impl Into<String>) -> Self {
        Self {
            outcome: outcome as i32,
            detail: detail.into(),
            counters: None,
            status: None,
        }
    }
}

// ---------------------------------------------------------------------
// Rahmen
// ---------------------------------------------------------------------

/// Fehler beim Lesen/Schreiben eines Rahmens.
#[derive(Debug, Error)]
pub enum FrameError {
    /// Rahmen größer als erlaubt.
    #[error("frame of {len} bytes exceeds limit of {max} bytes")]
    TooLarge {
        /// Angekündigte Länge.
        len: usize,
        /// Limit.
        max: usize,
    },
    /// Verbindung mitten im Rahmen beendet.
    #[error("connection closed inside a frame")]
    Truncated,
    /// E/A-Fehler.
    #[error("io error: {0}")]
    Io(#[from] io::Error),
}

impl From<FrameError> for ClientError {
    fn from(e: FrameError) -> Self {
        Self::Ipc(e.to_string())
    }
}

/// Schreibt einen Rahmen (Länge + Nutzdaten) und leert den Puffer.
pub async fn write_frame<W: AsyncWrite + Unpin>(
    w: &mut W,
    payload: &[u8],
) -> std::result::Result<(), FrameError> {
    let len = u32::try_from(payload.len()).map_err(|_| FrameError::TooLarge {
        len: payload.len(),
        max: u32::MAX as usize,
    })?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await?;
    Ok(())
}

/// Liest die Rahmenlänge; `None` bei sauberem Ende vor dem Rahmen.
pub async fn read_frame_len<R: AsyncRead + Unpin>(
    r: &mut R,
) -> std::result::Result<Option<usize>, FrameError> {
    let mut hdr = [0u8; 4];
    let mut got = 0;
    while got < hdr.len() {
        let n = r.read(&mut hdr[got..]).await?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(FrameError::Truncated)
            };
        }
        got += n;
    }
    Ok(Some(u32::from_be_bytes(hdr) as usize))
}

/// Liest `len` Byte Nutzdaten.
pub async fn read_frame_body<R: AsyncRead + Unpin>(
    r: &mut R,
    len: usize,
) -> std::result::Result<Vec<u8>, FrameError> {
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await.map_err(|e| {
        if e.kind() == io::ErrorKind::UnexpectedEof {
            FrameError::Truncated
        } else {
            FrameError::Io(e)
        }
    })?;
    Ok(body)
}

/// Liest einen kompletten Rahmen mit Größenlimit; `None` bei sauberem Ende.
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> std::result::Result<Option<Vec<u8>>, FrameError> {
    let Some(len) = read_frame_len(r).await? else {
        return Ok(None);
    };
    if len > max {
        return Err(FrameError::TooLarge { len, max });
    }
    read_frame_body(r, len).await.map(Some)
}

// ---------------------------------------------------------------------
// Peer-Prüfung
// ---------------------------------------------------------------------

/// Erlaubter Peer (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPolicy {
    /// Erlaubte UID des Parser-Prozesses.
    pub uid: u32,
    /// Erlaubte (effektive) GID; `None` = nicht prüfen.
    pub gid: Option<u32>,
}

impl PeerPolicy {
    /// Ob ein Peer mit den Credentials zugelassen ist.
    #[must_use]
    pub fn allows(&self, uid: u32, gid: u32) -> bool {
        uid == self.uid && self.gid.is_none_or(|g| g == gid)
    }
}

// ---------------------------------------------------------------------
// Server
// ---------------------------------------------------------------------

/// Konfiguration des IPC-Servers.
#[derive(Debug, Clone)]
pub struct ServerConfig {
    /// Pfad des Unix-Sockets.
    pub socket_path: PathBuf,
    /// Erlaubter Peer.
    pub peer: PeerPolicy,
    /// Rahmenlimit.
    pub max_frame_bytes: usize,
    /// Zeitlimit für Lesen/Schreiben eines Rahmens.
    pub io_timeout: Duration,
    /// Zeitlimit für Leerlauf zwischen zwei Anfragen.
    pub idle_timeout: Duration,
    /// Maximale gleichzeitige Verbindungen.
    pub max_connections: usize,
}

/// Verarbeitet Anfragen.
pub trait Handler: Send + Sync + 'static {
    /// Bearbeitet eine Anfrage.
    fn handle(&self, req: Request) -> impl Future<Output = Response> + Send;
}

/// Gebundener IPC-Server.
pub struct Server {
    listener: UnixListener,
    cfg: ServerConfig,
    rejected_peers: Arc<AtomicU64>,
}

pub(crate) fn prepare_socket(path: &Path) -> Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| ClientError::Config("socket_path needs a parent directory".into()))?;
    if parent.exists() {
        let mode = std::fs::metadata(parent)?.permissions().mode();
        if mode & 0o007 != 0 {
            return Err(ClientError::Config(format!(
                "socket directory {} is accessible by others (mode {:o}); expected 0750",
                parent.display(),
                mode & 0o777
            )));
        }
    } else {
        std::fs::create_dir_all(parent)?;
        std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o750))?;
    }
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
        Ok(_) => {
            return Err(ClientError::Config(format!(
                "{} exists and is not a socket",
                path.display()
            )))
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    Ok(())
}

impl Server {
    /// Bindet den Socket (Verzeichnis 0750 falls neu angelegt, Socket 0660).
    pub fn bind(cfg: ServerConfig) -> Result<Self> {
        prepare_socket(&cfg.socket_path)?;
        let listener = UnixListener::bind(&cfg.socket_path)?;
        std::fs::set_permissions(&cfg.socket_path, std::fs::Permissions::from_mode(0o660))?;
        Ok(Self {
            listener,
            cfg,
            rejected_peers: Arc::new(AtomicU64::new(0)),
        })
    }

    /// Zähler der abgewiesenen Peers (geteilt mit dem Server).
    #[must_use]
    pub fn rejected_peers(&self) -> Arc<AtomicU64> {
        self.rejected_peers.clone()
    }

    /// Nimmt Verbindungen an (kehrt nur bei einem Fehler zurück).
    pub async fn run<H: Handler>(self, handler: Arc<H>) -> Result<()> {
        let sem = Arc::new(Semaphore::new(self.cfg.max_connections.max(1)));
        loop {
            let stream = match self.listener.accept().await {
                Ok((s, _)) => s,
                Err(e) => {
                    tracing::warn!("ipc accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            let allowed = match stream.peer_cred() {
                Ok(c) => self.cfg.peer.allows(c.uid(), c.gid()),
                Err(e) => {
                    tracing::warn!("ipc peer credentials unavailable: {e}");
                    false
                }
            };
            if !allowed {
                self.rejected_peers.fetch_add(1, Ordering::Relaxed);
                tracing::warn!("ipc connection from unauthorized peer rejected");
                continue;
            }
            let Ok(permit) = sem.clone().try_acquire_owned() else {
                tracing::warn!("ipc connection limit reached, connection dropped");
                continue;
            };
            let h = handler.clone();
            let cfg = self.cfg.clone();
            tokio::spawn(async move {
                serve_connection(stream, h, &cfg).await;
                drop(permit);
            });
        }
    }
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response, io_timeout: Duration) -> bool {
    matches!(
        tokio::time::timeout(io_timeout, write_frame(w, &resp.encode_to_vec())).await,
        Ok(Ok(()))
    )
}

async fn serve_connection<H: Handler>(mut stream: UnixStream, handler: Arc<H>, cfg: &ServerConfig) {
    loop {
        let len = match tokio::time::timeout(cfg.idle_timeout, read_frame_len(&mut stream)).await {
            Ok(Ok(Some(l))) => l,
            _ => return,
        };
        if len > cfg.max_frame_bytes {
            let msg = format!(
                "frame of {len} bytes exceeds limit of {}",
                cfg.max_frame_bytes
            );
            send(
                &mut stream,
                &Response::simple(Outcome::RejectedInvalid, msg),
                cfg.io_timeout,
            )
            .await;
            return;
        }
        let body =
            match tokio::time::timeout(cfg.io_timeout, read_frame_body(&mut stream, len)).await {
                Ok(Ok(b)) => b,
                _ => return,
            };
        let resp = match Request::decode(body.as_slice()) {
            Ok(req) => handler.handle(req).await,
            Err(_) => Response::simple(Outcome::RejectedInvalid, "undecodable request"),
        };
        if !send(&mut stream, &resp, cfg.io_timeout).await {
            return;
        }
    }
}

// ---------------------------------------------------------------------
// Client
// ---------------------------------------------------------------------

/// Sendet eine Anfrage über eine neue Verbindung und wartet auf die Antwort.
pub async fn request(
    socket: &Path,
    req: &Request,
    max_frame_bytes: usize,
    timeout: Duration,
) -> Result<Response> {
    let fut = async {
        let mut s = UnixStream::connect(socket).await?;
        write_frame(&mut s, &req.encode_to_vec()).await?;
        let body = read_frame(&mut s, max_frame_bytes)
            .await?
            .ok_or_else(|| ClientError::Ipc("connection closed without response".into()))?;
        Response::decode(body.as_slice())
            .map_err(|e| ClientError::Ipc(format!("bad response: {e}")))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| ClientError::Ipc("request timed out".into()))?
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::TempDir;

    struct Echo;
    impl Handler for Echo {
        async fn handle(&self, req: Request) -> Response {
            match req.body {
                Some(request::Body::Status(_)) => Response::simple(Outcome::Applied, "status"),
                Some(request::Body::ImmediateBlock(b)) => {
                    Response::simple(Outcome::Blocked, b.scenario)
                }
                Some(request::Body::Forward(f)) => Response::simple(
                    Outcome::Applied,
                    format!("{}:{}", f.kind, f.signed.map_or(0, |s| s.payload.len())),
                ),
                Some(request::Body::ExtraProtected(e)) => {
                    Response::simple(Outcome::Applied, e.addrs.len().to_string())
                }
                None => Response::simple(Outcome::RejectedInvalid, "empty"),
            }
        }
    }

    async fn own_ids() -> (u32, u32) {
        let (a, _b) = UnixStream::pair().unwrap();
        let c = a.peer_cred().unwrap();
        (c.uid(), c.gid())
    }

    fn cfg(dir: &TempDir, peer: PeerPolicy, max: usize) -> ServerConfig {
        ServerConfig {
            socket_path: dir.path().join("run").join("enforcer.sock"),
            peer,
            max_frame_bytes: max,
            io_timeout: Duration::from_millis(500),
            idle_timeout: Duration::from_millis(500),
            max_connections: 4,
        }
    }

    #[test]
    fn messages_roundtrip() {
        let r = Request::forward(
            ForwardKind::Delta,
            Signed {
                payload: vec![1, 2, 3],
                key_id: vec![4],
                signature: vec![5],
            },
        );
        assert_eq!(Request::decode(r.encode_to_vec().as_slice()).unwrap(), r);
        let i = Request::immediate(ImmediateBlock {
            ip: vec![192, 0, 2, 1],
            scope: BlockScope::Address as i32,
            scenario: "ssh".into(),
            ttl_secs: 60,
        });
        assert_eq!(Request::decode(i.encode_to_vec().as_slice()).unwrap(), i);
        let resp = Response {
            outcome: Outcome::WouldBlock as i32,
            detail: "x".into(),
            counters: Some(Counters {
                would_block_total: 3,
                ..Default::default()
            }),
            status: Some(StatusInfo {
                dry_run_sources: vec![DryRunSourceKind::Zone as i32],
                ..Default::default()
            }),
        };
        assert_eq!(
            Response::decode(resp.encode_to_vec().as_slice()).unwrap(),
            resp
        );
        assert_eq!(resp.outcome(), Outcome::WouldBlock);
    }

    #[tokio::test]
    async fn frames_roundtrip_and_limits() {
        let (mut a, mut b) = tokio::io::duplex(1 << 16);
        write_frame(&mut a, b"hello").await.unwrap();
        write_frame(&mut a, b"").await.unwrap();
        assert_eq!(read_frame(&mut b, 100).await.unwrap().unwrap(), b"hello");
        assert_eq!(read_frame(&mut b, 100).await.unwrap().unwrap(), b"");
        write_frame(&mut a, &[0u8; 200]).await.unwrap();
        assert!(matches!(
            read_frame(&mut b, 100).await,
            Err(FrameError::TooLarge { len: 200, max: 100 })
        ));
        // Nach TooLarge ist der Rahmenkörper noch ungelesen (Server schließt dann).
        assert_eq!(read_frame_body(&mut b, 200).await.unwrap().len(), 200);
        drop(a);
        assert!(matches!(
            read_frame(&mut b, 100).await,
            Ok(None) | Err(FrameError::Truncated)
        ));
    }

    #[tokio::test]
    async fn truncated_frame_is_detected() {
        let (mut a, mut b) = tokio::io::duplex(1024);
        a.write_all(&[0, 0, 0, 10, 1, 2]).await.unwrap();
        drop(a);
        assert!(matches!(
            read_frame(&mut b, 100).await,
            Err(FrameError::Truncated)
        ));
    }

    #[test]
    fn peer_policy() {
        let p = PeerPolicy {
            uid: 1000,
            gid: Some(1000),
        };
        assert!(p.allows(1000, 1000));
        assert!(!p.allows(1001, 1000));
        assert!(!p.allows(1000, 1001));
        assert!(!p.allows(0, 0));
        let p = PeerPolicy { uid: 5, gid: None };
        assert!(p.allows(5, 77));
    }

    #[tokio::test]
    async fn server_serves_allowed_peer_and_sets_permissions() {
        let dir = TempDir::new();
        let (uid, gid) = own_ids().await;
        let c = cfg(
            &dir,
            PeerPolicy {
                uid,
                gid: Some(gid),
            },
            1024,
        );
        let path = c.socket_path.clone();
        let server = Server::bind(c).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o660);
        let dmode = std::fs::metadata(path.parent().unwrap())
            .unwrap()
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(dmode, 0o750);
        let task = tokio::spawn(server.run(Arc::new(Echo)));
        let r = request(&path, &Request::status(), 1024, Duration::from_secs(2))
            .await
            .unwrap();
        assert_eq!(r.outcome(), Outcome::Applied);
        // mehrere Anfragen über eine Verbindung
        let mut s = UnixStream::connect(&path).await.unwrap();
        for i in 0..3 {
            let req = Request::immediate(ImmediateBlock {
                scenario: format!("s{i}"),
                ..Default::default()
            });
            write_frame(&mut s, &req.encode_to_vec()).await.unwrap();
            let body = read_frame(&mut s, 1024).await.unwrap().unwrap();
            assert_eq!(
                Response::decode(body.as_slice()).unwrap().detail,
                format!("s{i}")
            );
        }
        task.abort();
    }

    #[tokio::test]
    async fn server_rejects_foreign_peer() {
        let dir = TempDir::new();
        let (uid, _) = own_ids().await;
        let c = cfg(
            &dir,
            PeerPolicy {
                uid: uid.wrapping_add(1),
                gid: None,
            },
            1024,
        );
        let path = c.socket_path.clone();
        let server = Server::bind(c).unwrap();
        let rejected = server.rejected_peers();
        let task = tokio::spawn(server.run(Arc::new(Echo)));
        let r = request(&path, &Request::status(), 1024, Duration::from_secs(2)).await;
        assert!(r.is_err(), "foreign peer must not get an answer");
        assert_eq!(rejected.load(Ordering::Relaxed), 1);
        task.abort();
    }

    #[tokio::test]
    async fn server_rejects_oversized_and_garbage_frames() {
        let dir = TempDir::new();
        let (uid, gid) = own_ids().await;
        let c = cfg(
            &dir,
            PeerPolicy {
                uid,
                gid: Some(gid),
            },
            64,
        );
        let path = c.socket_path.clone();
        let task = tokio::spawn(Server::bind(c).unwrap().run(Arc::new(Echo)));
        // zu groß
        let mut s = UnixStream::connect(&path).await.unwrap();
        s.write_all(&1000u32.to_be_bytes()).await.unwrap();
        let body = read_frame(&mut s, 1024).await.unwrap().unwrap();
        assert_eq!(
            Response::decode(body.as_slice()).unwrap().outcome(),
            Outcome::RejectedInvalid
        );
        // Müll
        let mut s = UnixStream::connect(&path).await.unwrap();
        write_frame(&mut s, &[0xff, 0xff, 0xff, 0xff])
            .await
            .unwrap();
        let body = read_frame(&mut s, 1024).await.unwrap().unwrap();
        assert_eq!(
            Response::decode(body.as_slice()).unwrap().outcome(),
            Outcome::RejectedInvalid
        );
        // leere Anfrage
        let mut s = UnixStream::connect(&path).await.unwrap();
        write_frame(&mut s, &[]).await.unwrap();
        let body = read_frame(&mut s, 1024).await.unwrap().unwrap();
        assert_eq!(
            Response::decode(body.as_slice()).unwrap().outcome(),
            Outcome::RejectedInvalid
        );
        // Teilrahmen: Timeout schließt die Verbindung
        let mut s = UnixStream::connect(&path).await.unwrap();
        s.write_all(&[0, 0, 0, 8, 1]).await.unwrap();
        let r = tokio::time::timeout(Duration::from_secs(3), read_frame(&mut s, 1024)).await;
        assert!(matches!(r, Ok(Ok(None)) | Ok(Err(_))));
        task.abort();
    }

    #[test]
    fn bind_refuses_open_directory_and_non_socket() {
        let dir = TempDir::new();
        let open = dir.path().join("open");
        std::fs::create_dir(&open).unwrap();
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o755)).unwrap();
        let mut c = cfg(&dir, PeerPolicy { uid: 0, gid: None }, 64);
        c.socket_path = open.join("s.sock");
        assert!(Server::bind(c.clone()).is_err());
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o750)).unwrap();
        std::fs::write(&c.socket_path, b"x").unwrap();
        assert!(Server::bind(c).is_err());
    }
}
