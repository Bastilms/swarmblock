//! Lokale IPC zwischen dem unprivilegierten Prozess (`run`: Netz, TLS,
//! Transport) und dem kleinen privilegierten Prozess (`apply-daemon`:
//! Signaturprüfung, Sollmenge, Backend) – TECH_STACK 2.10 "Privilegientrennung
//! Bouncer-Agent", Muster des Client-Enforcers (2.2).
//!
//! Der privilegierte Prozess nimmt ausschließlich **typisierte** Werte an:
//!
//! * `Forward`: die ORIGINAL signierten Snapshot-/Delta-Bytes (`Signed`) plus
//!   die Art; geprüft (Signatur, Zone, Version, `valid_until`, Präfixgrenzen,
//!   Never-Block …) wird im privilegierten Prozess selbst. Der
//!   unprivilegierte Prozess ist nur Transport.
//! * `Endpoints`: Host-Adressen (4 bzw. 16 Byte) des Remote-Bouncers, die nur
//!   schützen (Never-Block), höchstens [`MAX_ENDPOINT_ADDRS`].
//! * `Status`: nur lesend.
//!
//! Der Rahmen ist `u32` (BE) Länge plus prost-Nachricht. Unter Unix lauscht der
//! Server auf einem Unix-Socket und prüft jeden Peer per `SO_PEERCRED`
//! (`LOCAL_PEERCRED` auf FreeBSD) gegen die konfigurierte UID/GID. Die
//! Verarbeitung ist über beliebige Streams testbar; die Windows-Variante
//! (Named Pipe) ist nur skizziert (siehe README).

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_proto::v1::Signed;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{AgentError, Result};

/// Höchstzahl gemeldeter Endpunkt-Adressen.
pub const MAX_ENDPOINT_ADDRS: usize = 16;

/// Art der weitergereichten Nachricht.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ForwardKind {
    /// Ungesetzt (ungültig).
    Unspecified = 0,
    /// Signierter Snapshot.
    Snapshot = 1,
    /// Signiertes Delta.
    Delta = 2,
}

/// Original signierte Nachricht.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Forward {
    /// [`ForwardKind`].
    #[prost(enumeration = "ForwardKind", tag = "1")]
    pub kind: i32,
    /// Unveränderte `Signed`-Nachricht des Masters.
    #[prost(message, optional, tag = "2")]
    pub signed: Option<Signed>,
}

/// Adressen des Remote-Bouncers (nur schützend).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Endpoints {
    /// Je Adresse 4 (IPv4) oder 16 (IPv6) Byte.
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub addrs: Vec<Vec<u8>>,
}

/// Statusabfrage.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusRequest {}

/// Anfrage.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Request {
    /// Inhalt.
    #[prost(oneof = "request::Body", tags = "1, 2, 3")]
    pub body: Option<request::Body>,
}

/// Varianten von [`Request`].
pub mod request {
    /// Inhalt einer Anfrage.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        /// Signierte Liste.
        #[prost(message, tag = "1")]
        Forward(super::Forward),
        /// Endpunkt-Adressen.
        #[prost(message, tag = "2")]
        Endpoints(super::Endpoints),
        /// Status.
        #[prost(message, tag = "3")]
        Status(super::StatusRequest),
    }
}

impl Request {
    /// Anfrage `Forward`.
    #[must_use]
    pub fn forward(kind: ForwardKind, signed: Signed) -> Self {
        Self {
            body: Some(request::Body::Forward(Forward {
                kind: kind as i32,
                signed: Some(signed),
            })),
        }
    }

    /// Anfrage `Endpoints`.
    #[must_use]
    pub fn endpoints(addrs: &[std::net::IpAddr]) -> Self {
        Self {
            body: Some(request::Body::Endpoints(Endpoints {
                addrs: addrs
                    .iter()
                    .map(|a| match a {
                        std::net::IpAddr::V4(v) => v.octets().to_vec(),
                        std::net::IpAddr::V6(v) => v.octets().to_vec(),
                    })
                    .collect(),
            })),
        }
    }

    /// Anfrage `Status`.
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
    /// Ungesetzt.
    Unspecified = 0,
    /// Nachricht angenommen.
    Applied = 1,
    /// Delta passt nicht; Snapshot nötig.
    NeedSnapshot = 2,
    /// Nachricht verworfen (Prüfung fehlgeschlagen); `detail` nennt den Grund.
    Rejected = 3,
    /// Anfrage ungültig (kein typisierter Wert, falsche Größe, …).
    Invalid = 4,
    /// Erfolgreich (Endpunkte, Status).
    Ok = 5,
}

/// Zustand der Liste im privilegierten Prozess.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ListState {
    /// Noch nie ein gültiger Stand empfangen.
    Empty = 0,
    /// Gültig.
    Valid = 1,
    /// `valid_until` abgelaufen.
    Expired = 2,
}

/// Status des privilegierten Prozesses.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusInfo {
    /// Version des aktuellen Standes (0 = keiner).
    #[prost(uint64, tag = "1")]
    pub current_version: u64,
    /// Persistierter Rollback-Zähler.
    #[prost(uint64, tag = "2")]
    pub persisted_version: u64,
    /// [`ListState`].
    #[prost(enumeration = "ListState", tag = "3")]
    pub list_state: i32,
    /// Einträge im Ziel nach dem letzten Abgleich.
    #[prost(uint64, tag = "4")]
    pub entries: u64,
    /// Zeitpunkt des letzten erfolgreichen Abgleichs (Unix-Millisekunden).
    #[prost(int64, tag = "5")]
    pub last_sync_ok_ms: i64,
    /// Der letzte Abgleich ist fehlgeschlagen.
    #[prost(bool, tag = "6")]
    pub sync_failing: bool,
    /// Wegen der Obergrenze verdrängte Einträge (letzter Abgleich).
    #[prost(uint64, tag = "7")]
    pub evicted: u64,
    /// Dry-Run ist wirksam.
    #[prost(bool, tag = "8")]
    pub dry_run: bool,
    /// `valid_until` des aktuellen Standes (Unix-Millisekunden, 0 = keiner).
    #[prost(int64, tag = "9")]
    pub list_valid_until_ms: i64,
    /// Fehlgeschlagene Quellenabfragen der Never-Block-Ableitung seit dem
    /// Start.
    #[prost(uint64, tag = "10")]
    pub protect_derive_failures: u64,
}

/// Antwort.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Response {
    /// [`Outcome`].
    #[prost(enumeration = "Outcome", tag = "1")]
    pub outcome: i32,
    /// Kurzer Grund (nur Log).
    #[prost(string, tag = "2")]
    pub detail: String,
    /// Aktueller Status (bei jeder gültigen Antwort).
    #[prost(message, optional, tag = "3")]
    pub status: Option<StatusInfo>,
}

impl Response {
    /// Antwort ohne Status.
    #[must_use]
    pub fn simple(outcome: Outcome, detail: impl Into<String>) -> Self {
        Self {
            outcome: outcome as i32,
            detail: detail.into(),
            status: None,
        }
    }
}

// ---------------------------------------------------------------------
// Rahmen
// ---------------------------------------------------------------------

/// Schreibt einen Rahmen (Länge + Nutzdaten) und leert den Puffer.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await
}

/// Liest die Rahmenlänge; `None` bei sauberem Ende vor dem Rahmen.
async fn read_frame_len<R: AsyncRead + Unpin>(r: &mut R) -> io::Result<Option<usize>> {
    let mut hdr = [0u8; 4];
    let mut got = 0;
    while got < hdr.len() {
        let n = r.read(&mut hdr[got..]).await?;
        if n == 0 {
            return if got == 0 {
                Ok(None)
            } else {
                Err(io::ErrorKind::UnexpectedEof.into())
            };
        }
        got += n;
    }
    Ok(Some(u32::from_be_bytes(hdr) as usize))
}

/// Liest einen kompletten Rahmen mit Größenlimit (`None` bei sauberem Ende).
pub async fn read_frame<R: AsyncRead + Unpin>(
    r: &mut R,
    max: usize,
) -> io::Result<Option<Vec<u8>>> {
    let Some(len) = read_frame_len(r).await? else {
        return Ok(None);
    };
    if len > max {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("frame of {len} bytes exceeds the limit of {max} bytes"),
        ));
    }
    let mut body = vec![0u8; len];
    r.read_exact(&mut body).await?;
    Ok(Some(body))
}

// ---------------------------------------------------------------------
// Server (streamgenerisch)
// ---------------------------------------------------------------------

/// Verarbeitet Anfragen.
pub trait Handler: Send + Sync + 'static {
    /// Bearbeitet eine Anfrage.
    fn handle(&self, req: Request) -> impl Future<Output = Response> + Send;
}

/// Grenzen einer Verbindung.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Rahmenlimit.
    pub max_frame_bytes: usize,
    /// Zeitlimit für Lesen/Schreiben eines Rahmens.
    pub io_timeout: Duration,
    /// Zeitlimit für Leerlauf zwischen zwei Anfragen.
    pub idle_timeout: Duration,
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response, io_timeout: Duration) -> bool {
    use prost::Message;
    matches!(
        tokio::time::timeout(io_timeout, write_frame(w, &resp.encode_to_vec())).await,
        Ok(Ok(()))
    )
}

/// Bedient eine Verbindung bis zum Ende, Fehler oder Zeitüberschreitung.
pub async fn serve_connection<S, H>(mut stream: S, handler: Arc<H>, limits: Limits)
where
    S: AsyncRead + AsyncWrite + Unpin,
    H: Handler,
{
    use prost::Message;
    loop {
        let len = match tokio::time::timeout(limits.idle_timeout, read_frame_len(&mut stream)).await
        {
            Ok(Ok(Some(l))) => l,
            _ => return,
        };
        if len > limits.max_frame_bytes {
            let msg = format!(
                "frame of {len} bytes exceeds the limit of {}",
                limits.max_frame_bytes
            );
            send(
                &mut stream,
                &Response::simple(Outcome::Invalid, msg),
                limits.io_timeout,
            )
            .await;
            return;
        }
        let mut body = vec![0u8; len];
        match tokio::time::timeout(limits.io_timeout, stream.read_exact(&mut body)).await {
            Ok(Ok(_)) => {}
            _ => return,
        }
        let resp = match Request::decode(body.as_slice()) {
            Ok(req) => handler.handle(req).await,
            Err(_) => Response::simple(Outcome::Invalid, "undecodable request"),
        };
        if !send(&mut stream, &resp, limits.io_timeout).await {
            return;
        }
    }
}

/// Höchstzahl gleichzeitiger IPC-Verbindungen (Unix-Socket und Named Pipe).
pub const MAX_IPC_CONNECTIONS: usize = 4;

/// Bedient `stream` in einer eigenen Task, solange ein Platz im Semaphor frei
/// ist; sonst wird die Verbindung sofort verworfen (`false`). Gemeinsam für
/// Unix-Socket und Named Pipe, damit beide dieselben Grenzen
/// (Verbindungszahl, Rahmenlimit vor der Allokation, Zeitlimits in
/// [`serve_connection`]) einhalten.
pub fn spawn_limited<S, H>(
    sem: &Arc<tokio::sync::Semaphore>,
    stream: S,
    handler: Arc<H>,
    limits: Limits,
) -> bool
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    H: Handler,
{
    let Ok(permit) = sem.clone().try_acquire_owned() else {
        tracing::warn!("ipc connection limit reached, connection dropped");
        return false;
    };
    tokio::spawn(async move {
        serve_connection(stream, handler, limits).await;
        drop(permit);
    });
    true
}

/// Sendet eine Anfrage über `stream` und wartet auf die Antwort.
pub async fn call<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut S,
    req: &Request,
    max_frame_bytes: usize,
    timeout: Duration,
) -> Result<Response> {
    use prost::Message;
    let fut = async {
        write_frame(stream, &req.encode_to_vec()).await?;
        let body = read_frame(stream, max_frame_bytes)
            .await?
            .ok_or_else(|| io::Error::new(io::ErrorKind::UnexpectedEof, "no response"))?;
        Response::decode(body.as_slice())
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e.to_string()))
    };
    tokio::time::timeout(timeout, fut)
        .await
        .map_err(|_| AgentError::Ipc("request timed out".into()))?
        .map_err(|e| AgentError::Ipc(e.to_string()))
}

// ---------------------------------------------------------------------
// Unix: Socket mit Peer-Prüfung
// ---------------------------------------------------------------------

/// Erlaubter Peer (`SO_PEERCRED`/`LOCAL_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPolicy {
    /// Erlaubte UID des unprivilegierten Prozesses.
    pub uid: u32,
    /// Erlaubte (effektive) GID; `None` = nicht prüfen.
    pub gid: Option<u32>,
}

impl PeerPolicy {
    /// Ob ein Peer mit diesen Credentials zugelassen ist.
    #[must_use]
    pub fn allows(&self, uid: u32, gid: u32) -> bool {
        uid == self.uid && self.gid.is_none_or(|g| g == gid)
    }
}

#[cfg(unix)]
pub use unix::{connect, UnixServer};

#[cfg(unix)]
mod unix {
    use std::os::unix::fs::{FileTypeExt, PermissionsExt};
    use std::path::{Path, PathBuf};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use tokio::net::{UnixListener, UnixStream};
    use tokio::sync::Semaphore;

    use super::{spawn_limited, Handler, Limits, PeerPolicy};
    use crate::error::{AgentError, Result};

    /// Gebundener IPC-Server.
    pub struct UnixServer {
        listener: UnixListener,
        peer: PeerPolicy,
        limits: Limits,
        max_connections: usize,
        rejected_peers: Arc<AtomicU64>,
    }

    fn prepare_socket(path: &Path) -> Result<()> {
        use std::os::unix::fs::{DirBuilderExt, MetadataExt};
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .ok_or_else(|| AgentError::Config("ipc.socket_path needs a parent directory".into()))?;
        match std::fs::symlink_metadata(parent) {
            Ok(_) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                if let Some(grand) = parent.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(grand)?;
                }
                std::fs::DirBuilder::new().mode(0o750).create(parent)?;
            }
            Err(e) => return Err(e.into()),
        }
        // Kein Folgen von Symlinks, Eigentümer = eigener (effektiver) Benutzer,
        // nicht für Gruppe/Andere schreibbar und nicht für Andere zugänglich:
        // sonst könnten Dritte den Socket austauschen oder umlenken.
        let meta = std::fs::symlink_metadata(parent)?;
        if !meta.is_dir() {
            return Err(AgentError::Config(format!(
                "socket directory {} is not a directory (symlinks are refused)",
                parent.display()
            )));
        }
        let euid = rustix::process::geteuid().as_raw();
        if meta.uid() != euid {
            return Err(AgentError::Config(format!(
                "socket directory {} is owned by uid {}, expected the effective uid {euid}",
                parent.display(),
                meta.uid()
            )));
        }
        let mode = meta.permissions().mode();
        if mode & 0o027 != 0 {
            return Err(AgentError::Config(format!(
                "socket directory {} is writable by the group or accessible by others (mode {:o}); expected 0750",
                parent.display(),
                mode & 0o777
            )));
        }
        match std::fs::symlink_metadata(path) {
            Ok(m) if m.file_type().is_socket() => std::fs::remove_file(path)?,
            Ok(_) => {
                return Err(AgentError::Config(format!(
                    "{} exists and is not a socket",
                    path.display()
                )))
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    /// Bindet den Socket mit Modus 0660 ohne `umask` (prozessweit, nicht
    /// thread-sicher) und ohne `chmod` auf den endgültigen Pfad: Der Socket
    /// entsteht in einem privaten Unterverzeichnis (0700, nur wir), erhält dort
    /// seine Rechte und wird dann atomar an den Zielpfad umbenannt. Ein
    /// gebundener Socket bleibt nach dem Umbenennen gültig.
    fn bind_private(path: &Path) -> Result<UnixListener> {
        use std::os::unix::fs::DirBuilderExt;
        let parent = path
            .parent()
            .ok_or_else(|| AgentError::Config("ipc.socket_path needs a parent directory".into()))?;
        let name = path
            .file_name()
            .ok_or_else(|| AgentError::Config("ipc.socket_path needs a file name".into()))?;
        let stage = parent.join(format!(
            ".s{}",
            &uuid::Uuid::now_v7().simple().to_string()[24..]
        ));
        std::fs::DirBuilder::new().mode(0o700).create(&stage)?;
        let result = (|| -> Result<UnixListener> {
            let tmp = stage.join("s");
            let listener = UnixListener::bind(&tmp)?;
            std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o660))?;
            std::fs::rename(&tmp, parent.join(name))?;
            Ok(listener)
        })();
        let _ = std::fs::remove_file(stage.join("s"));
        let _ = std::fs::remove_dir(&stage);
        result
    }

    impl UnixServer {
        /// Bindet den Socket (Verzeichnis 0750 falls neu angelegt, Socket 0660).
        pub fn bind(
            path: &Path,
            peer: PeerPolicy,
            limits: Limits,
            max_connections: usize,
        ) -> Result<Self> {
            prepare_socket(path)?;
            let listener = bind_private(path)?;
            Ok(Self {
                listener,
                peer,
                limits,
                max_connections,
                rejected_peers: Arc::new(AtomicU64::new(0)),
            })
        }

        /// Zähler der abgewiesenen Peers.
        #[must_use]
        pub fn rejected_peers(&self) -> Arc<AtomicU64> {
            self.rejected_peers.clone()
        }

        /// Nimmt Verbindungen an (kehrt nur nach Abbruch des Futures zurück).
        pub async fn run<H: Handler>(self, handler: Arc<H>) {
            let sem = Arc::new(Semaphore::new(self.max_connections.max(1)));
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
                    Ok(c) => self.peer.allows(c.uid(), c.gid()),
                    Err(e) => {
                        tracing::warn!("ipc peer credentials unavailable: {e}");
                        false
                    }
                };
                if !allowed {
                    self.rejected_peers.fetch_add(1, Ordering::Relaxed);
                    tracing::warn!("ipc connection from an unauthorized peer rejected");
                    continue;
                }
                spawn_limited(&sem, stream, handler.clone(), self.limits);
            }
        }
    }

    /// Verbindet sich mit dem Socket.
    pub async fn connect(path: &PathBuf) -> Result<UnixStream> {
        UnixStream::connect(path)
            .await
            .map_err(|e| AgentError::Ipc(format!("cannot connect to {}: {e}", path.display())))
    }
}

// ---------------------------------------------------------------------
// Windows: Named Pipe (Skizze, nicht ausgeführt)
// ---------------------------------------------------------------------

/// Named-Pipe-Variante für Windows. **Skizze:** kompiliert nur unter Windows
/// und wurde nicht ausgeführt. Die Pipe nimmt keine Remote-Clients an und
/// erlaubt nur eine erste Instanz (kein Übernehmen durch andere Prozesse). Eine
/// eigene ACL (nur das Dienstkonto des unprivilegierten Prozesses) lässt sich
/// ohne `unsafe` bzw. zusätzliche Windows-Crates nicht setzen; es gilt die
/// Standard-ACL des erzeugenden Dienstes (siehe README, „Bekannte Grenzen“).
#[cfg(windows)]
pub mod windows {
    use std::sync::Arc;

    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    use tokio::sync::Semaphore;

    use super::{spawn_limited, Handler, Limits, MAX_IPC_CONNECTIONS};
    use crate::error::{AgentError, Result};

    /// Bedient die Pipe `name` (`\\.\pipe\...`) bis zum Abbruch des Futures.
    pub async fn serve<H: Handler>(name: &str, handler: Arc<H>, limits: Limits) -> Result<()> {
        let mut server = ServerOptions::new()
            .first_pipe_instance(true)
            .reject_remote_clients(true)
            .create(name)
            .map_err(|e| AgentError::Ipc(format!("cannot create the pipe {name}: {e}")))?;
        let sem = Arc::new(Semaphore::new(MAX_IPC_CONNECTIONS));
        loop {
            server
                .connect()
                .await
                .map_err(|e| AgentError::Ipc(format!("pipe connect failed: {e}")))?;
            let connected = server;
            server = ServerOptions::new()
                .reject_remote_clients(true)
                .create(name)
                .map_err(|e| AgentError::Ipc(format!("cannot create the pipe {name}: {e}")))?;
            // Über dem Limit wird die Verbindung sofort getrennt; Rahmenlimit
            // und Zeitlimits gelten über `serve_connection` wie unter Unix.
            spawn_limited(&sem, connected, handler.clone(), limits);
        }
    }

    /// Öffnet die Pipe als Client.
    pub fn connect(name: &str) -> Result<tokio::net::windows::named_pipe::NamedPipeClient> {
        ClientOptions::new()
            .open(name)
            .map_err(|e| AgentError::Ipc(format!("cannot open the pipe {name}: {e}")))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::sync::Semaphore;

    struct Echo;
    impl Handler for Echo {
        async fn handle(&self, _req: Request) -> Response {
            Response::simple(Outcome::Ok, "echo")
        }
    }

    fn limits(max_frame: usize) -> Limits {
        Limits {
            max_frame_bytes: max_frame,
            io_timeout: Duration::from_millis(300),
            idle_timeout: Duration::from_secs(5),
        }
    }

    #[tokio::test]
    async fn spawn_limited_caps_connections() {
        let sem = Arc::new(Semaphore::new(2));
        let handler = Arc::new(Echo);
        let mut clients = Vec::new();
        for _ in 0..2 {
            let (c, s) = tokio::io::duplex(4096);
            assert!(spawn_limited(&sem, s, handler.clone(), limits(1024)));
            clients.push(c);
        }
        // dritte Verbindung: verworfen, der Client sieht Ende der Verbindung
        let (mut c3, s3) = tokio::io::duplex(4096);
        assert!(!spawn_limited(&sem, s3, handler.clone(), limits(1024)));
        let mut buf = [0u8; 1];
        assert_eq!(c3.read(&mut buf).await.unwrap(), 0);
        // ein Platz wird frei, sobald eine Verbindung endet
        drop(clients.pop());
        let mut freed = false;
        for _ in 0..50 {
            tokio::time::sleep(Duration::from_millis(20)).await;
            let (_c, s) = tokio::io::duplex(64);
            if spawn_limited(&sem, s, handler.clone(), limits(1024)) {
                freed = true;
                break;
            }
        }
        assert!(freed);
    }

    #[tokio::test]
    async fn oversized_frame_is_refused_before_allocation() {
        let (mut c, s) = tokio::io::duplex(4096);
        let h = tokio::spawn(serve_connection(s, Arc::new(Echo), limits(1024)));
        // Länge 4 GiB - 1 angekündigt, kein Inhalt: Antwort „Invalid“, Ende.
        c.write_all(&u32::MAX.to_be_bytes()).await.unwrap();
        let body = read_frame(&mut c, 4096).await.unwrap().unwrap();
        let resp = <Response as prost::Message>::decode(body.as_slice()).unwrap();
        assert_eq!(resp.outcome(), Outcome::Invalid);
        h.await.unwrap();
    }

    #[tokio::test]
    async fn stalled_body_times_out() {
        let (mut c, s) = tokio::io::duplex(4096);
        let h = tokio::spawn(serve_connection(s, Arc::new(Echo), limits(1024)));
        c.write_all(&10u32.to_be_bytes()).await.unwrap();
        // Rest nie gesendet: io_timeout beendet die Verbindung
        tokio::time::timeout(Duration::from_secs(3), h)
            .await
            .unwrap()
            .unwrap();
    }

    #[cfg(unix)]
    mod unix_dir {
        use super::super::*;
        use crate::fsutil::TempDir;
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        fn policy() -> PeerPolicy {
            PeerPolicy {
                uid: rustix::process::geteuid().as_raw(),
                gid: None,
            }
        }

        fn lim() -> Limits {
            Limits {
                max_frame_bytes: 1024,
                io_timeout: Duration::from_secs(1),
                idle_timeout: Duration::from_secs(1),
            }
        }

        #[tokio::test]
        async fn bind_sets_socket_mode_without_chmod_on_the_final_path() {
            let t = TempDir::new();
            let dir = t.path().join("run");
            let p = dir.join("apply.sock");
            let _s = UnixServer::bind(&p, policy(), lim(), 4).unwrap();
            let m = std::fs::metadata(&p).unwrap();
            assert_eq!(m.permissions().mode() & 0o777, 0o660);
            assert_eq!(
                std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777,
                0o750
            );
            // keine Reste des Staging-Verzeichnisses
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            assert_eq!(m.uid(), rustix::process::geteuid().as_raw());
        }

        #[tokio::test]
        async fn directory_must_be_a_private_real_directory() {
            let t = TempDir::new();
            // Gruppe schreibbar
            let d1 = t.path().join("d1");
            std::fs::create_dir(&d1).unwrap();
            std::fs::set_permissions(&d1, std::fs::Permissions::from_mode(0o770)).unwrap();
            assert!(UnixServer::bind(&d1.join("s"), policy(), lim(), 4).is_err());
            // für Andere zugänglich
            std::fs::set_permissions(&d1, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(UnixServer::bind(&d1.join("s"), policy(), lim(), 4).is_err());
            // Symlink auf ein gutes Verzeichnis wird nicht akzeptiert
            let real = t.path().join("real");
            std::fs::create_dir(&real).unwrap();
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750)).unwrap();
            let link = t.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(UnixServer::bind(&link.join("s"), policy(), lim(), 4).is_err());
            // 0750 und eigener Benutzer: in Ordnung
            UnixServer::bind(&real.join("s"), policy(), lim(), 4).unwrap();
        }
    }
}
