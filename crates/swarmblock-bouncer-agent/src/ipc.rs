//! Local IPC between the unprivileged process (`run`: network, TLS,
//! transport) and the small privileged process (`apply-daemon`:
//! signature check, target set, backend) – TECH_STACK 2.10 "Privilege separation
//! bouncer agent", modeled on the client enforcer (2.2).
//!
//! The privileged process accepts exclusively **typed** values:
//!
//! * `Forward`: the ORIGINAL signed snapshot/delta bytes (`Signed`) plus
//!   the kind; checked (signature, zone, version, `valid_until`, prefix limits,
//!   never-block …) in the privileged process itself. The
//!   unprivileged process is only transport.
//! * `Endpoints`: host addresses (4 or 16 bytes) of the remote bouncer that only
//!   protect (never-block), at most [`MAX_ENDPOINT_ADDRS`].
//! * `Status`: read only.
//!
//! The frame is `u32` (BE) length plus prost message. Under Unix the server listens
//! on a Unix socket and checks every peer via `SO_PEERCRED` (`LOCAL_PEERCRED` on
//! FreeBSD) against the configured UID/GID. The processing is testable via arbitrary
//! streams; the Windows variant (named pipe) is only sketched (see README).

use std::future::Future;
use std::io;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_proto::v1::Signed;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::error::{AgentError, Result};

/// Maximum number of reported endpoint addresses.
pub const MAX_ENDPOINT_ADDRS: usize = 16;

/// Kind of the forwarded message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ForwardKind {
    /// Unset (invalid).
    Unspecified = 0,
    /// Signed snapshot.
    Snapshot = 1,
    /// Signed delta.
    Delta = 2,
}

/// Original signed message.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Forward {
    /// [`ForwardKind`].
    #[prost(enumeration = "ForwardKind", tag = "1")]
    pub kind: i32,
    /// Unchanged `Signed` message of the master.
    #[prost(message, optional, tag = "2")]
    pub signed: Option<Signed>,
}

/// Addresses of the remote bouncer (protecting only).
#[derive(Clone, PartialEq, prost::Message)]
pub struct Endpoints {
    /// 4 (IPv4) or 16 (IPv6) bytes per address.
    #[prost(bytes = "vec", repeated, tag = "1")]
    pub addrs: Vec<Vec<u8>>,
}

/// Status query.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusRequest {}

/// Request.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Request {
    /// Content.
    #[prost(oneof = "request::Body", tags = "1, 2, 3")]
    pub body: Option<request::Body>,
}

/// Variants of [`Request`].
pub mod request {
    /// Content of a request.
    #[derive(Clone, PartialEq, prost::Oneof)]
    pub enum Body {
        /// Signed list.
        #[prost(message, tag = "1")]
        Forward(super::Forward),
        /// Endpoint addresses.
        #[prost(message, tag = "2")]
        Endpoints(super::Endpoints),
        /// Status.
        #[prost(message, tag = "3")]
        Status(super::StatusRequest),
    }
}

impl Request {
    /// Request `Forward`.
    #[must_use]
    pub fn forward(kind: ForwardKind, signed: Signed) -> Self {
        Self {
            body: Some(request::Body::Forward(Forward {
                kind: kind as i32,
                signed: Some(signed),
            })),
        }
    }

    /// Request `Endpoints`.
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

    /// Request `Status`.
    #[must_use]
    pub fn status() -> Self {
        Self {
            body: Some(request::Body::Status(StatusRequest {})),
        }
    }
}

/// Result of a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum Outcome {
    /// Unset.
    Unspecified = 0,
    /// Message accepted.
    Applied = 1,
    /// Delta does not fit; snapshot required.
    NeedSnapshot = 2,
    /// Message discarded (check failed); `detail` names the reason.
    Rejected = 3,
    /// Request invalid (no typed value, wrong size, …).
    Invalid = 4,
    /// Successful (endpoints, status).
    Ok = 5,
}

/// State of the list in the privileged process.
#[derive(Clone, Copy, Debug, PartialEq, Eq, prost::Enumeration)]
#[repr(i32)]
pub enum ListState {
    /// Never received a valid state.
    Empty = 0,
    /// Valid.
    Valid = 1,
    /// `valid_until` expired.
    Expired = 2,
}

/// Status of the privileged process.
#[derive(Clone, PartialEq, prost::Message)]
pub struct StatusInfo {
    /// Version of the current state (0 = none).
    #[prost(uint64, tag = "1")]
    pub current_version: u64,
    /// Persisted rollback counter.
    #[prost(uint64, tag = "2")]
    pub persisted_version: u64,
    /// [`ListState`].
    #[prost(enumeration = "ListState", tag = "3")]
    pub list_state: i32,
    /// Entries in the target after the last reconciliation.
    #[prost(uint64, tag = "4")]
    pub entries: u64,
    /// Time of the last successful reconciliation (Unix milliseconds).
    #[prost(int64, tag = "5")]
    pub last_sync_ok_ms: i64,
    /// The last reconciliation failed.
    #[prost(bool, tag = "6")]
    pub sync_failing: bool,
    /// Entries evicted because of the cap (last reconciliation).
    #[prost(uint64, tag = "7")]
    pub evicted: u64,
    /// Dry run is effective.
    #[prost(bool, tag = "8")]
    pub dry_run: bool,
    /// `valid_until` of the current state (Unix milliseconds, 0 = none).
    #[prost(int64, tag = "9")]
    pub list_valid_until_ms: i64,
    /// Failed source queries of the never-block derivation since the start.
    /// Start.
    #[prost(uint64, tag = "10")]
    pub protect_derive_failures: u64,
}

/// Response.
#[derive(Clone, PartialEq, prost::Message)]
pub struct Response {
    /// [`Outcome`].
    #[prost(enumeration = "Outcome", tag = "1")]
    pub outcome: i32,
    /// Short reason (log only).
    #[prost(string, tag = "2")]
    pub detail: String,
    /// Current status (on every valid response).
    #[prost(message, optional, tag = "3")]
    pub status: Option<StatusInfo>,
}

impl Response {
    /// Response without status.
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
// Frame
// ---------------------------------------------------------------------

/// Writes a frame (length + payload) and empties the buffer.
pub async fn write_frame<W: AsyncWrite + Unpin>(w: &mut W, payload: &[u8]) -> io::Result<()> {
    let len = u32::try_from(payload.len())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "frame too large"))?;
    let mut buf = Vec::with_capacity(4 + payload.len());
    buf.extend_from_slice(&len.to_be_bytes());
    buf.extend_from_slice(payload);
    w.write_all(&buf).await?;
    w.flush().await
}

/// Reads the frame length; `None` on a clean end before the frame.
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

/// Reads a complete frame with size limit (`None` on a clean end).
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
// Server (stream-generic)
// ---------------------------------------------------------------------

/// Processes requests.
pub trait Handler: Send + Sync + 'static {
    /// Processes a request.
    fn handle(&self, req: Request) -> impl Future<Output = Response> + Send;
}

/// Limits of a connection.
#[derive(Debug, Clone, Copy)]
pub struct Limits {
    /// Frame limit.
    pub max_frame_bytes: usize,
    /// Time limit for reading/writing a frame.
    pub io_timeout: Duration,
    /// Time limit for idling between two requests.
    pub idle_timeout: Duration,
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, resp: &Response, io_timeout: Duration) -> bool {
    use prost::Message;
    matches!(
        tokio::time::timeout(io_timeout, write_frame(w, &resp.encode_to_vec())).await,
        Ok(Ok(()))
    )
}

/// Serves a connection until the end, an error or a timeout.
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

/// Maximum number of simultaneous IPC connections (Unix socket and named pipe).
pub const MAX_IPC_CONNECTIONS: usize = 4;

/// Serves `stream` in its own task as long as a slot in the semaphore is free;
/// otherwise the connection is discarded immediately (`false`). Shared for the
/// Unix socket and named pipe, so that both keep the same limits
/// (connection count, frame limit before allocation, time limits in
/// [`serve_connection`]).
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

/// Sends a request via `stream` and waits for the response.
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
// Unix: socket with peer check
// ---------------------------------------------------------------------

/// Permitted peer (`SO_PEERCRED`/`LOCAL_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerPolicy {
    /// Permitted UID of the unprivileged process.
    pub uid: u32,
    /// Permitted (effective) GID; `None` = do not check.
    pub gid: Option<u32>,
}

impl PeerPolicy {
    /// Whether a peer with these credentials is admitted.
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

    /// Bound IPC server.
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
        // No following of symlinks, owner = own (effective) user, not writable
        // for group/others and not accessible to others:
        // otherwise third parties could replace or redirect the socket.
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

    /// Binds the socket with mode 0660 without `umask` (process-wide, not
    /// thread-safe) and without `chmod` on the final path: the socket is created
    /// in a private subdirectory (0700, only us), receives its permissions there
    /// and is then atomically renamed to the target path. A bound socket remains
    /// valid after the rename.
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
        /// Binds the socket (directory 0750 if newly created, socket 0660).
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

        /// Counter of the rejected peers.
        #[must_use]
        pub fn rejected_peers(&self) -> Arc<AtomicU64> {
            self.rejected_peers.clone()
        }

        /// Accepts connections (returns only after the future is aborted).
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

    /// Connects to the socket.
    pub async fn connect(path: &PathBuf) -> Result<UnixStream> {
        UnixStream::connect(path)
            .await
            .map_err(|e| AgentError::Ipc(format!("cannot connect to {}: {e}", path.display())))
    }
}

// ---------------------------------------------------------------------
// Windows: named pipe (sketch, not executed)
// ---------------------------------------------------------------------

/// Named-pipe variant for Windows. **Sketch:** compiles only under Windows
/// and has not been executed. The pipe accepts no remote clients and permits
/// only a first instance (no takeover by other processes). A dedicated ACL (only
/// the service account of the unprivileged process) cannot be set without `unsafe`
/// or additional Windows crates; the default ACL of the creating service applies
/// (see README, "Known limits").
#[cfg(windows)]
pub mod windows {
    use std::sync::Arc;

    use tokio::net::windows::named_pipe::{ClientOptions, ServerOptions};
    use tokio::sync::Semaphore;

    use super::{spawn_limited, Handler, Limits, MAX_IPC_CONNECTIONS};
    use crate::error::{AgentError, Result};

    /// Serves the pipe `name` (`\\.\pipe\...`) until the future is aborted.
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
            // Above the limit the connection is disconnected immediately; frame limit
            // and time limits apply via `serve_connection` as under Unix.
            spawn_limited(&sem, connected, handler.clone(), limits);
        }
    }

    /// Opens the pipe as a client.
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
        // third connection: discarded, the client sees the end of the connection
        let (mut c3, s3) = tokio::io::duplex(4096);
        assert!(!spawn_limited(&sem, s3, handler.clone(), limits(1024)));
        let mut buf = [0u8; 1];
        assert_eq!(c3.read(&mut buf).await.unwrap(), 0);
        // a slot becomes free as soon as a connection ends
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
        // announced length 4 GiB - 1, no content: response "Invalid", end.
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
        // remainder never sent: io_timeout ends the connection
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
            // no remnants of the staging directory
            assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
            assert_eq!(m.uid(), rustix::process::geteuid().as_raw());
        }

        #[tokio::test]
        async fn directory_must_be_a_private_real_directory() {
            let t = TempDir::new();
            // group-writable
            let d1 = t.path().join("d1");
            std::fs::create_dir(&d1).unwrap();
            std::fs::set_permissions(&d1, std::fs::Permissions::from_mode(0o770)).unwrap();
            assert!(UnixServer::bind(&d1.join("s"), policy(), lim(), 4).is_err());
            // accessible to others
            std::fs::set_permissions(&d1, std::fs::Permissions::from_mode(0o755)).unwrap();
            assert!(UnixServer::bind(&d1.join("s"), policy(), lim(), 4).is_err());
            // symlink to a good directory is not accepted
            let real = t.path().join("real");
            std::fs::create_dir(&real).unwrap();
            std::fs::set_permissions(&real, std::fs::Permissions::from_mode(0o750)).unwrap();
            let link = t.path().join("link");
            std::os::unix::fs::symlink(&real, &link).unwrap();
            assert!(UnixServer::bind(&link.join("s"), policy(), lim(), 4).is_err());
            // 0750 and own user: fine
            UnixServer::bind(&real.join("s"), policy(), lim(), 4).unwrap();
        }
    }
}
