//! Verbindung des unprivilegierten Prozesses zum privilegierten Prozess.
//!
//! [`Applier`] ist die Schnittstelle, die [`crate::agent::Agent`] nutzt:
//! [`IpcApplier`] spricht über die lokale IPC mit dem `apply-daemon`,
//! [`LocalApplier`] ruft den Kern im selben Prozess auf (nur für Tests).

use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use swarmblock_proto::v1::Signed;

use crate::agent::now_ms;
use crate::apply::ApplyCore;
use crate::error::{AgentError, Result};
use crate::ipc::{call, ForwardKind, Request, Response, StatusInfo};

/// Schnittstelle zum privilegierten Prozess.
#[async_trait]
pub trait Applier: Send + Sync {
    /// Reicht eine ORIGINAL signierte Nachricht weiter.
    async fn forward(&self, kind: ForwardKind, signed: Signed) -> Result<Response>;
    /// Meldet die aufgelösten Adressen des Pull-Endpunkts (nur schützend).
    async fn endpoints(&self, addrs: &[IpAddr]) -> Result<Response>;
    /// Liest den Status.
    async fn status(&self) -> Result<StatusInfo>;
}

fn status_of(resp: Response) -> Result<StatusInfo> {
    resp.status
        .ok_or_else(|| AgentError::Ipc("response without a status".into()))
}

/// Über die lokale IPC.
pub struct IpcApplier {
    socket: PathBuf,
    max_frame_bytes: usize,
    timeout: Duration,
}

impl IpcApplier {
    /// Neuer Client für den Socket bzw. die Named Pipe `socket`.
    #[must_use]
    pub fn new(socket: PathBuf, max_frame_bytes: usize, timeout: Duration) -> Self {
        Self {
            socket,
            max_frame_bytes,
            timeout,
        }
    }

    async fn request(&self, req: &Request) -> Result<Response> {
        #[cfg(unix)]
        {
            let mut s = crate::ipc::connect(&self.socket).await?;
            call(&mut s, req, self.max_frame_bytes, self.timeout).await
        }
        #[cfg(windows)]
        {
            let mut s = crate::ipc::windows::connect(&self.socket.to_string_lossy())?;
            call(&mut s, req, self.max_frame_bytes, self.timeout).await
        }
    }
}

#[async_trait]
impl Applier for IpcApplier {
    async fn forward(&self, kind: ForwardKind, signed: Signed) -> Result<Response> {
        self.request(&Request::forward(kind, signed)).await
    }

    async fn endpoints(&self, addrs: &[IpAddr]) -> Result<Response> {
        self.request(&Request::endpoints(addrs)).await
    }

    async fn status(&self) -> Result<StatusInfo> {
        status_of(self.request(&Request::status()).await?)
    }
}

/// Im selben Prozess (Tests); durchläuft dieselbe Anfrage-Verarbeitung wie die
/// IPC.
pub struct LocalApplier(pub Arc<ApplyCore>);

#[async_trait]
impl Applier for LocalApplier {
    async fn forward(&self, kind: ForwardKind, signed: Signed) -> Result<Response> {
        Ok(self
            .0
            .handle_request(Request::forward(kind, signed), now_ms())
            .await)
    }

    async fn endpoints(&self, addrs: &[IpAddr]) -> Result<Response> {
        Ok(self
            .0
            .handle_request(Request::endpoints(addrs), now_ms())
            .await)
    }

    async fn status(&self) -> Result<StatusInfo> {
        status_of(self.0.handle_request(Request::status(), now_ms()).await)
    }
}
