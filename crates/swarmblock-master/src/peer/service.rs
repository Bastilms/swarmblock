//! `PeerService` auf dem Peer-Listener. Identitaet, Rolle und Modi stammen
//! ausschliesslich aus [`PeerInfo`] (Zertifikat, Kanalbindung) und der lokalen
//! Peer-Tabelle; Nachrichteninhalte bestimmen sie nie.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::pki::Identity;
use swarmblock_core::transport::{incoming, PeerInfo};
use swarmblock_proto::v1::peer_service_server::{PeerService, PeerServiceServer};
use swarmblock_proto::v1::Signed;
use tokio::net::TcpListener;
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use super::receive::PeerInbox;
use super::resolver::PeerStoreResolver;
use super::session::run_session;
use super::SIGNED_OVERHEAD;
use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};

/// HTTP/2-Keepalive des Peer-Listeners (erkennt tote Verbindungen).
const PEER_KEEPALIVE: Duration = Duration::from_secs(30);

/// Implementierung des `PeerService`.
pub struct PeerServiceImpl<S> {
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
}

impl<S> PeerServiceImpl<S> {
    /// Neuer Dienst.
    #[must_use]
    pub fn new(state: Arc<MasterState<S>>, inbox: Arc<dyn PeerInbox>) -> Self {
        Self { state, inbox }
    }
}

fn unauthenticated(reason: &str) -> Status {
    tracing::warn!(reason, "peer request denied");
    Status::unauthenticated("unauthenticated")
}

type ExchangeStream = Pin<Box<dyn Stream<Item = Result<Signed, Status>> + Send>>;

#[tonic::async_trait]
impl<S: MasterStore> PeerService for PeerServiceImpl<S> {
    type ExchangeStream = ExchangeStream;

    async fn exchange(
        &self,
        request: Request<Streaming<Signed>>,
    ) -> Result<Response<Self::ExchangeStream>, Status> {
        let info = request
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| Status::internal("internal error"))?;
        let Some(Identity::Master { master_id }) = info.identity.clone() else {
            return Err(unauthenticated("identity kind not allowed"));
        };
        let hub = self.state.peers.clone();
        // Status je Aufruf erneut pruefen: Verbindungen leben laenger als ein Status.
        let peer = hub
            .registry
            .get(&master_id)
            .filter(|p| p.enabled && p.key_id.as_slice() == info.key_id.as_bytes().as_slice())
            .ok_or_else(|| unauthenticated("peer unknown, disabled or key mismatch"))?;
        if hub.abuse_cooldown_active(&master_id) {
            return Err(unauthenticated("peer in abuse cooldown"));
        }
        if hub.master_id.as_str() < master_id.as_str() {
            return Err(Status::permission_denied("permission denied"));
        }
        let (session, rx) = hub.open_session(&peer.peer_id);
        let inbound = request.into_inner();
        tokio::spawn(run_session(
            self.state.clone(),
            self.inbox.clone(),
            peer,
            inbound,
            session,
        ));
        let out = ReceiverStream::new(rx).map(Ok::<Signed, Status>);
        Ok(Response::new(Box::pin(out)))
    }
}

/// Betreibt den Peer-Listener (Strict-mTLS, dynamischer Verifier) bis `shutdown`
/// fertig ist. Laufende Sessions enden ueber [`MasterState::begin_shutdown`].
pub async fn serve_peer<S: MasterStore>(
    listener: TcpListener,
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
    cfg: &MasterConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let resolver = Arc::new(PeerStoreResolver::new(
        state.peers.registry.clone(),
        state.store.clone(),
        state.master_id.clone(),
    ));
    let acceptor = state
        .identity
        .peer_acceptor(state.peers.registry.clone(), resolver, cfg)?;
    let max = cfg.peer.max_message_bytes + SIGNED_OVERHEAD;
    let svc = PeerServiceServer::new(PeerServiceImpl::new(state.clone(), inbox))
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    tonic::transport::Server::builder()
        .http2_keepalive_interval(Some(PEER_KEEPALIVE))
        .http2_keepalive_timeout(Some(PEER_KEEPALIVE))
        .add_service(svc)
        .serve_with_incoming_shutdown(
            incoming(listener, acceptor, cfg.max_concurrent_handshakes, None),
            shutdown,
        )
        .await?;
    Ok(())
}
