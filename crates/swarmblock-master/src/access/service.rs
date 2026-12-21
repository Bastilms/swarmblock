//! `AccessService` (access.proto): `Join` auf dem Enrollment-Listener, `Renew` und
//! `Exchange` auf dem Strict-mTLS-Listener. Account und Rolle stammen ausschliesslich
//! aus dem Zertifikat (`small_setup`) und dem Store.

use std::pin::Pin;
use std::sync::Arc;

use async_trait::async_trait;
use swarmblock_core::pki::Identity;
use swarmblock_core::transport::PeerInfo;
use swarmblock_proto::v1::access_service_server::AccessService;
use swarmblock_proto::v1::{JoinRequest, JoinResponse, RenewRequest, RenewResponse, Signed};
use tokio_stream::wrappers::ReceiverStream;
use tokio_stream::{Stream, StreamExt};
use tonic::{Request, Response, Status, Streaming};

use crate::enroll::{limits, IpRateLimiter};
use crate::error::MasterError;
use crate::peer::{run_session, InboundMessage, PeerBody, PeerInbox};
use crate::state::{MasterState, MasterStore};
use crate::store::{AccessStatus, PeerRole};

/// Implementierung des `AccessService`.
pub struct AccessServiceImpl<S> {
    pub(super) state: Arc<MasterState<S>>,
    pub(super) limiter: IpRateLimiter,
    inbox: Arc<dyn PeerInbox>,
}

impl<S: MasterStore> AccessServiceImpl<S> {
    /// Neuer Dienst; das Join-Rate-Limit stammt aus `[limits] enroll_*`.
    pub fn new(
        state: Arc<MasterState<S>>,
        cfg: &crate::config::MasterConfig,
    ) -> Result<Self, MasterError> {
        let (per_minute, burst) = limits(cfg)?;
        Ok(Self {
            inbox: Arc::new(AccessInbox {
                state: state.clone(),
            }),
            state,
            limiter: IpRateLimiter::new(per_minute, burst),
        })
    }
}

/// Nimmt die Nachrichten kleiner Master entgegen: Decisions und Aggregate werden je
/// Account bewertet ([`MasterState::handle_small_decision`],
/// [`MasterState::handle_small_aggregates`]); alles andere wird verworfen und gezaehlt.
struct AccessInbox<S> {
    state: Arc<MasterState<S>>,
}

#[async_trait]
impl<S: MasterStore> PeerInbox for AccessInbox<S> {
    async fn deliver(&self, msg: InboundMessage) -> Result<(), MasterError> {
        let st = &self.state;
        let label = match msg.body {
            PeerBody::Decision(d) => st.handle_small_decision(&msg.peer_id, d).await,
            // Aggregate zaehlen nur im Account-Quorum, nie im normalen Aggregat-Speicher.
            PeerBody::Aggregates(a) => st.handle_small_aggregates(&msg.peer_id, a).await,
            _ => "unsupported",
        };
        st.peers.count_decision(&msg.peer_id, label);
        Ok(())
    }
}

/// Metadaten-Schluessel, mit dem der kleine Master seinen `receive_mode` mitteilt
/// (`apply`, `observe` oder `none`; bei `none` wird der Downstream nicht abonniert).
pub const RECEIVE_MODE_HEADER: &str = "x-swarmblock-receive-mode";

type ExchangeStream = Pin<Box<dyn Stream<Item = Result<Signed, Status>> + Send>>;

fn unauthenticated(reason: &str) -> Status {
    tracing::warn!(reason, "access request denied");
    Status::unauthenticated("unauthenticated")
}

fn small_setup(peer: &PeerInfo) -> Result<String, Status> {
    match &peer.identity {
        Some(Identity::SmallSetup { account_id }) => Ok(account_id.clone()),
        _ => Err(unauthenticated("identity kind not allowed")),
    }
}

#[tonic::async_trait]
impl<S: MasterStore> AccessService for AccessServiceImpl<S> {
    type ExchangeStream = ExchangeStream;

    async fn join(&self, request: Request<JoinRequest>) -> Result<Response<JoinResponse>, Status> {
        let peer = request
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| Status::internal("internal error"))?;
        if peer.identity.is_some() {
            crate::metrics::enrollment("denied");
            return Err(Status::permission_denied("join denied"));
        }
        match self.join_inner(&peer, request.into_inner()).await {
            Ok(resp) => {
                crate::metrics::enrollment("success");
                Ok(Response::new(resp))
            }
            Err(reject) => {
                crate::metrics::enrollment(match reject {
                    crate::enroll::Reject::RateLimited => "rate_limited",
                    crate::enroll::Reject::Invalid(_) => "invalid",
                    crate::enroll::Reject::Denied(_) => "denied",
                    crate::enroll::Reject::Internal(_) => "internal",
                });
                tracing::warn!(remote = %peer.remote_addr, reason = reject.reason(), "join rejected");
                Err(reject.into())
            }
        }
    }

    async fn renew(
        &self,
        request: Request<RenewRequest>,
    ) -> Result<Response<RenewResponse>, Status> {
        let peer = request
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| Status::internal("internal error"))?;
        let account_id = small_setup(&peer)?;
        let account = self
            .state
            .store
            .get_access_account(&account_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .filter(|a| a.status == AccessStatus::Active)
            .ok_or_else(|| unauthenticated("account not active"))?;
        match self
            .renew_inner(&peer, &account.account_id, request.into_inner())
            .await
        {
            Ok(r) => {
                crate::metrics::cert_renewal("small_setup", "success");
                Ok(Response::new(r))
            }
            Err(s) => {
                crate::metrics::cert_renewal(
                    "small_setup",
                    match s.code() {
                        tonic::Code::ResourceExhausted => "rate_limited",
                        tonic::Code::InvalidArgument => "invalid",
                        tonic::Code::Unauthenticated => "denied",
                        _ => "internal",
                    },
                );
                Err(s)
            }
        }
    }

    async fn exchange(
        &self,
        request: Request<Streaming<Signed>>,
    ) -> Result<Response<Self::ExchangeStream>, Status> {
        let info = request
            .extensions()
            .get::<PeerInfo>()
            .cloned()
            .ok_or_else(|| Status::internal("internal error"))?;
        let account_id = small_setup(&info)?;
        let st = self.state.clone();
        if !st.access.cfg.enabled {
            return Err(Status::permission_denied("permission denied"));
        }
        // Zustand je Aufruf erneut pruefen: Verbindungen leben laenger als ein Status.
        let account = st
            .store
            .get_access_account(&account_id)
            .await
            .map_err(|e| Status::internal(e.to_string()))?
            .filter(|a| a.status == AccessStatus::Active)
            .ok_or_else(|| unauthenticated("account not active"))?;
        let peer = st
            .peers
            .registry
            .by_key_id(info.key_id.as_bytes())
            .filter(|p| {
                p.enabled
                    && p.role == PeerRole::SmallSetup
                    && p.account_id.as_deref() == Some(account.account_id.as_str())
            })
            .ok_or_else(|| unauthenticated("peer unknown, disabled or key mismatch"))?;
        // Abonnement-Wunsch des kleinen Masters (additiv, im authentifizierten Kanal);
        // fehlt er, gilt das bisherige Verhalten (Downstream wird gesendet).
        let wants_downstream = request
            .metadata()
            .get(RECEIVE_MODE_HEADER)
            .and_then(|v| v.to_str().ok())
            .is_none_or(|v| v != "none");
        let (session, rx) = st.peers.open_session(&peer.peer_id);
        let session_id = session.id();
        st.access
            .set_downstream(&peer.peer_id, session_id, wants_downstream);
        st.access
            .set_addr(&peer.peer_id, session_id, info.remote_addr.ip());
        let inbound = request.into_inner();
        let inbox = self.inbox.clone();
        tokio::spawn(async move {
            let peer_id = peer.peer_id.clone();
            run_session(st.clone(), inbox, peer, inbound, session).await;
            // Nur Eigenes abraeumen: bei einem Reconnect ist die neue Session schon
            // registriert, wenn die alte endet.
            st.access.forget_addr(&peer_id, session_id);
            st.access.forget_downstream(&peer_id, session_id);
        });
        let out = ReceiverStream::new(rx).map(Ok::<Signed, Status>);
        Ok(Response::new(Box::pin(out)))
    }
}
