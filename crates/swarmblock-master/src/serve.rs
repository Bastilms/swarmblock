//! Listeners of the master.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::transport::incoming;
use swarmblock_proto::v1::access_service_server::AccessServiceServer;
use swarmblock_proto::v1::client_service_server::ClientServiceServer;
use swarmblock_proto::v1::enrollment_service_server::EnrollmentServiceServer;
use tokio::net::TcpListener;

use crate::access::service::AccessServiceImpl;
use crate::config::MasterConfig;
use crate::enroll::{pre_handshake_check, EnrollService, MAX_CSR_LEN};
use crate::error::MasterError;
use crate::heartbeat_limit::HeartbeatSizeLimit;
use crate::identity::MasterIdentity;
use crate::resolver::StoreResolver;
use crate::service::ClientServiceImpl;
use crate::state::{MasterState, MasterStore};
use crate::store::{AuditLog, ClientStore, RevocationStore, TokenStore};

/// Maximum size of an enrollment message (CSR + key + proof + overhead).
const MAX_ENROLL_MESSAGE_LEN: usize = MAX_CSR_LEN + 16 * 1024;
/// HTTP/2 keepalive of the client listener (detects dead connections).
const CLIENT_KEEPALIVE: Duration = Duration::from_secs(30);
/// Concurrent streams per HTTP/2 connection of the client listener.
const CLIENT_MAX_CONCURRENT_STREAMS: u32 = 16;
/// Concurrently processed calls per connection of the client listener.
const CLIENT_CONCURRENCY_PER_CONNECTION: usize = 16;
/// Time limit per enrollment call.
const ENROLL_CALL_TIMEOUT: Duration = Duration::from_secs(30);

/// Runs the enrollment listener on `listener` (returns only on error/end).
pub async fn serve_enrollment<S>(
    listener: TcpListener,
    identity: &MasterIdentity,
    store: Arc<S>,
    cfg: &MasterConfig,
) -> Result<(), MasterError>
where
    S: ClientStore + TokenStore + RevocationStore + AuditLog + Send + Sync + 'static,
{
    serve_enrollment_until(listener, identity, store, cfg, std::future::pending()).await
}

/// As [`serve_enrollment`], but ends in an orderly way as soon as `shutdown` completes.
pub async fn serve_enrollment_until<S>(
    listener: TcpListener,
    identity: &MasterIdentity,
    store: Arc<S>,
    cfg: &MasterConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError>
where
    S: ClientStore + TokenStore + RevocationStore + AuditLog + Send + Sync + 'static,
{
    let acceptor = identity.enrollment_acceptor(cfg)?;
    let service = EnrollService::new(store, identity, cfg)?;
    let pre_handshake = pre_handshake_check(cfg)?;
    let svc = EnrollmentServiceServer::new(service)
        .max_decoding_message_size(MAX_ENROLL_MESSAGE_LEN)
        .max_encoding_message_size(MAX_ENROLL_MESSAGE_LEN);
    tonic::transport::Server::builder()
        .timeout(ENROLL_CALL_TIMEOUT)
        .add_service(svc)
        .serve_with_incoming_shutdown(
            incoming(
                listener,
                acceptor,
                cfg.max_concurrent_handshakes,
                Some(pre_handshake),
            ),
            shutdown,
        )
        .await?;
    Ok(())
}

/// Runs the client/bouncer listener (strict mTLS, `StoreResolver`) until
/// `shutdown` completes. The listener additionally serves `grpc.health.v1.Health`
/// (state only: `SERVING`, `NOT_SERVING` during shutdown). Running streams must be ended
/// beforehand via
/// [`MasterState::begin_shutdown`], otherwise the orderly
/// shutdown waits for them.
pub async fn serve_client<S: MasterStore>(
    listener: TcpListener,
    state: Arc<MasterState<S>>,
    cfg: &MasterConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let resolver = Arc::new(StoreResolver::new(
        state.store.clone(),
        state.clock.clone(),
        state.cfg.prev_cert_grace,
    ));
    let acceptor = state.identity.strict_acceptor(resolver, cfg)?;
    let svc = ClientServiceServer::new(ClientServiceImpl::new(state.clone()))
        .max_decoding_message_size(state.max_message_len());
    // The heartbeat is a few KiB: its request is limited before decoding (see heartbeat_limit).
    let svc = HeartbeatSizeLimit::new(svc);
    let (reporter, health) = tonic_health::server::health_reporter();
    reporter
        .set_serving::<ClientServiceServer<ClientServiceImpl<S>>>()
        .await;
    let shutdown = async move {
        shutdown.await;
        reporter
            .set_not_serving::<ClientServiceServer<ClientServiceImpl<S>>>()
            .await;
        reporter
            .set_service_status("", tonic_health::ServingStatus::NotServing)
            .await;
    };
    let mut routes = tonic::service::Routes::builder();
    routes.add_service(health).add_service(svc);
    if state.access.cfg.enabled {
        let max = cfg.peer.max_message_bytes + crate::peer::SIGNED_OVERHEAD;
        routes.add_service(
            AccessServiceServer::new(AccessServiceImpl::new(state.clone(), cfg)?)
                .max_decoding_message_size(max)
                .max_encoding_message_size(max),
        );
    }
    tonic::transport::Server::builder()
        .concurrency_limit_per_connection(CLIENT_CONCURRENCY_PER_CONNECTION)
        .max_concurrent_streams(CLIENT_MAX_CONCURRENT_STREAMS)
        .http2_keepalive_interval(Some(CLIENT_KEEPALIVE))
        .http2_keepalive_timeout(Some(CLIENT_KEEPALIVE))
        .add_routes(routes.routes())
        .serve_with_incoming_shutdown(
            incoming(listener, acceptor, cfg.max_concurrent_handshakes, None),
            shutdown,
        )
        .await?;
    Ok(())
}

/// As [`serve_enrollment_until`], additionally with the join endpoint of the access master
/// (`AccessService.Join`, only with `[access] enabled`).
pub async fn serve_enrollment_access_until<S: MasterStore>(
    listener: TcpListener,
    state: Arc<MasterState<S>>,
    cfg: &MasterConfig,
    shutdown: impl Future<Output = ()>,
) -> Result<(), MasterError> {
    let identity = state.identity.clone();
    let acceptor = identity.enrollment_acceptor(cfg)?;
    let enroll =
        EnrollmentServiceServer::new(EnrollService::new(state.store.clone(), &identity, cfg)?)
            .max_decoding_message_size(MAX_ENROLL_MESSAGE_LEN)
            .max_encoding_message_size(MAX_ENROLL_MESSAGE_LEN);
    let mut routes = tonic::service::Routes::builder();
    routes.add_service(enroll);
    if state.access.cfg.enabled {
        routes.add_service(
            AccessServiceServer::new(AccessServiceImpl::new(state.clone(), cfg)?)
                .max_decoding_message_size(MAX_ENROLL_MESSAGE_LEN)
                .max_encoding_message_size(MAX_ENROLL_MESSAGE_LEN),
        );
    }
    let pre_handshake = pre_handshake_check(cfg)?;
    tonic::transport::Server::builder()
        .timeout(ENROLL_CALL_TIMEOUT)
        .add_routes(routes.routes())
        .serve_with_incoming_shutdown(
            incoming(
                listener,
                acceptor,
                cfg.max_concurrent_handshakes,
                Some(pre_handshake),
            ),
            shutdown,
        )
        .await?;
    Ok(())
}
