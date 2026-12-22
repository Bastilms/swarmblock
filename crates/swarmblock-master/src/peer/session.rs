//! Shared session loop of listener and dialer: reads incoming
//! `Signed` messages and processes them via [`receive::handle_message`].
//! Outgoing messages flow via the channel of the [`PeerSession`] (see
//! `PeerHub::send`).

use std::sync::Arc;

use swarmblock_proto::v1::Signed;
use tonic::Streaming;

use super::hub::PeerSession;
use super::receive::{handle_message, Outcome, PeerInbox, ReceiveState};
use crate::state::{MasterState, MasterStore};
use crate::store::PeerRecord;

/// Reads until the end of the stream, abort of the session or shutdown.
pub(crate) async fn run_session<S: MasterStore>(
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
    peer: Arc<PeerRecord>,
    mut inbound: Streaming<Signed>,
    mut session: PeerSession,
) {
    let hub = state.peers.clone();
    let mut st = match ReceiveState::new(&hub, state.store.as_ref(), &peer).await {
        Ok(st) => st,
        Err(e) => {
            tracing::error!(peer = %peer.peer_id, error = %e, "cannot start peer session");
            return;
        }
    };
    let mut shutdown = state.shutdown_watch();
    tracing::info!(peer = %peer.peer_id, "peer session started");
    loop {
        tokio::select! {
            () = session.guard.terminated() => break,
            () = async { let _ = shutdown.wait_for(|s| *s).await; } => break,
            msg = inbound.message() => match msg {
                Ok(Some(signed)) => {
                    let outcome =
                        handle_message(&hub, state.store.as_ref(), inbox.as_ref(), &mut st, signed)
                            .await;
                    // Not processed (internal error, not abuse): end the session, so that the
                    // sender resends it in a new session after the dialer's backoff.
                    if matches!(outcome, Outcome::Dropped("inbox_error")) {
                        break;
                    }
                    // Too many invalid messages: disconnect (deduction, alarm, block time).
                    if state.enforce_abuse(&peer.peer_id).await {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    tracing::info!(peer = %peer.peer_id, error = %e, "peer stream failed");
                    break;
                }
            },
        }
    }
    // Guard: a pending consequence is executed at session end as well, so it cannot wait for a
    // message of a later session. `enforce_abuse` consumes it, so it runs exactly once.
    state.enforce_abuse(&peer.peer_id).await;
    tracing::info!(peer = %peer.peer_id, "peer session ended");
}
