//! Gemeinsame Session-Schleife von Listener und Dialer: liest eingehende
//! `Signed`-Nachrichten und verarbeitet sie ueber [`receive::handle_message`].
//! Ausgehende Nachrichten fliessen ueber den Kanal der [`PeerSession`] (siehe
//! `PeerHub::send`).

use std::sync::Arc;

use swarmblock_proto::v1::Signed;
use tonic::Streaming;

use super::hub::PeerSession;
use super::receive::{handle_message, PeerInbox, ReceiveState};
use crate::state::{MasterState, MasterStore};
use crate::store::PeerRecord;

/// Liest bis zum Ende des Streams, Abbruch der Session oder Herunterfahren.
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
                    handle_message(&hub, state.store.as_ref(), inbox.as_ref(), &mut st, signed).await;
                    // Zu viele ungueltige Nachrichten: trennen (Abzug, Alarm, Sperrzeit).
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
    tracing::info!(peer = %peer.peer_id, "peer session ended");
}
