//! Ausgehende Peer-Verbindungen: Fuer jeden aktivierten Peer, dessen `master_id`
//! groesser ist als die eigene, haelt ein Dialer eine Verbindung (Backoff mit
//! Jitter). Die Gegenseite (kleinere ID) akzeptiert nur.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use swarmblock_core::crypto::HybridPublicKey;
use swarmblock_core::transport::connect;
use swarmblock_proto::v1::peer_service_client::PeerServiceClient;
use swarmblock_proto::v1::Signed;
use tokio::task::JoinHandle;
use tokio_stream::wrappers::ReceiverStream;
use tonic::Request;

use super::receive::PeerInbox;
use super::session::run_session;
use super::SIGNED_OVERHEAD;
use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};
use crate::store::PeerRecord;

/// Eine Verbindung, die mindestens so lange stand, setzt den Backoff zurueck.
const STABLE_AFTER: Duration = Duration::from_secs(10);

/// Wartezeit vor dem Versuch Nr. `attempt` (0-basiert): `min * 2^attempt`, gedeckelt
/// auf `max`, dann "equal jitter" (die Haelfte fest, die Haelfte nach `jitter` in
/// `[0, 1)` skaliert), damit sich Peers nicht synchronisieren.
#[must_use]
pub fn backoff_delay(min: Duration, max: Duration, attempt: u32, jitter: f64) -> Duration {
    let factor = 1u32.checked_shl(attempt.min(30)).unwrap_or(u32::MAX);
    let base = min.saturating_mul(factor).min(max);
    let jitter = if jitter.is_finite() {
        jitter.clamp(0.0, 1.0)
    } else {
        0.0
    };
    let half = base / 2;
    half + half.mul_f64(jitter)
}

fn random_unit() -> f64 {
    let mut b = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        return 0.5;
    }
    f64::from(u32::from_le_bytes(b)) / (f64::from(u32::MAX) + 1.0)
}

/// Dial-relevanter Teil eines Peers (bei Aenderung wird neu verbunden).
#[derive(Debug, Clone, PartialEq, Eq)]
struct DialKey {
    endpoint: String,
    tls_server_name: String,
    ca_cert_der: Vec<u8>,
    public_key: Vec<u8>,
}

impl From<&PeerRecord> for DialKey {
    fn from(p: &PeerRecord) -> Self {
        Self {
            endpoint: p.endpoint.clone(),
            tls_server_name: p.tls_server_name.clone(),
            ca_cert_der: p.ca_cert_der.clone(),
            public_key: p.public_key.clone(),
        }
    }
}

/// Startet den Dialer-Supervisor. Er folgt Aenderungen der Peer-Tabelle (neue,
/// deaktivierte, entfernte oder geaenderte Peers) und endet beim Herunterfahren
/// ([`MasterState::begin_shutdown`]).
pub fn spawn_dialers<S: MasterStore>(
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
) -> JoinHandle<()> {
    tokio::spawn(async move {
        let hub = state.peers.clone();
        let mut changes = hub.registry.subscribe();
        let mut shutdown = state.shutdown_watch();
        let mut tasks: HashMap<String, (DialKey, JoinHandle<()>)> = HashMap::new();
        loop {
            let desired: Vec<_> = hub
                .registry
                .all()
                .into_iter()
                .filter(|p| {
                    p.enabled
                        && hub.master_id.as_str() < p.peer_id.as_str()
                        && matches!(
                            p.role,
                            crate::store::PeerRole::Peer
                                | crate::store::PeerRole::UpstreamCommunity
                                | crate::store::PeerRole::DownstreamSubmaster
                        )
                })
                .collect();
            tasks.retain(|id, (key, handle)| {
                let keep = desired
                    .iter()
                    .any(|p| &p.peer_id == id && DialKey::from(p.as_ref()) == *key);
                if !keep {
                    handle.abort();
                }
                keep && !handle.is_finished()
            });
            for p in desired {
                if !tasks.contains_key(&p.peer_id) {
                    let key = DialKey::from(p.as_ref());
                    let handle =
                        tokio::spawn(dial_loop(state.clone(), inbox.clone(), p.peer_id.clone()));
                    tasks.insert(p.peer_id.clone(), (key, handle));
                }
            }
            tokio::select! {
                r = changes.changed() => if r.is_err() { break },
                () = async { let _ = shutdown.wait_for(|s| *s).await; } => break,
            }
        }
        for (_, (_, handle)) in tasks {
            handle.abort();
        }
    })
}

async fn dial_loop<S: MasterStore>(
    state: Arc<MasterState<S>>,
    inbox: Arc<dyn PeerInbox>,
    peer_id: String,
) {
    let cfg = state.peers.cfg.clone();
    let mut attempt: u32 = 0;
    loop {
        let started = Instant::now();
        let outcome = dial_once(&state, &inbox, &peer_id).await;
        match &outcome {
            Ok(()) => tracing::info!(peer = %peer_id, "peer connection ended"),
            Err(e) => tracing::warn!(peer = %peer_id, error = %e, "peer connection failed"),
        }
        if outcome.is_ok() && started.elapsed() >= STABLE_AFTER {
            attempt = 0;
        } else {
            attempt = attempt.saturating_add(1);
        }
        let delay = backoff_delay(
            cfg.dial_backoff_min,
            cfg.dial_backoff_max,
            attempt.saturating_sub(1),
            random_unit(),
        );
        tokio::time::sleep(delay).await;
    }
}

fn split_endpoint(endpoint: &str) -> Result<(&str, u16), MasterError> {
    endpoint
        .rsplit_once(':')
        .and_then(|(h, p)| p.parse::<u16>().ok().map(|p| (h, p)))
        .ok_or_else(|| MasterError::Invalid("peer endpoint is not host:port".into()))
}

/// Baut eine Verbindung auf und betreibt sie, bis sie endet.
async fn dial_once<S: MasterStore>(
    state: &Arc<MasterState<S>>,
    inbox: &Arc<dyn PeerInbox>,
    peer_id: &str,
) -> Result<(), MasterError> {
    let hub = &state.peers;
    let peer = hub
        .registry
        .get(peer_id)
        .filter(|p| p.enabled)
        .ok_or_else(|| MasterError::Invalid("peer not enabled".into()))?;
    if hub.abuse_cooldown_active(peer_id) {
        return Err(MasterError::Invalid("peer in abuse cooldown".into()));
    }
    let (host, port) = split_endpoint(&peer.endpoint)?;
    let addr = tokio::net::lookup_host((host, port))
        .await?
        .next()
        .ok_or_else(|| MasterError::Invalid("peer endpoint does not resolve".into()))?;
    let name = &peer.tls_server_name;
    let uri = if name.contains(':') {
        format!("http://[{name}]:{port}")
    } else {
        format!("http://{name}:{port}")
    };
    let pinned = HybridPublicKey::from_bytes(&peer.public_key)?;
    let tls = state.identity.peer_client_config(&peer.ca_cert_der)?;
    let channel = connect(
        &uri,
        addr,
        tls,
        state.identity.signing_key.clone(),
        &state.identity.server_cert_der(),
        pinned,
    )
    .await
    .map_err(|e| MasterError::Invalid(format!("connect failed: {e}")))?;
    let max = hub.cfg.max_message_bytes + SIGNED_OVERHEAD;
    let mut client = PeerServiceClient::new(channel)
        .max_decoding_message_size(max)
        .max_encoding_message_size(max);
    let (session, rx) = hub.open_session(peer_id);
    let response = client
        .exchange(Request::new(ReceiverStream::new(rx)))
        .await
        .map_err(|e| MasterError::Invalid(format!("exchange failed: {}", e.code())))?;
    let inbound: tonic::Streaming<Signed> = response.into_inner();
    run_session(state.clone(), inbox.clone(), peer, inbound, session).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_is_capped_and_jittered() {
        let (min, max) = (Duration::from_secs(1), Duration::from_secs(60));
        // Ohne Jitter (0.0): halbe Basis; mit Jitter 1.0 (fast): volle Basis.
        assert_eq!(backoff_delay(min, max, 0, 0.0), Duration::from_millis(500));
        assert_eq!(backoff_delay(min, max, 0, 1.0), Duration::from_secs(1));
        assert_eq!(backoff_delay(min, max, 3, 1.0), Duration::from_secs(8));
        assert_eq!(backoff_delay(min, max, 10, 1.0), Duration::from_secs(60));
        assert_eq!(backoff_delay(min, max, 1000, 1.0), Duration::from_secs(60));
        let a = backoff_delay(min, max, 4, 0.0);
        let b = backoff_delay(min, max, 4, 0.9);
        assert!(a < b && b <= Duration::from_secs(16));
        assert_eq!(backoff_delay(min, max, 2, f64::NAN), Duration::from_secs(2));
        for i in 0..40 {
            let d = backoff_delay(min, max, i, random_unit());
            assert!(d <= max && d >= min / 2);
        }
    }
}
