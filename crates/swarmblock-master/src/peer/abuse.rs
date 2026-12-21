//! Misuse protection against peers with many invalid messages (signature,
//! check or format errors). If a peer reaches [`INVALID_THRESHOLD`] invalid
//! messages within [`WINDOW_MS`] (fixed window), the connection is disconnected;
//! for [`COOLDOWN_MS`] no reconnection attempt is possible, the peer receives a
//! trust deduction and an alarm with audit entry `peer.abuse_disconnect` is written.
//! The constants are not configuration options; the state lives in memory and is
//! limited to the configured peers.

use serde_json::json;

use super::hub::PeerHub;
use crate::state::{MasterState, MasterStore};
use crate::store::Millis;

/// Invalid messages per peer within the window at which the peer is disconnected.
pub(crate) const INVALID_THRESHOLD: u32 = 50;
/// Fixed counting window.
pub(crate) const WINDOW_MS: Millis = 10 * 60 * 1000;
/// Block time for connections after a disconnect.
pub(crate) const COOLDOWN_MS: Millis = 30 * 60 * 1000;

/// Counter state of a peer.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct AbuseCounter {
    window_start: Millis,
    count: u32,
    cooldown_until: Millis,
    /// Disconnect scheduled, not yet executed.
    pending: bool,
}

/// Reasons from transport and receive checks that count as an invalid message: what the
/// sending peer itself is responsible for (envelope signature and key, malformed or oversized
/// messages). Not counted: the hop limit and the time checks of the envelope (`not_yet_valid`,
/// `expired`), which an honest relay cannot control.
pub(super) fn is_invalid_reason(reason: &str) -> bool {
    matches!(
        reason,
        "bad_signature" | "key_mismatch" | "malformed" | "too_large" | "too_many_entries"
    )
}

impl PeerHub {
    /// Counts an invalid message from `peer_id`. If the threshold is reached within the
    /// window, the disconnect is scheduled. During the block time nothing is counted.
    pub(crate) fn count_invalid(&self, peer_id: &str) {
        if self.registry.get(peer_id).is_none() {
            return;
        }
        let now = self.now();
        let mut map = self
            .abuse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if !map.contains_key(peer_id) && map.len() >= self.registry.all().len() {
            // Only configured peers remain: the table does not grow beyond their number.
            map.retain(|k, _| self.registry.get(k).is_some());
        }
        let c = map.entry(peer_id.to_owned()).or_default();
        if c.cooldown_until > now {
            return;
        }
        if now.saturating_sub(c.window_start) >= WINDOW_MS {
            c.window_start = now;
            c.count = 0;
        }
        c.count = c.count.saturating_add(1);
        if c.count >= INVALID_THRESHOLD {
            c.count = 0;
            c.cooldown_until = now.saturating_add(COOLDOWN_MS);
            c.pending = true;
        }
    }

    /// Takes over a scheduled disconnect of `peer_id` (once per trigger).
    pub(crate) fn take_abuse(&self, peer_id: &str) -> bool {
        let mut map = self
            .abuse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get_mut(peer_id)
            .is_some_and(|c| std::mem::replace(&mut c.pending, false))
    }

    /// Is `peer_id` currently in the block time after a disconnect?
    #[must_use]
    pub(crate) fn abuse_cooldown_active(&self, peer_id: &str) -> bool {
        let now = self.now();
        self.abuse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(peer_id)
            .is_some_and(|c| c.cooldown_until > now)
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Executes a scheduled disconnect: trust deduction, alarm and audit, ending sessions.
    /// Returns `true` if the peer's running session is to be ended.
    pub(crate) async fn enforce_abuse(&self, peer_id: &str) -> bool {
        if !self.peers.take_abuse(peer_id) {
            return false;
        }
        self.peer_trust_penalty(&[peer_id.to_owned()], "invalid_messages")
            .await;
        self.peers
            .alarm(
                self.store.as_ref(),
                peer_id,
                "abuse_disconnect",
                json!({
                    "threshold": INVALID_THRESHOLD,
                    "window_ms": WINDOW_MS,
                    "cooldown_ms": COOLDOWN_MS,
                }),
            )
            .await;
        self.peers.terminate(peer_id);
        true
    }
}
