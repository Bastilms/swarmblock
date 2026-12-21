//! Missbrauchsschutz gegen Peers mit vielen ungueltigen Nachrichten (Signatur-,
//! Pruef- oder Formatfehler). Erreicht ein Peer [`INVALID_THRESHOLD`] ungueltige
//! Nachrichten innerhalb von [`WINDOW_MS`] (festes Fenster), wird die Verbindung getrennt,
//! fuer [`COOLDOWN_MS`] ist kein Wiederverbindungsversuch moeglich, der Peer erhaelt einen
//! Trust-Abzug und es wird ein Alarm mit Audit-Eintrag `peer.abuse_disconnect` geschrieben.
//! Die Konstanten sind keine Konfigurationsoptionen; der Zustand liegt im Speicher und ist
//! auf die konfigurierten Peers begrenzt.

use serde_json::json;

use super::hub::PeerHub;
use crate::state::{MasterState, MasterStore};
use crate::store::Millis;

/// Ungueltige Nachrichten je Peer innerhalb des Fensters, ab denen getrennt wird.
pub(crate) const INVALID_THRESHOLD: u32 = 50;
/// Festes Zaehlfenster.
pub(crate) const WINDOW_MS: Millis = 10 * 60 * 1000;
/// Sperrzeit fuer Verbindungen nach einer Trennung.
pub(crate) const COOLDOWN_MS: Millis = 30 * 60 * 1000;

/// Zaehlerstand eines Peers.
#[derive(Debug, Default, Clone, Copy)]
pub(super) struct AbuseCounter {
    window_start: Millis,
    count: u32,
    cooldown_until: Millis,
    /// Trennung vorgemerkt, noch nicht ausgefuehrt.
    pending: bool,
}

/// Gruende aus Transport- und Empfangspruefung, die als ungueltige Nachricht zaehlen.
pub(super) fn is_invalid_reason(reason: &str) -> bool {
    matches!(
        reason,
        "bad_signature"
            | "key_mismatch"
            | "malformed"
            | "too_large"
            | "too_many_entries"
            | "hop_limit"
    )
}

impl PeerHub {
    /// Zaehlt eine ungueltige Nachricht von `peer_id`. Wird die Schwelle im Fenster
    /// erreicht, wird die Trennung vorgemerkt. Waehrend der Sperrzeit zaehlt nichts.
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
            // Nur konfigurierte Peers bleiben: die Tabelle waechst nicht ueber deren Zahl.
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

    /// Nimmt eine vorgemerkte Trennung von `peer_id` entgegen (einmal je Ausloesung).
    pub(crate) fn take_abuse(&self, peer_id: &str) -> bool {
        let mut map = self
            .abuse
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        map.get_mut(peer_id)
            .is_some_and(|c| std::mem::replace(&mut c.pending, false))
    }

    /// Ist `peer_id` gerade in der Sperrzeit nach einer Trennung?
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
    /// Fuehrt eine vorgemerkte Trennung aus: Trust-Abzug, Alarm und Audit, Sitzungen
    /// beenden. Liefert `true`, wenn die laufende Sitzung des Peers zu beenden ist.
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
