//! Hintergrundjobs des Masters: Ablauf und Kompaktierung des Decision-Logs,
//! Aufraeumen von Replay-Zustand, Strikes, ScoreBoards und Audit-Log sowie das
//! Zurueckschreiben der Trust-Werte. Intervalle: `ServiceConfig`.

use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::pki::cert_validity;
use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};

use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};

/// Ab dieser Restlaufzeit der Master-CA warnt der Master (Log und Metrik).
pub const CA_EXPIRY_WARN: Duration = Duration::from_secs(90 * 86_400);
/// Intervall der Namensaufloesung der Peer-Endpunkte (Schutz vor Sperren, siehe
/// [`MasterState::refresh_peer_addresses`]). Zusaetzlich bei jeder Aenderung der Peers.
pub const PEER_ADDR_REFRESH: Duration = Duration::from_secs(10 * 60);

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl<S: MasterStore> MasterState<S> {
    /// Entfernt abgelaufene Decisions und veroeffentlicht die Remove-Ereignisse.
    /// Liefert die Zahl entfernter Decisions.
    pub async fn run_expire(&self) -> Result<usize, MasterError> {
        let expired = self.store.expire(self.now()).await?;
        for e in &expired {
            crate::metrics::decision_expired(&e.zone_id);
            self.publish_remove(&e.zone_id, e.decision_id.clone(), e.version)
                .await;
        }
        if !expired.is_empty() {
            tracing::info!(count = expired.len(), "decisions expired");
        }
        Ok(expired.len())
    }

    /// Kompaktiert das Decision-Log.
    pub async fn run_compact(&self) -> Result<u64, MasterError> {
        Ok(self.store.compact_log().await?)
    }

    /// Raeumt auf: Replay-Zustand, Strikes, ScoreBoards, Reporter-Merker, Audit, Limiter.
    pub async fn run_prune(&self) -> Result<(), MasterError> {
        let now = self.now();
        let seen = self
            .store
            .prune_seen_batches(now.saturating_sub(ms(self.cfg.seen_batch_retention)))
            .await?;
        let strikes = self
            .store
            .prune_strikes(now.saturating_sub(ms(self.cfg.strike_retention)))
            .await?;
        let audit = self
            .store
            .prune(now.saturating_sub(ms(self.cfg.audit_retention)))
            .await?;
        let inbox = self
            .store
            .prune_peer_inbox(now.saturating_sub(ms(self.peers.cfg.inbox_retention)))
            .await?;
        let decisions = self
            .store
            .prune_peer_decisions(now.saturating_sub(ms(self.peers.cfg.decision_retention)))
            .await?;
        self.store.prune_peer_revocations(now).await?;
        self.store.prune_access_bans(now).await?;
        // Abgelaufene Wartezeiten nach Selbstloeschung (TECH_STACK 5.10: nichts ueber den Ablauf hinaus).
        self.store.prune_access_cooldowns(now).await?;
        if self.access.cfg.enabled {
            // Stimmen hinter nicht mehr aktiven Access-Decisions (Datenschutz) und
            // abgelaufene Beitraege samt leeren Zielen.
            self.store.prune_access_decision_votes(now).await?;
            let window_secs = self
                .zones()
                .get(&self.access.cfg.zone_id)
                .map(|z| z.policy.window_secs);
            if let Some(w) = window_secs {
                let window = i64::try_from(w).unwrap_or(i64::MAX).saturating_mul(1000);
                self.access.sweep(now, window);
            }
        }
        self.peers.aggregates().prune(now);
        let windows: std::collections::HashMap<String, i64> = self
            .zones()
            .iter()
            .map(|(z, rt)| {
                let w = i64::try_from(rt.policy.peer.window_secs).unwrap_or(i64::MAX);
                (z.clone(), w.saturating_mul(1000))
            })
            .collect();
        self.peers
            .quorum()
            .prune(now, |z| windows.get(z).copied().unwrap_or(0));
        let now_s = now.div_euclid(1000);
        for z in self.zones().values_mut() {
            z.board.prune(now_s);
            let window = i64::try_from(z.policy.window_secs).unwrap_or(i64::MAX);
            z.reporters.retain(|_, m| {
                m.retain(|_, r| now_s.saturating_sub(r.at) < window);
                !m.is_empty()
            });
            let dedup_ms = ms(self.cfg.signal_dedup_window);
            z.seen_signals.retain(|_, seen| {
                seen.expire(now, dedup_ms);
                !seen.is_empty()
            });
        }
        self.prune_signal_stats(now);
        self.cleanup_limiters();
        if let Err(e) = self.withdraw_disabled_peers().await {
            tracing::error!(error = %e, "withdrawing decisions of disabled peers failed");
        }
        tracing::debug!(seen, strikes, audit, inbox, decisions, "pruned");
        Ok(())
    }

    /// Restlaufzeiten der Master-CA und des Serverzertifikats als Metrik; `None`, wenn
    /// ein Zertifikat nicht lesbar ist.
    pub(crate) fn cert_expiry_seconds(&self) -> Option<(i64, i64)> {
        let now = self.now();
        let ca = cert_validity(self.identity.ca.cert_der()).ok()?;
        let server = cert_validity(&self.identity.server_cert_der()).ok()?;
        Some((
            ca.remaining_ms(now).div_euclid(1000),
            server.remaining_ms(now).div_euclid(1000),
        ))
    }

    /// Setzt die Gauges `ca_expires_in_seconds` und `server_cert_expires_in_seconds`.
    pub fn publish_cert_expiry(&self) {
        if let Some((ca, server)) = self.cert_expiry_seconds() {
            crate::metrics::cert_expiry(ca, server);
        }
    }

    /// Prueft das Serverzertifikat (neu ausstellen, wenn die Restlaufzeit unter
    /// `server_cert_renew_before` liegt; Hot-Reload der Listener) und die Laufzeit der
    /// Master-CA (Warnung ab [`CA_EXPIRY_WARN`], CA-Rotation ist nicht automatisiert).
    /// Liefert `true`, wenn das Serverzertifikat neu ausgestellt wurde.
    pub async fn run_server_cert_check(&self) -> Result<bool, MasterError> {
        let renewed = crate::identity::renew_server_cert_if_due(
            &self.identity,
            &self.server_cert_issuer,
            self.store.as_ref(),
            self.now(),
            self.cfg.server_cert_renew_before,
        )
        .await?;
        if renewed {
            crate::metrics::server_cert_renewed();
        }
        self.publish_cert_expiry();
        if let Some((ca, _)) = self.cert_expiry_seconds() {
            let warn_s = i64::try_from(CA_EXPIRY_WARN.as_secs()).unwrap_or(i64::MAX);
            if ca <= 0 {
                tracing::error!(
                    "the master CA has expired; a CA rotation (re-enrollment of all participants) is required"
                );
            } else if ca < warn_s {
                tracing::warn!(
                    days_left = ca / 86_400,
                    "the master CA expires soon; plan a CA rotation (not automated)"
                );
            }
        }
        Ok(renewed)
    }

    /// Schreibt geaenderte Trust-Werte in die Datenbank zurueck.
    pub async fn run_trust_flush(&self) -> Result<usize, MasterError> {
        let mut pending: Vec<(String, String, f64)> = Vec::new();
        for (zone, z) in self.zones().iter_mut() {
            for client in z.dirty.drain() {
                pending.push((zone.clone(), client.clone(), z.ledger.trust(&client)));
            }
        }
        let mut written = 0;
        for (zone, client, trust) in pending {
            match self.store.set_client_trust(&zone, &client, trust).await {
                Ok(()) => written += 1,
                // Client wurde zwischenzeitlich entfernt.
                Err(crate::store::StoreError::NotFound) => {}
                Err(e) => tracing::error!(error = %e, "trust write-back failed"),
            }
        }
        Ok(written)
    }
}

/// Startet alle Hintergrundjobs in einem Task; er endet beim Herunterfahren
/// ([`MasterState::begin_shutdown`]) nach einem letzten Trust-Rueckschreiben.
pub fn spawn_jobs<S: MasterStore>(state: Arc<MasterState<S>>) -> JoinHandle<()> {
    tokio::spawn(async move {
        let cfg = state.cfg.clone();
        let mk = |d: Duration| {
            let mut i = interval(d);
            i.set_missed_tick_behavior(MissedTickBehavior::Delay);
            i
        };
        let mut expire = mk(cfg.expire_interval);
        let mut compact = mk(cfg.compact_interval);
        let mut prune = mk(cfg.prune_interval);
        let mut flush = mk(cfg.trust_flush_interval);
        let mut forward = mk(state.peers.cfg.forward_interval);
        let mut server_cert = mk(cfg.server_cert_check_interval);
        // Der erste Tick feuert sofort: so wird beim Start aufgeloest.
        let mut peer_addr = mk(PEER_ADDR_REFRESH);
        let mut peers_changed = state.peers.registry.subscribe();
        let mut shutdown = state.shutdown_watch();
        loop {
            tokio::select! {
                _ = expire.tick() => timed("expire", state.run_expire()).await,
                _ = peer_addr.tick() => spawn_peer_addr_refresh(&state),
                Ok(()) = peers_changed.changed() => spawn_peer_addr_refresh(&state),
                _ = compact.tick() => timed("compact", state.run_compact()).await,
                _ = prune.tick() => timed("prune", state.run_prune()).await,
                _ = forward.tick() => timed("peer_forward", state.run_peer_forward()).await,
                () = state.peers.forward_requested() => timed("peer_forward", state.run_peer_forward()).await,
                _ = server_cert.tick() => timed("server_cert", state.run_server_cert_check()).await,
                _ = flush.tick() => timed("trust_flush", state.run_trust_flush()).await,
                () = async { let _ = shutdown.wait_for(|s| *s).await; } => break,
            }
        }
        timed("trust_flush", state.run_trust_flush()).await;
    })
}

/// Startet die Namensaufloesung der Peer-Endpunkte in einer eigenen Task, damit
/// haengende Resolver die Job-Schleife nicht blockieren. Laeuft noch ein Lauf, wird
/// dieser Tick uebersprungen.
fn spawn_peer_addr_refresh<S: MasterStore>(state: &Arc<MasterState<S>>) {
    let Some(guard) = state.try_begin_peer_refresh() else {
        tracing::debug!("peer address refresh still running; skipping this tick");
        return;
    };
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let _guard = guard;
        timed("peer_addresses", st.refresh_peer_addresses()).await;
    });
}

/// Fuehrt einen Job aus, misst die Laufzeit (Metrik) und loggt Fehler.
async fn timed<T>(
    job: &'static str,
    fut: impl std::future::Future<Output = Result<T, MasterError>>,
) {
    let start = std::time::Instant::now();
    let result = fut.await;
    crate::metrics::job_run(job, start.elapsed(), result.is_ok());
    log_err(job, result.map(|_| ()));
}

fn log_err(job: &str, r: Result<(), MasterError>) {
    if let Err(e) = r {
        tracing::error!(job, error = %e, "background job failed");
    }
}
