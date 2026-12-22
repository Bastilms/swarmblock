//! Background jobs of the master: expiry and compaction of the decision log,
//! cleanup of replay state, strikes, score boards and the audit log, and the
//! write-back of trust values. Intervals: `ServiceConfig`.

use std::sync::Arc;
use std::time::Duration;

use swarmblock_core::pki::cert_validity;
use tokio::task::JoinHandle;
use tokio::time::{interval, MissedTickBehavior};

use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};

/// From this remaining lifetime of the master CA on, the master warns (log and metric).
pub const CA_EXPIRY_WARN: Duration = Duration::from_secs(90 * 86_400);
/// Interval of the name resolution of the peer endpoints (protection against blocks, see
/// [`MasterState::refresh_peer_addresses`]). Additionally on every change of the peers.
pub const PEER_ADDR_REFRESH: Duration = Duration::from_secs(10 * 60);

fn ms(d: Duration) -> i64 {
    i64::try_from(d.as_millis()).unwrap_or(i64::MAX)
}

impl<S: MasterStore> MasterState<S> {
    /// Removes expired decisions and publishes the removal events.
    /// Returns the number of removed decisions.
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

    /// Compacts the decision log.
    pub async fn run_compact(&self) -> Result<u64, MasterError> {
        Ok(self.store.compact_log().await?)
    }

    /// Cleans up: replay state, strikes, score boards, reporter markers, audit, limiters.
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
        // Expired waiting times after self-deletion (TECH_STACK 5.10: nothing beyond the expiry).
        self.store.prune_access_cooldowns(now).await?;
        if self.access.cfg.enabled {
            // Votes behind access decisions that are no longer active (privacy) and
            // expired contributions together with empty targets.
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

    /// Remaining lifetimes of the master CA and the server certificate as a metric; `None` if
    /// a certificate is not readable.
    pub(crate) fn cert_expiry_seconds(&self) -> Option<(i64, i64)> {
        let now = self.now();
        let ca = cert_validity(self.identity.ca.cert_der()).ok()?;
        let server = cert_validity(&self.identity.server_cert_der()).ok()?;
        Some((
            ca.remaining_ms(now).div_euclid(1000),
            server.remaining_ms(now).div_euclid(1000),
        ))
    }

    /// Sets the gauges `ca_expires_in_seconds` and `server_cert_expires_in_seconds`.
    pub fn publish_cert_expiry(&self) {
        if let Some((ca, server)) = self.cert_expiry_seconds() {
            crate::metrics::cert_expiry(ca, server);
        }
    }

    /// Checks the server certificate (reissue if the remaining lifetime is below
    /// `server_cert_renew_before`; hot reload of the listeners) and the lifetime of the
    /// master CA (warning from [`CA_EXPIRY_WARN`]; CA rotation is not automated).
    /// Returns `true` if the server certificate was reissued.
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

    /// Writes changed trust values back to the database.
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
                // Client was removed in the meantime.
                Err(crate::store::StoreError::NotFound) => {}
                Err(e) => {
                    tracing::error!(error = %e, "trust write-back failed; retried at the next flush");
                    if let Some(z) = self.zones().get_mut(&zone) {
                        z.dirty.insert(client);
                    }
                }
            }
        }
        Ok(written)
    }
}

/// Starts all background jobs in one task; it ends on shutdown
/// ([`MasterState::begin_shutdown`]) after a final trust write-back.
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
        // The first tick fires at startup: the known services are downloaded in the background.
        let mut known = mk(crate::known_services::REFRESH_INTERVAL);
        // The first tick fires immediately: resolution happens at startup.
        let mut peer_addr = mk(PEER_ADDR_REFRESH);
        // The own addresses are read at startup (`restore_runtime`), so their first refresh
        // comes one period later: a rogue gateway announced at boot must not be confirmed at once.
        let mut own_addr = tokio::time::interval_at(
            tokio::time::Instant::now() + PEER_ADDR_REFRESH,
            PEER_ADDR_REFRESH,
        );
        own_addr.set_missed_tick_behavior(MissedTickBehavior::Delay);
        let mut peers_changed = state.peers.registry.subscribe();
        let mut shutdown = state.shutdown_watch();
        loop {
            tokio::select! {
                _ = expire.tick() => timed("expire", state.run_expire()).await,
                _ = peer_addr.tick() => {
                    // Same 10-minute tick: re-runs adjustments whose retry is due.
                    spawn_never_block_retry(&state);
                    spawn_peer_addr_refresh(&state);
                }
                _ = own_addr.tick() => spawn_own_address_refresh(&state),
                Ok(()) = peers_changed.changed() => spawn_peer_addr_refresh(&state),
                _ = compact.tick() => timed("compact", state.run_compact()).await,
                _ = prune.tick() => spawn_prune(&state),
                _ = forward.tick() => timed("peer_forward", state.run_peer_forward()).await,
                () = state.peers.forward_requested() => timed("peer_forward", state.run_peer_forward()).await,
                _ = server_cert.tick() => timed("server_cert", state.run_server_cert_check()).await,
                _ = known.tick() => spawn_known_services(&state),
                _ = flush.tick() => timed("trust_flush", state.run_trust_flush()).await,
                () = async { let _ = shutdown.wait_for(|s| *s).await; } => break,
            }
        }
        timed("trust_flush", state.run_trust_flush()).await;
    })
}

/// Runs the prune in its own task, so that a long delete does not block the job loop. If a run
/// is still going, this tick is skipped.
fn spawn_prune<S: MasterStore>(state: &Arc<MasterState<S>>) {
    let Some(guard) = state.try_begin_prune() else {
        tracing::debug!("prune still running; skipping this tick");
        return;
    };
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let _guard = guard;
        timed("prune", st.run_prune()).await;
    });
}

/// Runs the due retries of the pending adjustments in their own task, so that a long pass
/// (it holds the write side of `allowlist_lock`) does not block the job loop. If a run is still
/// going, this tick is skipped.
fn spawn_never_block_retry<S: MasterStore>(state: &Arc<MasterState<S>>) {
    let Some(guard) = state.try_begin_retry() else {
        tracing::debug!("retry of the pending adjustments still running; skipping this tick");
        return;
    };
    let st = Arc::clone(state);
    tokio::spawn(async move {
        let _guard = guard;
        timed("never_block_retry", st.retry_pending_adjustments()).await;
    });
}

/// Downloads the known services in their own task, so that a slow vendor does not block the job
/// loop. Nothing runs when no service is configured.
fn spawn_known_services<S: MasterStore>(state: &Arc<MasterState<S>>) {
    if state.known_services.is_empty() {
        return;
    }
    let st = Arc::clone(state);
    tokio::spawn(async move { st.refresh_known_services().await });
}

/// Re-reads the own addresses (interfaces, default gateways) in its own task. Newly admitted
/// networks adjust existing blocks (see [`MasterState::refresh_own_addresses`]).
fn spawn_own_address_refresh<S: MasterStore>(state: &Arc<MasterState<S>>) {
    let st = Arc::clone(state);
    tokio::spawn(async move {
        timed("own_addresses", st.refresh_own_addresses()).await;
    });
}

/// Starts the name resolution of the peer endpoints in its own task, so that
/// hanging resolvers do not block the job loop. If a run is still going, this
/// tick is skipped.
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

/// Runs a job, measures its runtime (metric) and logs errors.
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
