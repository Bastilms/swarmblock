//! Der unprivilegierte Prozess des Agents (`swarmblock-bouncer-agent run`):
//! holt per mTLS plus Kanalbindung (Snapshot bei Start/Lücke/Auffrischung, sonst
//! Deltas ab der Version des privilegierten Prozesses), reicht die ORIGINAL
//! signierten Nachrichten an den privilegierten Prozess weiter und
//! schreibt die Metriken. Er prüft nichts selbst und hält keine Rechte am Ziel.
//!
//! * Die Prüfung (hybride Signatur, Zone, Version, `valid_until`, Präfixgrenzen,
//!   Never-Block …) und das Anwenden übernimmt der privilegierte Prozess
//!   (`crate::apply`); ungültige Nachrichten verwirft er, der letzte gültige
//!   Stand bleibt bis zu seinem `valid_until`.
//! * Fehler beim Abruf lösen exponentielles Backoff mit Jitter aus; der
//!   privilegierte Prozess gleicht (u. a. Ablauf) im festen Intervall
//!   unabhängig davon ab.
//! * Metrik und Alarm „Bouncer nicht synchron“ (TECH_STACK 2.7): optionale
//!   Textdatei im Prometheus-Format (`[metrics] textfile`).

use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use swarmblock_core::crypto::HybridPublicKey;
use tracing::{error, info, warn};

use crate::applier::Applier;
use crate::backend::exec::SystemExec;
use crate::backend::pf::Pf;
use crate::backend::windows::WindowsFirewall;
use crate::backend::Backend;
use crate::config::{AgentConfig, BackendConfig};
use crate::error::{AgentError, Result};
use crate::fetch::{endpoint_addrs, Source};
use crate::fsutil::{read_trusted_file, write_atomic};
use crate::ipc::{ForwardKind, ListState, Outcome, StatusInfo};

/// Aktuelle Zeit in Unix-Millisekunden.
#[must_use]
pub fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// Zufälliger Faktor 0,5..1,0 auf `d`.
fn jittered(d: Duration) -> Duration {
    let mut b = [0u8; 4];
    if aws_lc_rs::rand::fill(&mut b).is_err() {
        return d;
    }
    let frac = f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX);
    d.mul_f64(0.5 + 0.5 * frac)
}

/// Wartezeit nach `fails` aufeinanderfolgenden Fehlern (ohne Jitter).
#[must_use]
pub fn backoff(min: Duration, max: Duration, fails: u32) -> Duration {
    let shift = fails.saturating_sub(1).min(20);
    min.saturating_mul(1u32 << shift).min(max)
}

/// Baut das konfigurierte Backend. `pf` nur auf Unix, `windows_firewall` nur
/// auf Windows.
pub fn build_backend(cfg: &AgentConfig) -> Result<Arc<dyn Backend>> {
    let exec = Arc::new(SystemExec::default());
    match &cfg.backend {
        BackendConfig::Pf(c) => {
            if !cfg!(unix) {
                return Err(AgentError::Config(
                    "the pf backend is only available on Unix (FreeBSD/OpenBSD)".into(),
                ));
            }
            Ok(Arc::new(Pf::new(c, cfg.limits.max_entries, exec)?))
        }
        BackendConfig::WindowsFirewall(c) => {
            if !cfg!(windows) {
                return Err(AgentError::Config(
                    "the windows_firewall backend is only available on Windows".into(),
                ));
            }
            Ok(Arc::new(WindowsFirewall::new(
                c,
                cfg.limits.max_entries,
                exec,
            )?))
        }
    }
}

/// Lädt den gepinnten Master-Schlüssel.
pub fn load_master_key(cfg: &AgentConfig) -> Result<HybridPublicKey> {
    let data = read_trusted_file(&cfg.master_public_key_file)?;
    HybridPublicKey::from_bytes(&data)
        .map_err(|e| AgentError::Config(format!("invalid master public key: {e}")))
}

/// Eingaben der Metrik „Bouncer nicht synchron“.
#[derive(Debug, Clone)]
pub struct SyncView {
    /// Status des privilegierten Prozesses (`None`: nicht erreichbar).
    pub status: Option<StatusInfo>,
    /// Letzter erfolgreicher Abruf (Unix-Millisekunden, 0 = nie).
    pub last_pull_ok_ms: i64,
    /// Jetzt (Unix-Millisekunden).
    pub now_ms: i64,
    /// Nach dieser Zeit ohne erfolgreichen Abruf gilt der Agent als nicht
    /// synchron.
    pub stale_after: Duration,
}

impl SyncView {
    /// Gründe, aus denen der Agent nicht synchron ist (leer = synchron).
    #[must_use]
    pub fn problems(&self) -> Vec<&'static str> {
        let mut p = Vec::new();
        let age = self.now_ms.saturating_sub(self.last_pull_ok_ms);
        if self.last_pull_ok_ms == 0
            || u64::try_from(age)
                .is_ok_and(|a| a > u64::try_from(self.stale_after.as_millis()).unwrap_or(u64::MAX))
        {
            p.push("no successful pull recently");
        }
        match &self.status {
            None => p.push("the privileged process is unreachable"),
            Some(s) => {
                if s.sync_failing {
                    p.push("the last target sync failed (expired entries may remain)");
                }
                if s.list_state != ListState::Valid as i32 {
                    p.push("no valid blocklist");
                }
            }
        }
        p
    }

    /// Prometheus-Text (Format 0.0.4).
    #[must_use]
    pub fn render(&self) -> String {
        let mut o = String::new();
        let mut g = |name: &str, help: &str, v: i64| {
            let _ = writeln!(o, "# HELP swarmblock_agent_{name} {help}");
            let _ = writeln!(o, "# TYPE swarmblock_agent_{name} gauge");
            let _ = writeln!(o, "swarmblock_agent_{name} {v}");
        };
        let in_sync = i64::from(self.problems().is_empty());
        g(
            "in_sync",
            "1 if the agent is in sync (alarm when 0)",
            in_sync,
        );
        g(
            "last_successful_pull_timestamp_seconds",
            "Unix time of the last successful pull (0 = never)",
            self.last_pull_ok_ms / 1000,
        );
        let st = self.status.clone().unwrap_or_default();
        g(
            "last_successful_sync_timestamp_seconds",
            "Unix time of the last successful target sync (0 = never)",
            st.last_sync_ok_ms / 1000,
        );
        g(
            "sync_failing",
            "1 if the last target sync failed",
            i64::from(st.sync_failing),
        );
        g(
            "list_state",
            "0 = no list, 1 = valid, 2 = valid_until expired",
            i64::from(st.list_state),
        );
        g(
            "list_version",
            "Version of the current list",
            i64::try_from(st.current_version).unwrap_or(0),
        );
        g(
            "entries",
            "Entries in the target after the last sync",
            i64::try_from(st.entries).unwrap_or(0),
        );
        g(
            "evicted_entries",
            "Entries evicted by the target limit in the last sync",
            i64::try_from(st.evicted).unwrap_or(0),
        );
        g("dry_run", "1 if dry-run is active", i64::from(st.dry_run));
        let _ = writeln!(
            o,
            "# HELP swarmblock_agent_protect_derive_failures_total Failed source lookups of the never-block derivation"
        );
        let _ = writeln!(
            o,
            "# TYPE swarmblock_agent_protect_derive_failures_total counter"
        );
        let _ = writeln!(
            o,
            "swarmblock_agent_protect_derive_failures_total {}",
            st.protect_derive_failures
        );
        o
    }
}

/// Der unprivilegierte Agent.
pub struct Agent {
    cfg: AgentConfig,
    source: Arc<dyn Source>,
    applier: Arc<dyn Applier>,
    last_snapshot: Option<Instant>,
    last_pull_ok_ms: i64,
}

impl Agent {
    /// Neuer Agent mit Quelle (Pull-Endpunkt) und Verbindung zum
    /// privilegierten Prozess.
    #[must_use]
    pub fn new(cfg: AgentConfig, source: Arc<dyn Source>, applier: Arc<dyn Applier>) -> Self {
        Self {
            cfg,
            source,
            applier,
            last_snapshot: None,
            last_pull_ok_ms: 0,
        }
    }

    /// Letzter erfolgreicher Abruf (Unix-Millisekunden, 0 = nie).
    #[must_use]
    pub fn last_pull_ok_ms(&self) -> i64 {
        self.last_pull_ok_ms
    }

    /// Meldet die aufgelösten Adressen des Pull-Endpunkts an den privilegierten
    /// Prozess (sie ergänzen dort die Never-Block-Menge).
    async fn report_endpoints(&self) {
        let Ok((host, _)) = self.cfg.pull_endpoint() else {
            return;
        };
        if host.parse::<IpAddr>().is_ok() {
            return;
        }
        match endpoint_addrs(&self.cfg).await {
            Ok(addrs) => {
                let mut ips: Vec<IpAddr> = addrs.iter().map(|a| a.ip()).collect();
                ips.sort();
                ips.dedup();
                ips.truncate(crate::ipc::MAX_ENDPOINT_ADDRS);
                if let Err(e) = self.applier.endpoints(&ips).await {
                    warn!("cannot report the endpoint addresses: {e}");
                }
            }
            Err(e) => warn!("cannot resolve {host} for the never-block set: {e}"),
        }
    }

    /// Holt und reicht neue Daten weiter. `Err`: Abruf oder Weitergabe
    /// fehlgeschlagen bzw. Snapshot verworfen (der bisherige Stand bleibt).
    pub async fn poll(&mut self, now_ms: i64) -> Result<()> {
        self.source.maintain().await;
        self.report_endpoints().await;
        let refresh = Duration::from_secs(self.cfg.pull.snapshot_refresh_secs);
        let st = self.applier.status().await?;
        let mut need_snapshot = st.list_state != ListState::Valid as i32
            || st.current_version == 0
            || self.last_snapshot.is_none_or(|t| t.elapsed() >= refresh);
        if !need_snapshot {
            for signed in self.source.deltas(st.current_version).await? {
                let r = self.applier.forward(ForwardKind::Delta, signed).await?;
                match r.outcome() {
                    Outcome::Applied => info!("accepted delta"),
                    Outcome::NeedSnapshot => {
                        info!("delta chain has a gap; fetching a snapshot");
                        need_snapshot = true;
                        break;
                    }
                    other => {
                        warn!("delta not accepted ({other:?}): {}", r.detail);
                        need_snapshot = true;
                        break;
                    }
                }
            }
        }
        if need_snapshot {
            let signed = self.source.snapshot().await?;
            let r = self.applier.forward(ForwardKind::Snapshot, signed).await?;
            if r.outcome() == Outcome::Applied {
                info!("accepted snapshot");
                self.last_snapshot = Some(Instant::now());
            } else {
                warn!("snapshot not accepted ({:?}): {}", r.outcome(), r.detail);
                return Err(AgentError::Network("snapshot not accepted".into()));
            }
        }
        self.last_pull_ok_ms = now_ms;
        Ok(())
    }

    /// Schreibt die Metriken (falls konfiguriert) und meldet den Alarm
    /// „nicht synchron“ im Log.
    pub async fn report(&self, now_ms: i64) -> SyncView {
        let status = self.applier.status().await.ok();
        let stale = Duration::from_secs(
            (self.cfg.interval_secs.saturating_mul(3))
                .max(self.cfg.pull.backoff_max_secs.min(600))
                .max(120),
        );
        let view = SyncView {
            status,
            last_pull_ok_ms: self.last_pull_ok_ms,
            now_ms,
            stale_after: stale,
        };
        let problems = view.problems();
        if !problems.is_empty() && self.last_pull_ok_ms != 0 {
            error!("ALARM: bouncer agent not in sync: {}", problems.join("; "));
        }
        if let Some(m) = &self.cfg.metrics {
            if let Err(e) = write_atomic(&m.textfile, view.render().as_bytes(), 0o644) {
                warn!(
                    "cannot write the metrics file {}: {e}",
                    m.textfile.display()
                );
            }
        }
        view
    }

    /// Hauptschleife bis `shutdown` fertig ist.
    pub async fn run(mut self, shutdown: impl std::future::Future<Output = ()>) {
        tokio::pin!(shutdown);
        let interval = Duration::from_secs(self.cfg.interval_secs);
        let bmin = Duration::from_secs(self.cfg.pull.backoff_min_secs);
        let bmax = Duration::from_secs(self.cfg.pull.backoff_max_secs);
        let mut fails = 0u32;
        let mut next_poll = Instant::now();
        loop {
            let now = now_ms();
            if Instant::now() >= next_poll {
                match self.poll(now).await {
                    Ok(()) => {
                        fails = 0;
                        next_poll = Instant::now() + interval;
                    }
                    Err(e) => {
                        fails = fails.saturating_add(1);
                        let wait = jittered(backoff(bmin, bmax, fails)).max(bmin / 2);
                        warn!("fetch failed ({fails} in a row), retrying in {wait:?}: {e}");
                        next_poll = Instant::now() + wait;
                    }
                }
            }
            self.report(now_ms()).await;
            tokio::select! {
                () = &mut shutdown => break,
                () = tokio::time::sleep(interval) => {}
            }
        }
        info!("shutting down");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backoff_grows_and_is_capped() {
        let (min, max) = (Duration::from_secs(2), Duration::from_secs(300));
        assert_eq!(backoff(min, max, 1), Duration::from_secs(2));
        assert_eq!(backoff(min, max, 2), Duration::from_secs(4));
        assert_eq!(backoff(min, max, 5), Duration::from_secs(32));
        assert_eq!(backoff(min, max, 9), Duration::from_secs(300));
        assert_eq!(backoff(min, max, u32::MAX), Duration::from_secs(300));
    }

    #[test]
    fn jitter_stays_between_half_and_full() {
        for _ in 0..50 {
            let j = jittered(Duration::from_secs(10));
            assert!(j >= Duration::from_secs(5) && j <= Duration::from_secs(10));
        }
    }

    fn view(status: Option<StatusInfo>, pull: i64, now: i64) -> SyncView {
        SyncView {
            status,
            last_pull_ok_ms: pull,
            now_ms: now,
            stale_after: Duration::from_secs(120),
        }
    }

    fn healthy() -> StatusInfo {
        StatusInfo {
            list_state: ListState::Valid as i32,
            current_version: 7,
            entries: 3,
            last_sync_ok_ms: 5_000,
            ..Default::default()
        }
    }

    #[test]
    fn in_sync_only_with_recent_pull_valid_list_and_working_sync() {
        let now = 1_000_000;
        assert!(view(Some(healthy()), now - 10_000, now)
            .problems()
            .is_empty());
        // Abruf zu lange her
        assert!(!view(Some(healthy()), now - 200_000, now)
            .problems()
            .is_empty());
        // nie abgerufen
        assert!(!view(Some(healthy()), 0, now).problems().is_empty());
        // Abgleich fehlgeschlagen
        let mut s = healthy();
        s.sync_failing = true;
        assert!(!view(Some(s), now, now).problems().is_empty());
        // Liste abgelaufen / leer
        let mut s = healthy();
        s.list_state = ListState::Expired as i32;
        assert!(!view(Some(s), now, now).problems().is_empty());
        // Prozess nicht erreichbar
        assert!(!view(None, now, now).problems().is_empty());
    }

    #[test]
    fn metrics_text_has_the_alarm_gauge() {
        let now = 1_000_000;
        let t = view(Some(healthy()), now - 5_000, now).render();
        assert!(t.contains("swarmblock_agent_in_sync 1\n"), "{t}");
        assert!(t.contains("swarmblock_agent_last_successful_pull_timestamp_seconds 995\n"));
        assert!(t.contains("swarmblock_agent_entries 3\n"));
        assert!(t.contains("swarmblock_agent_protect_derive_failures_total 0\n"));
        assert!(t.contains("# TYPE swarmblock_agent_protect_derive_failures_total counter"));
        assert!(t.contains("# TYPE swarmblock_agent_in_sync gauge"));
        let bad = view(None, 0, now).render();
        assert!(bad.contains("swarmblock_agent_in_sync 0\n"));
    }
}
