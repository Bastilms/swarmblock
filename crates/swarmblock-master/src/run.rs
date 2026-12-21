//! `swarmblock-master run`: starts listeners and background jobs and shuts down
//! in an orderly way when `shutdown` completes.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use tokio::net::TcpListener;
use tokio::sync::watch;

use crate::access::portal::listener::{bind_portal, serve_portal, PortalCertFiles};
use crate::access::portal::mail::{MailQueue, SmtpMailer};
use crate::access::portal::{portal_may_start, PortalState};
use crate::api::{admin_tls_config, bind_admin, serve_admin, ApiState};
use crate::clock::SystemClock;
use crate::config::MasterConfig;
use crate::error::MasterError;
use crate::identity::{ensure_peer_capable_cert, MasterIdentity};
use crate::init::{open_initialized_store, open_keystore};
use crate::jobs::spawn_jobs;
use crate::metrics::{bind_metrics, install_recorder, serve_metrics, MetricsToken};
use crate::peer::spawn_access_dialer;
use crate::peer::{serve_peer, spawn_dialers, FederationInbox, PeerInbox};
use crate::serve::{serve_client, serve_enrollment_access_until};
use crate::state::MasterState;

/// Wait time for the listeners to finish during shutdown.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(15);

async fn stopped(mut rx: watch::Receiver<bool>) {
    let _ = rx.wait_for(|s| *s).await;
}

/// Runs the master until `shutdown` completes or a listener fails.
pub async fn run(cfg: MasterConfig, shutdown: impl Future<Output = ()>) -> Result<(), MasterError> {
    let store = Arc::new(open_initialized_store(&cfg).await?);
    // Migration: the master certificate needs serverAuth + clientAuth for peering.
    ensure_peer_capable_cert(&cfg, &open_keystore(&cfg), store.as_ref()).await?;
    let identity = Arc::new(MasterIdentity::load(&open_keystore(&cfg), store.as_ref()).await?);
    let state = MasterState::new(store.clone(), identity.clone(), &cfg, Arc::new(SystemClock))?;
    // Check the server certificate (remaining lifetime) and master CA at startup; then the job.
    if let Err(e) = state.run_server_cert_check().await {
        tracing::error!(error = %e, "server certificate check failed");
    }
    state.restore_runtime().await?;
    state.reload_peers().await?;
    let client_listener = TcpListener::bind(cfg.grpc_listen).await?;
    let enroll_listener = TcpListener::bind(cfg.enroll_listen).await?;
    let peer_listener = match cfg.peer_listen {
        Some(addr) => Some(TcpListener::bind(addr).await?),
        None => None,
    };
    let admin_listener = bind_admin(cfg.admin_listen, &cfg.admin_networks()?).await?;
    let metrics_listener = bind_metrics(cfg.metrics_listen, &cfg.admin_networks()?).await?;
    let metrics_token = cfg
        .metrics_token_file
        .as_deref()
        .map(MetricsToken::from_file)
        .transpose()?;
    let metrics_handle = install_recorder()?;
    let admin_tls = admin_tls_config(&identity)?;
    let api_state = ApiState::new(state.clone(), &cfg)?;
    // The key of the identity hash is created on first start (never logged).
    if cfg.access.enabled {
        state.access_keys().await?;
    }
    // Public portal (only with `[access.portal] enabled`): certificate, mail and
    // disposable-domain list must be correct at startup, otherwise startup error. If the e-mail
    // canonicalization changed since the last start, only the portal does not start.
    let portal_wanted = cfg.access.enabled && cfg.access.portal.enabled;
    let canon_rules = crate::access::CanonRules::new(
        &cfg.access.portal.dot_insensitive_domains,
        cfg.access.portal.plus_insensitive,
    );
    let portal = if portal_wanted && portal_may_start(&state, &canon_rules).await {
        let pcfg = &cfg.access.portal;
        let smtp = pcfg
            .smtp
            .as_ref()
            .ok_or_else(|| MasterError::Invalid("access.portal.smtp is required".into()))?;
        let mail = MailQueue::spawn(
            Arc::new(SmtpMailer::new(smtp)?),
            pcfg.mail_queue,
            pcfg.mail_per_hour,
        );
        let certs = match (&pcfg.cert_file, &pcfg.key_file) {
            (Some(c), Some(k)) => PortalCertFiles::load(c, k)?,
            _ => {
                return Err(MasterError::Invalid(
                    "access.portal.cert_file and key_file are required".into(),
                ))
            }
        };
        let listener = bind_portal(pcfg.listen).await?;
        let pstate = PortalState::new(state.clone(), pcfg, mail)?;
        tracing::info!(portal = %listener.local_addr()?, "access portal enabled");
        Some((listener, pstate, certs))
    } else {
        None
    };
    tracing::info!(
        master_id = %cfg.master_id,
        grpc = %client_listener.local_addr()?,
        enroll = %enroll_listener.local_addr()?,
        admin = %admin_listener.local_addr()?,
        metrics = %metrics_listener.local_addr()?,
        peer = ?peer_listener.as_ref().map(TcpListener::local_addr).transpose()?,
        metrics_auth = metrics_token.is_some(),
        "master started"
    );

    let jobs = spawn_jobs(state.clone());
    let (stop_tx, stop_rx) = watch::channel(false);
    let mut enroll_task = {
        let (state, cfg, rx) = (state.clone(), cfg.clone(), stop_rx.clone());
        tokio::spawn(async move {
            serve_enrollment_access_until(enroll_listener, state, &cfg, stopped(rx)).await
        })
    };
    let mut client_task = {
        let (state, cfg, rx) = (state.clone(), cfg.clone(), stop_rx.clone());
        tokio::spawn(async move { serve_client(client_listener, state, &cfg, stopped(rx)).await })
    };

    let mut admin_task = {
        let (timeout, rx) = (cfg.handshake_timeout, stop_rx.clone());
        tokio::spawn(async move {
            serve_admin(admin_listener, api_state, admin_tls, timeout, stopped(rx)).await
        })
    };

    let mut metrics_task = {
        let (state, rx) = (state.clone(), stop_rx.clone());
        tokio::spawn(async move {
            serve_metrics(
                metrics_listener,
                metrics_handle,
                metrics_token,
                state,
                stopped(rx),
            )
            .await
        })
    };

    let mut portal_task = match portal {
        Some((listener, pstate, certs)) => {
            let (timeout, rx) = (cfg.handshake_timeout, stop_rx.clone());
            tokio::spawn(async move {
                serve_portal(listener, pstate, certs, timeout, stopped(rx)).await
            })
        }
        // No portal: one task that only ends at shutdown.
        None => {
            let rx = stop_rx.clone();
            tokio::spawn(async move {
                stopped(rx).await;
                Ok(())
            })
        }
    };

    let inbox: Arc<dyn PeerInbox> = Arc::new(FederationInbox::new(state.clone()));
    let (mut peer_task, dialers) = match peer_listener {
        Some(listener) => {
            let dialers = spawn_dialers(state.clone(), inbox.clone());
            let access_dialer = spawn_access_dialer(state.clone(), inbox.clone());
            tokio::spawn(async move {
                let _ = access_dialer.await;
            });
            let (state, cfg, rx) = (state.clone(), cfg.clone(), stop_rx.clone());
            let task =
                tokio::spawn(
                    async move { serve_peer(listener, state, inbox, &cfg, stopped(rx)).await },
                );
            (task, Some(dialers))
        }
        // Peering off: one task that only ends at shutdown.
        None => {
            let rx = stop_rx.clone();
            (
                tokio::spawn(async move {
                    stopped(rx).await;
                    Ok(())
                }),
                None,
            )
        }
    };

    let mut failure: Option<MasterError> = None;
    let (mut enroll_done, mut client_done, mut admin_done, mut metrics_done, mut peer_done) =
        (false, false, false, false, false);
    let mut portal_done = false;
    tokio::select! {
        () = shutdown => tracing::info!("shutdown requested"),
        r = &mut enroll_task => {
            enroll_done = true;
            failure = Some(task_error("enrollment listener", r));
        }
        r = &mut client_task => {
            client_done = true;
            failure = Some(task_error("client listener", r));
        }
        r = &mut admin_task => {
            admin_done = true;
            failure = Some(task_error("admin listener", r));
        }
        r = &mut metrics_task => {
            metrics_done = true;
            failure = Some(task_error("metrics listener", r));
        }
        r = &mut peer_task => {
            peer_done = true;
            failure = Some(task_error("peer listener", r));
        }
        r = &mut portal_task => {
            portal_done = true;
            failure = Some(task_error("portal listener", r));
        }
    }

    // End streams, stop listeners, let jobs run out.
    state.begin_shutdown();
    stop_tx.send_replace(true);
    for (name, task, done) in [
        ("enrollment listener", enroll_task, enroll_done),
        ("client listener", client_task, client_done),
        ("admin listener", admin_task, admin_done),
        ("metrics listener", metrics_task, metrics_done),
        ("peer listener", peer_task, peer_done),
        ("portal listener", portal_task, portal_done),
    ] {
        if done {
            continue;
        }
        match tokio::time::timeout(SHUTDOWN_GRACE, task).await {
            Ok(Ok(Ok(()))) | Ok(Err(_)) => {}
            Ok(Ok(Err(e))) => tracing::error!(error = %e, task = name, "listener ended with error"),
            Err(_) => tracing::warn!(task = name, "listener did not stop in time"),
        }
    }
    if let Some(d) = dialers {
        let _ = tokio::time::timeout(SHUTDOWN_GRACE, d).await;
    }
    let _ = jobs.await;
    store.close().await;
    tracing::info!("master stopped");
    failure.map_or(Ok(()), Err)
}

fn task_error(
    name: &str,
    r: Result<Result<(), MasterError>, tokio::task::JoinError>,
) -> MasterError {
    match r {
        Ok(Ok(())) => MasterError::Invalid(format!("{name} ended unexpectedly")),
        Ok(Err(e)) => e,
        Err(e) => MasterError::Invalid(format!("{name} failed: {e}")),
    }
}
