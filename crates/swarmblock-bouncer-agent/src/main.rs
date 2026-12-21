//! swarmblock bouncer agent (FreeBSD/OpenBSD pf, Windows firewall).
//!
//! Roles: `enroll` (one-time, enrollment token from file or stdin), `run`
//! (unprivileged process: pull, transport) and `apply-daemon`
//! (privileged process: check and target).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;

use clap::{Parser, Subcommand};
use swarmblock_bouncer_agent::agent::{build_backend, Agent};
use swarmblock_bouncer_agent::applier::IpcApplier;
use swarmblock_bouncer_agent::backend::exec::SystemExec;
use swarmblock_bouncer_agent::config::AgentConfig;
use swarmblock_bouncer_agent::fetch::Fetcher;

#[derive(Debug, Parser)]
#[command(
    name = "swarmblock-bouncer-agent",
    version,
    about = "swarmblock bouncer agent"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Unprivileged process: fetches the signed blocklist (mTLS plus
    /// channel binding) and forwards it to the `apply-daemon`.
    Run {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Privileged process: checks the lists and reconciles the target; accepts
    /// only typed values via the local IPC.
    ApplyDaemon {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Deliberately resets the rollback protection (deletes the version file
        /// and its marker), e.g. after a reset of the master or if the version
        /// file is missing or defective and the start is refused.
        #[arg(long)]
        reset_rollback_state: bool,
    },
    /// Enrollment at the pull endpoint of the remote bouncer with a one-time
    /// token (`swarmblock-bouncer agent token create`).
    Enroll {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// File with the enrollment token; `-` reads from stdin.
        #[arg(long)]
        token_file: PathBuf,
    },
}

const MAX_TOKEN_FILE: u64 = 4096;

fn read_token(path: &Path) -> std::io::Result<String> {
    let mut text = String::new();
    if path == Path::new("-") {
        std::io::stdin()
            .take(MAX_TOKEN_FILE)
            .read_to_string(&mut text)?;
    } else {
        std::fs::File::open(path)?
            .take(MAX_TOKEN_FILE)
            .read_to_string(&mut text)?;
    }
    Ok(text)
}

#[cfg(unix)]
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = term.recv() => {}
                _ = tokio::signal::ctrl_c() => {}
            }
        }
        Err(_) => {
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}

#[cfg(not(unix))]
async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn run(config: PathBuf) -> swarmblock_bouncer_agent::Result<()> {
    let cfg = AgentConfig::load(&config)?;
    let source = Arc::new(Fetcher::new(&cfg)?);
    let applier = Arc::new(IpcApplier::new(
        cfg.ipc.socket_path.clone(),
        cfg.ipc.max_frame_bytes,
        Duration::from_secs(cfg.ipc.io_timeout_secs),
    ));
    Agent::new(cfg, source, applier)
        .run(shutdown_signal())
        .await;
    Ok(())
}

async fn apply_daemon(
    config: PathBuf,
    reset_rollback_state: bool,
) -> swarmblock_bouncer_agent::Result<()> {
    // Privileged process: configuration and `pfctl` must be trustworthy.
    let mut cfg = AgentConfig::load_trusted(&config)?;
    cfg.reset_rollback_state = reset_rollback_state;
    let backend = build_backend(&cfg)?;
    swarmblock_bouncer_agent::apply::run_apply_daemon(
        cfg,
        backend,
        Arc::new(SystemExec::default()),
        shutdown_signal(),
    )
    .await
}

async fn enroll(config: PathBuf, token_file: PathBuf) -> swarmblock_bouncer_agent::Result<()> {
    let cfg = AgentConfig::load(&config)?;
    let token = read_token(&token_file).map_err(|e| {
        swarmblock_bouncer_agent::AgentError::Config(format!("cannot read the token: {e}"))
    })?;
    let id = swarmblock_bouncer_agent::identity::enroll(&cfg.state_dir, &cfg.zone_id, &token, None)
        .await?;
    println!(
        "enrolled as agent {} in zone {}; identity stored in {}",
        id.agent_id,
        id.zone_id,
        cfg.state_dir.display()
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_ansi(false).init();
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run { config } => run(config).await,
        Command::ApplyDaemon {
            config,
            reset_rollback_state,
        } => apply_daemon(config, reset_rollback_state).await,
        Command::Enroll { config, token_file } => enroll(config, token_file).await,
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::CommandFactory;

    #[test]
    fn cli_definition_is_valid() {
        Cli::command().debug_assert();
        assert!(
            Cli::try_parse_from(["swarmblock-bouncer-agent", "run", "--config", "/c.toml"]).is_ok()
        );
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer-agent",
            "apply-daemon",
            "--config",
            "/c.toml",
            "--reset-rollback-state"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer-agent",
            "enroll",
            "--config",
            "/c.toml",
            "--token-file",
            "-"
        ])
        .is_ok());
        // The token is never accepted as an argument; the rollback reset belongs
        // to the privileged process.
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer-agent",
            "enroll",
            "--config",
            "/c.toml",
            "--token",
            "x"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer-agent",
            "run",
            "--config",
            "/c.toml",
            "--reset-rollback-state"
        ])
        .is_err());
        assert!(Cli::try_parse_from(["swarmblock-bouncer-agent", "run"]).is_err());
    }
}
