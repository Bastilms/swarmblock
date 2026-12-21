//! swarmblock Bouncer-Agent (FreeBSD/OpenBSD pf, Windows-Firewall).
//!
//! Rollen: `enroll` (einmalig, Enrollment-Token aus Datei oder stdin), `run`
//! (unprivilegierter Prozess: Pull, Transport) und `apply-daemon`
//! (privilegierter Prozess: Prüfung und Ziel).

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
    /// Unprivilegierter Prozess: holt die signierte Blockliste (mTLS plus
    /// Kanalbindung) und reicht sie an den `apply-daemon` weiter.
    Run {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Privilegierter Prozess: prüft die Listen und gleicht das Ziel ab; nimmt
    /// nur typisierte Werte über die lokale IPC entgegen.
    ApplyDaemon {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Setzt den Rollback-Schutz bewusst zurück (löscht die Versionsdatei
        /// und ihren Marker), z. B. nach einem Reset des Masters oder wenn die
        /// Versionsdatei fehlt/defekt ist und der Start verweigert wird.
        #[arg(long)]
        reset_rollback_state: bool,
    },
    /// Enrollment beim Pull-Endpunkt des Remote-Bouncers mit einem
    /// Einmal-Token (`swarmblock-bouncer agent token create`).
    Enroll {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Datei mit dem Enrollment-Token; `-` liest von stdin.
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
    // Privilegierter Prozess: Konfiguration und `pfctl` müssen vertrauenswürdig sein.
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
        // Das Token wird nie als Argument akzeptiert; der Rollback-Reset gehört
        // dem privilegierten Prozess.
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
