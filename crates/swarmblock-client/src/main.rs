//! swarmblock client binary.
//!
//! Roles: `enforcer` (privileged process with `CAP_NET_ADMIN`), `daemon`
//! (unprivileged parser/network process), `docker-reader` (the only process
//! with Docker socket access) and `enroll` (enrollment; the
//! token comes from a file or stdin, never as an argument).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use swarmblock_client::config::ClientConfig;

#[derive(Debug, Parser)]
#[command(name = "swarmblock-client", version, about = "swarmblock client")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Privileged enforcer process (requires CAP_NET_ADMIN).
    Enforcer {
        /// Path of the enforcer configuration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Unprivileged daemon: sources, detection, master connection.
    Daemon {
        /// Path of the client configuration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Docker reader: the only process with Docker socket access; forwards the
    /// logs of the configured containers to the daemon.
    DockerReader {
        /// Path of the client configuration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Read-only status of the enforcer (one request over its local socket).
    /// Run as the service user (`service_user` in the configuration): the
    /// enforcer admits only its configured peer user.
    Status {
        /// Path of the client configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Print the status as one JSON object.
        #[arg(long)]
        json: bool,
    },
    /// Enrollment with the master using a one-time token.
    Enroll {
        /// Path of the client configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// File with the enrollment token; `-` reads from stdin.
        #[arg(long)]
        token_file: PathBuf,
        /// User who owns state_dir after enrollment (only as root;
        /// default: `service_user` of the configuration).
        #[arg(long)]
        owner: Option<String>,
    },
}

/// Largest possible token file (tokens are short text lines).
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

async fn run_enroll(
    config: &Path,
    token_file: &Path,
    owner: Option<&str>,
) -> swarmblock_client::Result<()> {
    use swarmblock_client::enroll as en;
    let cfg = ClientConfig::load(config)?;
    let is_root = rustix::process::geteuid().is_root();
    let owner = if is_root {
        let name = owner.unwrap_or(&cfg.service_user);
        if !swarmblock_client::config::valid_user_name(name) {
            return Err(swarmblock_client::ClientError::Config(format!(
                "invalid owner name {name:?}"
            )));
        }
        // Check before the token is consumed.
        Some(en::resolve_owner(name)?)
    } else {
        if owner.is_some() {
            return Err(swarmblock_client::ClientError::Config(
                "--owner requires root".into(),
            ));
        }
        None
    };
    let token = read_token(token_file).map_err(|e| {
        swarmblock_client::ClientError::Config(format!("cannot read the token: {e}"))
    })?;
    let done = en::enroll(&cfg, &token, None).await?;
    match &owner {
        Some(o) => en::hand_over_state(&cfg, o)?,
        None => eprintln!(
            "warning: not running as root; {} is not owned by root and the enforcer will \
             reject it, and {} stays owned by the current user instead of the service user",
            cfg.master_key_file.display(),
            cfg.state_dir.display()
        ),
    }
    println!(
        "enrolled as client {} in zone {}; waiting for approval by an administrator",
        done.client_id, done.zone_id
    );
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_ansi(false).init();
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Enforcer { config } => swarmblock_client::enforce::daemon::run(&config).await,
        Command::Daemon { config } => match ClientConfig::load(&config) {
            Ok(cfg) => swarmblock_client::daemon::run(cfg, shutdown_signal()).await,
            Err(e) => Err(e),
        },
        Command::DockerReader { config } => match ClientConfig::load(&config) {
            Ok(cfg) => {
                swarmblock_client::docker_reader::run_from_config(cfg, shutdown_signal()).await
            }
            Err(e) => Err(e),
        },
        Command::Status { config, json } => swarmblock_client::status::run(&config, json)
            .await
            .map(|out| print!("{out}")),
        Command::Enroll {
            config,
            token_file,
            owner,
        } => run_enroll(&config, &token_file, owner.as_deref()).await,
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
        let c =
            Cli::try_parse_from(["swarmblock-client", "enforcer", "--config", "/x.toml"]).unwrap();
        assert!(matches!(c.command, Command::Enforcer { .. }));
        assert!(Cli::try_parse_from(["swarmblock-client", "enforcer"]).is_err());
        let d =
            Cli::try_parse_from(["swarmblock-client", "daemon", "--config", "/c.toml"]).unwrap();
        assert!(matches!(d.command, Command::Daemon { .. }));
        let r = Cli::try_parse_from(["swarmblock-client", "docker-reader", "--config", "/c.toml"])
            .unwrap();
        assert!(matches!(r.command, Command::DockerReader { .. }));
        assert!(Cli::try_parse_from(["swarmblock-client", "docker-reader"]).is_err());
        let s =
            Cli::try_parse_from(["swarmblock-client", "status", "--config", "/c.toml"]).unwrap();
        assert!(matches!(s.command, Command::Status { json: false, .. }));
        let sj = Cli::try_parse_from([
            "swarmblock-client",
            "status",
            "--config",
            "/c.toml",
            "--json",
        ])
        .unwrap();
        assert!(matches!(sj.command, Command::Status { json: true, .. }));
        assert!(Cli::try_parse_from(["swarmblock-client", "status"]).is_err());
        assert!(Cli::try_parse_from([
            "swarmblock-client",
            "status",
            "--config",
            "/c.toml",
            "--bogus",
        ])
        .is_err());
        let e = Cli::try_parse_from([
            "swarmblock-client",
            "enroll",
            "--config",
            "/c.toml",
            "--token-file",
            "-",
        ])
        .unwrap();
        assert!(matches!(e.command, Command::Enroll { .. }));
        // The token is never accepted as an argument.
        assert!(Cli::try_parse_from([
            "swarmblock-client",
            "enroll",
            "--config",
            "/c.toml",
            "--token",
            "x",
        ])
        .is_err());
        assert!(
            Cli::try_parse_from(["swarmblock-client", "enroll", "--config", "/c.toml"]).is_err()
        );
    }
}
