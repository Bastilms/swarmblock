//! swarmblock remote bouncer.
//!
//! Roles: `run` (daemon), `enroll` (enrollment; the token comes from a file or stdin,
//! never as an argument), `agent` (enrollment token, list and revocation of the
//! bouncer agents) and `pull-token` (tokens for reverse proxies).

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use swarmblock_bouncer::config::BouncerConfig;

#[derive(Debug, Parser)]
#[command(
    name = "swarmblock-bouncer",
    version,
    about = "swarmblock remote bouncer"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Fetches the blocklist and reconciles the targets.
    Run {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Deliberately resets the rollback protection (deletes the version file
        /// and its marker), e.g. after a reset of the master or if the version file
        /// is missing or defective and the start is refused.
        #[arg(long)]
        reset_rollback_state: bool,
    },
    /// Enrollment at the master with a one-time token (role bouncer).
    Enroll {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// File with the enrollment token; `-` reads from stdin.
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Manages the bouncer agents at the pull endpoint (mTLS).
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Manages the pull tokens for reverse proxies and providers.
    PullToken {
        #[command(subcommand)]
        command: PullTokenCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Creates a one-time enrollment token for a bouncer agent and outputs it
    /// on stdout.
    Token {
        #[command(subcommand)]
        command: AgentTokenCommand,
    },
    /// Lists the agents and open enrollment tokens.
    List {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Revokes an agent (ID or name); takes effect immediately.
    Revoke {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Agent ID or name.
        agent: String,
    },
}

#[derive(Debug, Subcommand)]
enum AgentTokenCommand {
    /// New enrollment token.
    Create {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Validity (e.g. 30m, 1h, 2d; at most 7 days).
        #[arg(long, default_value = "1h")]
        ttl: String,
        /// Name under which the agent is kept.
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum PullTokenCommand {
    /// New pull token (output once on stdout).
    Create {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Name of the consumer.
        #[arg(long)]
        name: String,
        /// Permitted consumer network (CIDR); specify at least once.
        #[arg(long = "network", required = true)]
        networks: Vec<String>,
        /// Validity (e.g. 30d; default 90d, at most 366 days).
        #[arg(long, default_value = "90d")]
        ttl: String,
        /// Zone (default: zone of this bouncer).
        #[arg(long)]
        zone: Option<String>,
    },
    /// Lists the pull tokens (without secret).
    List {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Revokes a pull token (ID or name); takes effect immediately.
    Revoke {
        /// Path of the configuration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Token ID or name.
        token: String,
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

async fn run_enroll(config: &Path, token_file: &Path) -> swarmblock_bouncer::Result<()> {
    let cfg = BouncerConfig::load(config)?;
    let token = read_token(token_file).map_err(|e| {
        swarmblock_bouncer::BouncerError::Config(format!("cannot read the token: {e}"))
    })?;
    let done = swarmblock_bouncer::enroll::enroll(&cfg, &token, None).await?;
    println!(
        "enrolled as bouncer {} in zone {}; waiting for approval by an administrator",
        done.bouncer_id, done.zone_id
    );
    Ok(())
}

fn run_admin(command: Command) -> swarmblock_bouncer::Result<()> {
    use swarmblock_bouncer::admin;
    match command {
        Command::Agent { command } => match command {
            AgentCommand::Token {
                command: AgentTokenCommand::Create { config, ttl, name },
            } => {
                let cfg = BouncerConfig::load(&config)?;
                let token = admin::agent_token_create(&cfg, &name, admin::parse_ttl(&ttl)?)?;
                eprintln!(
                    "one-time enrollment token for agent {name}; hand it to the agent host over a \
                     protected channel (swarmblock-bouncer-agent enroll --token-file ...)"
                );
                println!("{token}");
            }
            AgentCommand::List { config } => {
                print!("{}", admin::agent_list(&BouncerConfig::load(&config)?)?);
            }
            AgentCommand::Revoke { config, agent } => {
                println!(
                    "{}",
                    admin::agent_revoke(&BouncerConfig::load(&config)?, &agent)?
                );
            }
        },
        Command::PullToken { command } => match command {
            PullTokenCommand::Create {
                config,
                name,
                networks,
                ttl,
                zone,
            } => {
                let cfg = BouncerConfig::load(&config)?;
                let (token, info) = admin::pull_token_create(
                    &cfg,
                    &name,
                    &networks,
                    admin::parse_ttl(&ttl)?,
                    zone.as_deref(),
                )?;
                eprintln!("{info}\nthe token is shown only now; it is stored as a hash");
                println!("{token}");
            }
            PullTokenCommand::List { config } => {
                print!(
                    "{}",
                    admin::pull_token_list(&BouncerConfig::load(&config)?)?
                );
            }
            PullTokenCommand::Revoke { config, token } => {
                println!(
                    "{}",
                    admin::pull_token_revoke(&BouncerConfig::load(&config)?, &token)?
                );
            }
        },
        Command::Run { .. } | Command::Enroll { .. } => {}
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    tracing_subscriber::fmt().with_ansi(false).init();
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Run {
            config,
            reset_rollback_state,
        } => match BouncerConfig::load(&config) {
            Ok(mut cfg) => {
                cfg.reset_rollback_state = reset_rollback_state;
                swarmblock_bouncer::daemon::run(cfg, shutdown_signal()).await
            }
            Err(e) => Err(e),
        },
        Command::Enroll { config, token_file } => run_enroll(&config, &token_file).await,
        admin_cmd => run_admin(admin_cmd),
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
        assert!(Cli::try_parse_from(["swarmblock-bouncer", "run", "--config", "/c.toml"]).is_ok());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "run",
            "--config",
            "/c.toml",
            "--reset-rollback-state"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "enroll",
            "--config",
            "/c.toml",
            "--token-file",
            "-"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "agent",
            "token",
            "create",
            "--config",
            "/c.toml",
            "--name",
            "web",
            "--ttl",
            "2h"
        ])
        .is_ok());
        assert!(
            Cli::try_parse_from(["swarmblock-bouncer", "agent", "list", "--config", "/c"]).is_ok()
        );
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "agent",
            "revoke",
            "--config",
            "/c",
            "ag-1"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "pull-token",
            "create",
            "--config",
            "/c",
            "--name",
            "nginx",
            "--network",
            "10.0.0.0/8",
            "--network",
            "192.0.2.0/24"
        ])
        .is_ok());
        // at least one network is mandatory
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "pull-token",
            "create",
            "--config",
            "/c",
            "--name",
            "nginx"
        ])
        .is_err());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "pull-token",
            "list",
            "--config",
            "/c"
        ])
        .is_ok());
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "pull-token",
            "revoke",
            "--config",
            "/c",
            "x"
        ])
        .is_ok());
        // The token is never accepted as an argument.
        assert!(Cli::try_parse_from([
            "swarmblock-bouncer",
            "enroll",
            "--config",
            "/c.toml",
            "--token",
            "x"
        ])
        .is_err());
    }
}
