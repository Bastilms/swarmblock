//! swarmblock remote bouncer.
//!
//! Rollen: `run` (Daemon), `enroll` (Enrollment; das Token kommt aus einer
//! Datei oder von stdin, nie als Argument), `agent` (Enrollment-Token, Liste und
//! Widerruf der Bouncer-Agents) und `pull-token` (Tokens für Reverse-Proxys).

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
    /// Bezieht die Blockliste und gleicht die Ziele ab.
    Run {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Setzt den Rollback-Schutz bewusst zurück (löscht die Versionsdatei
        /// und ihren Marker), z. B. nach einem Reset des Masters oder wenn die
        /// Versionsdatei fehlt/defekt ist und der Start verweigert wird.
        #[arg(long)]
        reset_rollback_state: bool,
    },
    /// Enrollment beim Master mit einem Einmal-Token (Rolle bouncer).
    Enroll {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Datei mit dem Enrollment-Token; `-` liest von stdin.
        #[arg(long)]
        token_file: PathBuf,
    },
    /// Verwaltet die Bouncer-Agents am Pull-Endpunkt (mTLS).
    Agent {
        #[command(subcommand)]
        command: AgentCommand,
    },
    /// Verwaltet die Pull-Tokens für Reverse-Proxys und Provider.
    PullToken {
        #[command(subcommand)]
        command: PullTokenCommand,
    },
}

#[derive(Debug, Subcommand)]
enum AgentCommand {
    /// Legt ein Einmal-Enrollment-Token für einen Bouncer-Agent an und gibt es
    /// auf stdout aus.
    Token {
        #[command(subcommand)]
        command: AgentTokenCommand,
    },
    /// Listet die Agents und offene Enrollment-Tokens.
    List {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Widerruft einen Agent (ID oder Name); wirkt sofort.
    Revoke {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Agent-ID oder -Name.
        agent: String,
    },
}

#[derive(Debug, Subcommand)]
enum AgentTokenCommand {
    /// Neues Enrollment-Token.
    Create {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Gültigkeit (z. B. 30m, 1h, 2d; höchstens 7 Tage).
        #[arg(long, default_value = "1h")]
        ttl: String,
        /// Name, unter dem der Agent geführt wird.
        #[arg(long)]
        name: String,
    },
}

#[derive(Debug, Subcommand)]
enum PullTokenCommand {
    /// Neues Pull-Token (wird einmalig auf stdout ausgegeben).
    Create {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Name des Abnehmers.
        #[arg(long)]
        name: String,
        /// Erlaubtes Abnehmer-Netz (CIDR); mindestens einmal angeben.
        #[arg(long = "network", required = true)]
        networks: Vec<String>,
        /// Gültigkeit (z. B. 30d; Standard 90d, höchstens 366 Tage).
        #[arg(long, default_value = "90d")]
        ttl: String,
        /// Zone (Standard: Zone dieses Bouncers).
        #[arg(long)]
        zone: Option<String>,
    },
    /// Listet die Pull-Tokens (ohne Geheimnis).
    List {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
    },
    /// Widerruft ein Pull-Token (ID oder Name); wirkt sofort.
    Revoke {
        /// Pfad der Konfiguration (TOML).
        #[arg(long)]
        config: PathBuf,
        /// Token-ID oder -Name.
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
        // mindestens ein Netz ist Pflicht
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
        // Das Token wird nie als Argument akzeptiert.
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
