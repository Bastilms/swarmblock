//! swarmblock-master: command line (init, token create, run).

use std::path::PathBuf;
use std::time::Duration;

use anyhow::Context;
use clap::{Parser, Subcommand, ValueEnum};
use swarmblock_master::config::{parse_duration, MasterConfig};
use swarmblock_master::init::{init_with, DEFAULT_ZONE};
use swarmblock_master::store::{ApiRole, ApiScope, ClientKind};
use swarmblock_master::token::create_enrollment_token;

#[derive(Parser)]
#[command(name = "swarmblock-master", version, about = "swarmblock master")]
struct Cli {
    /// Log output as JSON (one line per event).
    #[arg(long, global = true)]
    log_json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initializes data directory, database, CA and keys (once).
    Init {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// Removes database and key store entries of an aborted `init`
        /// (only if `data_dir/.init-incomplete` exists) and starts again.
        #[arg(long)]
        force_cleanup: bool,
    },
    /// Starts the master (listeners, background jobs) until SIGTERM/SIGINT.
    Run {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
    },
    /// Management of enrollment tokens.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Management of API tokens of the admin API (local, directly on the database).
    ApiToken {
        #[command(subcommand)]
        command: ApiTokenCommand,
    },
    /// Management of local panel users (password + TOTP; local, directly on the database).
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Peering: peer offer of this master (public, not secret).
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// Creates and verifies signed scenario packages for clients.
    Scenario {
        #[command(subcommand)]
        command: ScenarioCommand,
    },
    /// Prints the CA certificate of the master as PEM on stdout (for pinning in `swarmblockctl`).
    CaExport {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ScenarioCommand {
    /// Validates a scenario TOML (only `[[scenario]]` tables, without `version`/`issued_at`)
    /// with the rules of the client, signs it with the master key and writes the
    /// package atomically.
    Sign {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// Scenario TOML (source).
        #[arg(long)]
        input: PathBuf,
        /// Target file of the signed package (`scenario_package` of the clients).
        #[arg(long)]
        output: PathBuf,
        /// Package version (default: current Unix time in seconds). Clients reject
        /// versions below the last accepted one.
        #[arg(long)]
        version: Option<u64>,
    },
    /// Checks a package like the client against the master key.
    Verify {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// Signed package.
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Creates a user. The password is read from input (TTY, without echo, twice)
    /// or, if stdin is not a terminal, as one line from stdin. The
    /// TOTP secret is printed once as an `otpauth://` URI and in Base32.
    Create {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// User name, `[a-z0-9._-]{1,64}`.
        #[arg(long)]
        name: String,
        /// Role: viewer, operator or admin.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiRole>().map_err(|e| e.to_string()))]
        role: ApiRole,
        /// Scope: `master` or `zone:<id>`.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiScope>().map_err(|e| e.to_string()))]
        scope: ApiScope,
    },
    /// Creates a new TOTP secret (ends all sessions of the user) and prints it
    /// once.
    ResetTotp {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// User name.
        #[arg(long)]
        name: String,
    },
    /// Blocks a user (ends all sessions). The last active admin with
    /// scope `master` is only blocked with `--force`.
    Disable {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// User name.
        #[arg(long)]
        name: String,
        /// Also block the last active `admin@master` (emergency).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Prints the peer offer (JSON, base64) on stdout; the fingerprints for
    /// out-of-band comparison are on stderr. The other master imports it
    /// with `swarmblockctl peer add <file>`.
    Export {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ApiTokenCommand {
    /// Creates an API token and prints it (only) on stdout.
    Create {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// Name of the token (audit actor), `[a-z0-9][a-z0-9._-]{0,63}`.
        #[arg(long)]
        name: String,
        /// Role: viewer, operator or admin.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiRole>().map_err(|e| e.to_string()))]
        role: ApiRole,
        /// Scope: `master` or `zone:<id>`.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiScope>().map_err(|e| e.to_string()))]
        scope: ApiScope,
        /// Validity, e.g. 24h, 30d (at most 365d).
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Creates a token and prints it on stdout.
    Create {
        /// Path of the TOML configuration.
        #[arg(long)]
        config: PathBuf,
        /// Zone to which the token is bound.
        #[arg(long)]
        zone: String,
        /// Kind of the participant.
        #[arg(long, value_enum)]
        kind: KindArg,
        /// Validity, e.g. 15m, 24h, 7d.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
}

#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    Client,
    Bouncer,
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let cli = Cli::parse();
    let filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr);
    if cli.log_json {
        builder.json().init();
    } else {
        builder.init();
    }
    match cli.command {
        Command::Run { config } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            swarmblock_master::run::run(cfg, shutdown_signal())
                .await
                .context("master failed")?;
        }
        Command::Init {
            config,
            force_cleanup,
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let report = init_with(&cfg, force_cleanup)
                .await
                .context("initialization failed")?;
            eprintln!("initialized master '{}'", report.master_id);
            eprintln!("zone '{DEFAULT_ZONE}' created");
            eprintln!(
                "ca fingerprint: {}",
                swarmblock_master::util::hex(&report.ca_fingerprint)
            );
            eprintln!("master key id: {}", report.master_key_id);
        }
        Command::Token {
            command:
                TokenCommand::Create {
                    config,
                    zone,
                    kind,
                    ttl,
                },
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let kind = match kind {
                KindArg::Client => ClientKind::Client,
                KindArg::Bouncer => ClientKind::Bouncer,
            };
            let token = create_enrollment_token(&cfg, &zone, kind, ttl)
                .await
                .context("token creation failed")?;
            eprintln!("token is valid once; transfer it to the host out-of-band");
            println!("{token}");
        }
        Command::ApiToken {
            command:
                ApiTokenCommand::Create {
                    config,
                    name,
                    role,
                    scope,
                    ttl,
                },
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let token = swarmblock_master::api::tokens::create_api_token_cli(
                &cfg, &name, role, &scope, ttl,
            )
            .await
            .context("api token creation failed")?;
            println!("{token}");
        }
        Command::User { command } => run_user(command).await?,
        Command::Scenario { command } => run_scenario(command).await?,
        Command::Peer {
            command: PeerCommand::Export { config },
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let offer = swarmblock_master::peer::export_peer_offer(&cfg)
                .await
                .context("peer export failed")?;
            eprintln!(
                "peer offer of master '{}' (public, not secret)",
                offer.master_id
            );
            eprintln!(
                "verify these fingerprints with the operator of the other master out-of-band:"
            );
            eprintln!("  ca fingerprint: {}", offer.ca_fingerprint);
            eprintln!("  master key id:  {}", offer.key_id);
            if let Some(fp) = &offer.cert_fingerprint {
                eprintln!("  cert fingerprint (informational): {fp}");
            }
            println!("{}", offer.encode().context("encoding failed")?);
        }
        Command::CaExport { config } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let pem = swarmblock_master::init::export_ca_pem(&cfg)
                .await
                .context("ca export failed")?;
            print!("{pem}");
        }
    }
    Ok(())
}

async fn run_scenario(command: ScenarioCommand) -> anyhow::Result<()> {
    use swarmblock_master::scenario_pkg;
    match command {
        ScenarioCommand::Sign {
            config,
            input,
            output,
            version,
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let pkg = scenario_pkg::sign_cli(&cfg, &input, &output, version)
                .await
                .context("signing the scenario package failed")?;
            eprintln!(
                "signed {} scenarios, version {}, written to {}",
                pkg.scenario_names.len(),
                pkg.version,
                output.display()
            );
        }
        ScenarioCommand::Verify { config, input } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let set = scenario_pkg::verify_cli(&cfg, &input)
                .await
                .context("verification failed")?;
            eprintln!(
                "package ok: version {}, issued_at {}, {} scenarios",
                set.version,
                set.issued_at,
                set.scenarios.len()
            );
        }
    }
    Ok(())
}

async fn run_user(command: UserCommand) -> anyhow::Result<()> {
    use swarmblock_master::users;
    match command {
        UserCommand::Create {
            config,
            name,
            role,
            scope,
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            users::validate_user_name(&name).context("invalid user name")?;
            let password = read_password()?;
            let e = users::create_user_cli(&cfg, &name, &password, role, &scope)
                .await
                .context("user creation failed")?;
            print_totp(&name, &e);
        }
        UserCommand::ResetTotp { config, name } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            let e = users::reset_totp_cli(&cfg, &name)
                .await
                .context("totp reset failed")?;
            eprintln!("all sessions of '{name}' were ended");
            print_totp(&name, &e);
        }
        UserCommand::Disable {
            config,
            name,
            force,
        } => {
            let cfg = MasterConfig::load(&config).context("loading configuration")?;
            if force {
                eprintln!(
                    "warning: --force given; if '{name}' is the last active admin with master \
                     scope, nobody can sign in to the panel afterwards"
                );
            }
            users::disable_user_cli(&cfg, &name, force)
                .await
                .context("disabling the user failed")?;
            eprintln!("user '{name}' disabled; its sessions were ended");
        }
    }
    Ok(())
}

fn print_totp(name: &str, e: &swarmblock_master::users::TotpEnrollment) {
    eprintln!("totp for '{name}' is shown only once; add it to an authenticator app now");
    println!("otpauth_uri: {}", e.uri);
    println!("totp_secret: {}", e.secret_base32);
}

/// Reads a password: at the terminal without echo (twice), otherwise one line from stdin.
fn read_password() -> anyhow::Result<zeroize::Zeroizing<String>> {
    use std::io::{BufRead, Write};
    use zeroize::Zeroizing;

    fn line() -> anyhow::Result<Zeroizing<String>> {
        let mut buf = Zeroizing::new(String::new());
        std::io::stdin()
            .lock()
            .read_line(&mut buf)
            .context("cannot read password")?;
        while buf.ends_with('\n') || buf.ends_with('\r') {
            buf.pop();
        }
        Ok(buf)
    }

    let stdin = rustix::stdio::stdin();
    if !rustix::termios::isatty(stdin) {
        return line();
    }
    let original = rustix::termios::tcgetattr(stdin).context("cannot read terminal settings")?;
    let mut silent = original.clone();
    silent.local_modes.remove(rustix::termios::LocalModes::ECHO);
    rustix::termios::tcsetattr(stdin, rustix::termios::OptionalActions::Flush, &silent)
        .context("cannot disable terminal echo")?;
    let result = (|| {
        eprint!("Password: ");
        let _ = std::io::stderr().flush();
        let first = line();
        eprintln!();
        let first = first?;
        eprint!("Repeat password: ");
        let _ = std::io::stderr().flush();
        let second = line();
        eprintln!();
        if *first != *second? {
            anyhow::bail!("passwords do not match");
        }
        Ok(first)
    })();
    let _ = rustix::termios::tcsetattr(stdin, rustix::termios::OptionalActions::Flush, &original);
    result
}

/// Waits for SIGINT or SIGTERM.
async fn shutdown_signal() {
    use tokio::signal::unix::{signal, SignalKind};
    match signal(SignalKind::terminate()) {
        Ok(mut term) => {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
        }
        Err(e) => {
            tracing::warn!(error = %e, "cannot install SIGTERM handler; waiting for SIGINT only");
            let _ = tokio::signal::ctrl_c().await;
        }
    }
}
