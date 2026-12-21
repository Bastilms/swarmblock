//! swarmblock-master: Kommandozeile (init, token create, run).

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
    /// Logausgabe als JSON (eine Zeile je Ereignis).
    #[arg(long, global = true)]
    log_json: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Initialisiert Datenverzeichnis, Datenbank, CA und Schluessel (einmalig).
    Init {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Entfernt Datenbank und Keystore-Eintraege eines abgebrochenen `init`
        /// (nur wenn `data_dir/.init-incomplete` existiert) und beginnt neu.
        #[arg(long)]
        force_cleanup: bool,
    },
    /// Startet den Master (Listener, Hintergrundjobs) bis SIGTERM/SIGINT.
    Run {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
    },
    /// Verwaltung von Enrollment-Tokens.
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    /// Verwaltung von API-Tokens der Admin-API (lokal, direkt auf der Datenbank).
    ApiToken {
        #[command(subcommand)]
        command: ApiTokenCommand,
    },
    /// Verwaltung lokaler Panel-Benutzer (Passwort + TOTP; lokal, direkt auf der Datenbank).
    User {
        #[command(subcommand)]
        command: UserCommand,
    },
    /// Peering: Peer-Angebot dieses Masters (oeffentlich, nicht geheim).
    Peer {
        #[command(subcommand)]
        command: PeerCommand,
    },
    /// Signierte Szenario-Pakete fuer Clients erzeugen und pruefen.
    Scenario {
        #[command(subcommand)]
        command: ScenarioCommand,
    },
    /// Gibt das CA-Zertifikat des Masters als PEM auf stdout aus (zum Pinnen in `swarmblockctl`).
    CaExport {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ScenarioCommand {
    /// Validiert ein Szenario-TOML (nur `[[scenario]]`-Tabellen, ohne `version`/`issued_at`)
    /// mit den Regeln des Clients, signiert es mit dem Master-Schluessel und schreibt das
    /// Paket atomar.
    Sign {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Szenario-TOML (Quelle).
        #[arg(long)]
        input: PathBuf,
        /// Zieldatei des signierten Pakets (`scenario_package` der Clients).
        #[arg(long)]
        output: PathBuf,
        /// Paketversion (Standard: aktuelle Unix-Zeit in Sekunden). Clients lehnen
        /// Versionen unter der zuletzt akzeptierten ab.
        #[arg(long)]
        version: Option<u64>,
    },
    /// Prueft ein Paket wie der Client gegen den Master-Schluessel.
    Verify {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Signiertes Paket.
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Subcommand)]
enum UserCommand {
    /// Legt einen Benutzer an. Das Passwort wird von der Eingabe (TTY, ohne Echo, zweimal)
    /// oder, wenn stdin kein Terminal ist, als eine Zeile von stdin gelesen. Das
    /// TOTP-Geheimnis wird einmalig als `otpauth://`-URI und Base32 ausgegeben.
    Create {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Benutzername, `[a-z0-9._-]{1,64}`.
        #[arg(long)]
        name: String,
        /// Rolle: viewer, operator oder admin.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiRole>().map_err(|e| e.to_string()))]
        role: ApiRole,
        /// Geltungsbereich: `master` oder `zone:<id>`.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiScope>().map_err(|e| e.to_string()))]
        scope: ApiScope,
    },
    /// Erzeugt ein neues TOTP-Geheimnis (beendet alle Sessions des Benutzers) und gibt es
    /// einmalig aus.
    ResetTotp {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Benutzername.
        #[arg(long)]
        name: String,
    },
    /// Sperrt einen Benutzer (beendet alle Sessions). Der letzte aktive Admin mit
    /// Scope `master` wird nur mit `--force` gesperrt.
    Disable {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Benutzername.
        #[arg(long)]
        name: String,
        /// Auch den letzten aktiven `admin@master` sperren (Notfall).
        #[arg(long)]
        force: bool,
    },
}

#[derive(Subcommand)]
enum PeerCommand {
    /// Gibt das Peer-Angebot (JSON, base64) auf stdout aus; die Fingerprints zum
    /// Out-of-band-Abgleich stehen auf stderr. Der andere Master importiert es
    /// mit `swarmblockctl peer add <datei>`.
    Export {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
    },
}

#[derive(Subcommand)]
enum ApiTokenCommand {
    /// Erzeugt ein API-Token und gibt es (nur) auf stdout aus.
    Create {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Name des Tokens (Audit-Akteur), `[a-z0-9][a-z0-9._-]{0,63}`.
        #[arg(long)]
        name: String,
        /// Rolle: viewer, operator oder admin.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiRole>().map_err(|e| e.to_string()))]
        role: ApiRole,
        /// Geltungsbereich: `master` oder `zone:<id>`.
        #[arg(long, value_parser = |s: &str| s.parse::<ApiScope>().map_err(|e| e.to_string()))]
        scope: ApiScope,
        /// Gueltigkeit, z. B. 24h, 30d (hoechstens 365d).
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
}

#[derive(Subcommand)]
enum TokenCommand {
    /// Erzeugt ein Token und gibt es auf stdout aus.
    Create {
        /// Pfad der TOML-Konfiguration.
        #[arg(long)]
        config: PathBuf,
        /// Zone, an die das Token gebunden wird.
        #[arg(long)]
        zone: String,
        /// Art des Teilnehmers.
        #[arg(long, value_enum)]
        kind: KindArg,
        /// Gueltigkeit, z. B. 15m, 24h, 7d.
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

/// Liest ein Passwort: am Terminal ohne Echo (zweimal), sonst eine Zeile von stdin.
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

/// Wartet auf SIGINT oder SIGTERM.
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
