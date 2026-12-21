//! Kommandozeilen-Argumente.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Parst eine Dauer wie `90s`, `15m`, `12h`, `7d`.
pub fn parse_duration(text: &str) -> Result<Duration, String> {
    let text = text.trim();
    let split = text
        .find(|c: char| !c.is_ascii_digit())
        .ok_or_else(|| format!("duration '{text}' needs a unit (s, m, h, d)"))?;
    let (num, unit) = text.split_at(split);
    let n: u64 = num
        .parse()
        .map_err(|_| format!("invalid duration '{text}'"))?;
    let factor: u64 = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3_600,
        "d" => 86_400,
        _ => {
            return Err(format!(
                "unknown duration unit in '{text}' (use s, m, h, d)"
            ))
        }
    };
    n.checked_mul(factor)
        .map(Duration::from_secs)
        .ok_or_else(|| format!("duration '{text}' too large"))
}

/// `swarmblockctl`.
#[derive(Debug, Parser)]
#[command(
    name = "swarmblockctl",
    version,
    about = "swarmblock admin CLI (REST admin API)"
)]
pub struct Cli {
    /// URL der Admin-API (https://host:port); sonst `url` aus der Konfigurationsdatei.
    #[arg(long, global = true)]
    pub url: Option<String>,
    /// CA-Zertifikat (PEM oder DER) des Masters, gegen das gepinnt wird.
    #[arg(long, global = true)]
    pub ca: Option<PathBuf>,
    /// Datei mit dem API-Token (nicht lesbar fuer Gruppe/Andere). Nicht global: nach
    /// dem Unterbefehl `community join` bezeichnet `--token-file` die Datei mit dem
    /// Access-Token; das API-Token steht dann vor dem Unterbefehl.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Liest das API-Token von stdin (eine Zeile).
    #[arg(long, global = true)]
    pub token_stdin: bool,
    /// Konfigurationsdatei (Standard: ~/.config/swarmblock/ctl.toml).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Ausgabe als JSON statt als Tabelle.
    #[arg(long, global = true)]
    pub json: bool,
    /// Befehl.
    #[command(subcommand)]
    pub command: Command,
}

/// Ein- oder ausschalten.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    /// Einschalten.
    On,
    /// Ausschalten.
    Off,
}

/// Art eines Teilnehmers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    /// Client-Daemon.
    Client,
    /// Remote-Bouncer.
    Bouncer,
}

/// Rolle eines API-Tokens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    /// Nur lesen.
    Viewer,
    /// Operator.
    Operator,
    /// Administrator.
    Admin,
}

/// Parameter eines Dry-Run-Schalters.
#[derive(Debug, Args)]
pub struct DryRunArgs {
    /// `on` oder `off`.
    #[arg(value_enum)]
    pub state: OnOff,
    /// Ablauf beim Einschalten als Dauer ab jetzt (z. B. 2h).
    #[arg(long, value_parser = parse_duration)]
    pub until: Option<Duration>,
}

/// Befehle.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Zonen.
    Zone {
        /// Unterbefehl.
        #[command(subcommand)]
        command: ZoneCmd,
    },
    /// Clients und Bouncer.
    Client {
        /// Unterbefehl.
        #[command(subcommand)]
        command: ClientCmd,
    },
    /// Enrollment-Tokens.
    Token {
        /// Unterbefehl.
        #[command(subcommand)]
        command: TokenCmd,
    },
    /// Decisions.
    Decision {
        /// Unterbefehl.
        #[command(subcommand)]
        command: DecisionCmd,
    },
    /// Master-Einstellungen.
    Master {
        /// Unterbefehl.
        #[command(subcommand)]
        command: MasterCmd,
    },
    /// Allowlists (ohne `--zone`: global).
    Allowlist {
        /// Unterbefehl.
        #[command(subcommand)]
        command: AllowlistCmd,
    },
    /// Statistik einer Zone.
    Stats {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Zeitraum der Signalzaehler.
        #[arg(long, value_parser = parse_duration)]
        since: Option<Duration>,
    },
    /// Audit-Log (admin).
    Audit {
        /// Anzahl Eintraege.
        #[arg(long)]
        limit: Option<u32>,
        /// Nur Eintraege mit kleinerer ID.
        #[arg(long)]
        before_id: Option<i64>,
    },
    /// API-Tokens (admin@master).
    ApiToken {
        /// Unterbefehl.
        #[command(subcommand)]
        command: ApiTokenCmd,
    },
    /// Panel-Benutzer (admin@master).
    User {
        /// Unterbefehl.
        #[command(subcommand)]
        command: UserCmd,
    },
    /// Peers (Master-zu-Master); Import und Aenderungen nur admin@master.
    Peer {
        /// Unterbefehl.
        #[command(subcommand)]
        command: PeerCmd,
    },
    /// Community-Master: Status der Kandidaten, Canary-Decisions und Disputes;
    /// kleiner Master: Beitritt zu einem Access-Master.
    Community {
        /// Unterbefehl.
        #[command(subcommand)]
        command: CommunityCmd,
    },
    /// Access-Master: Accounts, Tokens, Schluessel (Schreiben nur admin@master).
    Access {
        /// Unterbefehl.
        #[command(subcommand)]
        command: AccessCmd,
    },
}

/// Rolle eines Peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PeerRoleArg {
    /// Gleichberechtigter Peer.
    #[value(name = "peer")]
    Peer,
    /// Community-Master oberhalb.
    #[value(name = "upstream_community")]
    UpstreamCommunity,
    /// Sub-Master unterhalb.
    #[value(name = "downstream_submaster")]
    DownstreamSubmaster,
}

impl PeerRoleArg {
    /// Textform der API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::UpstreamCommunity => "upstream_community",
            Self::DownstreamSubmaster => "downstream_submaster",
        }
    }
}

/// Vertrauensstufe eines Peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TrustLevelArg {
    /// Nicht vertraut.
    Untrusted,
    /// Beobachter.
    Observer,
    /// Vertraut.
    Trusted,
    /// Kern.
    Core,
}

impl TrustLevelArg {
    /// Textform der API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Untrusted => "untrusted",
            Self::Observer => "observer",
            Self::Trusted => "trusted",
            Self::Core => "core",
        }
    }
}

/// Empfangsmodus eines Peers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReceiveModeArg {
    /// Anwenden.
    Apply,
    /// Nur speichern/anzeigen.
    Observe,
    /// Nicht abonniert.
    None,
}

impl ReceiveModeArg {
    /// Textform der API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Observe => "observe",
            Self::None => "none",
        }
    }
}

/// Einstellungen eines Peers (Import und Aenderung); nicht angegebene bleiben
/// unveraendert bzw. restriktiv (Import: `peer`, `untrusted`, kein Senden, Empfang `none`).
#[derive(Debug, Args)]
pub struct PeerOpts {
    /// Rolle.
    #[arg(long, value_enum)]
    pub role: Option<PeerRoleArg>,
    /// Vertrauensstufe.
    #[arg(long, value_enum)]
    pub trust_level: Option<TrustLevelArg>,
    /// Trust-Wert.
    #[arg(long)]
    pub trust_score: Option<f64>,
    /// Senden an den Peer (`true`/`false`).
    #[arg(long)]
    pub send_enabled: Option<bool>,
    /// Empfangsmodus.
    #[arg(long, value_enum)]
    pub receive_mode: Option<ReceiveModeArg>,
    /// Betreiber-ID (leer loescht sie beim Update).
    #[arg(long)]
    pub operator_id: Option<String>,
    /// Freiwillige Canary-Teilmenge (nur `downstream_submaster`; `true`/`false`):
    /// erhaelt neue Community-Decisions zuerst mit `action = observe`.
    #[arg(long)]
    pub canary: Option<bool>,
    /// Annahme-Policy (JSON-Datei, Objekt).
    #[arg(long)]
    pub accept_policy: Option<PathBuf>,
    /// Weiterleitungs-Policy (JSON-Datei, Objekt).
    #[arg(long)]
    pub forward_policy: Option<PathBuf>,
    /// Rate-Limits (JSON-Datei, Objekt).
    #[arg(long)]
    pub rate_limits: Option<PathBuf>,
}

/// Peer-Befehle.
#[derive(Debug, Subcommand)]
pub enum PeerCmd {
    /// Listet die Peers.
    List,
    /// Importiert ein Peer-Angebot (`swarmblock-master peer export` des anderen
    /// Masters). Gleicht die angezeigten Fingerprints out-of-band mit dem
    /// Betreiber des Peers ab.
    Add {
        /// Datei mit dem Peer-Angebot (`-` = stdin).
        file: PathBuf,
        /// Einstellungen.
        #[command(flatten)]
        opts: PeerOpts,
        /// Peer nicht aktivieren.
        #[arg(long)]
        disabled: bool,
    },
    /// Zeigt einen Peer.
    Show {
        /// Peer-ID.
        id: String,
    },
    /// Aendert Einstellungen eines Peers.
    Update {
        /// Peer-ID.
        id: String,
        /// Neuer Endpoint `host:port`.
        #[arg(long)]
        endpoint: Option<String>,
        /// Neuer TLS-Servername.
        #[arg(long)]
        tls_server_name: Option<String>,
        /// Einstellungen.
        #[command(flatten)]
        opts: PeerOpts,
    },
    /// Entfernt einen Peer (der Schluessel kommt auf die Sperrliste).
    Remove {
        /// Peer-ID.
        id: String,
        /// Schluessel nicht sperren (vorlaeufige Trennung; danach ist ein erneuter Import
        /// desselben Peers moeglich).
        #[arg(long)]
        keep_key: bool,
    },
    /// Deaktiviert einen Peer und trennt laufende Streams.
    Disable {
        /// Peer-ID.
        id: String,
    },
    /// Not-Aus: zieht alle von diesem Peer uebernommenen Decisions zurueck.
    Withdraw {
        /// Peer-ID.
        id: String,
    },
    /// Aktiviert einen Peer.
    Enable {
        /// Peer-ID.
        id: String,
    },
    /// Sendet einen Einspruch (`dispute`) gegen eine Community-Decision an einen
    /// `upstream_community`-Peer (admin@master).
    Dispute {
        /// Peer-ID des Community-Masters.
        id: String,
        /// Betroffene IP oder CIDR (im Ziel der Community-Decision).
        target: String,
        /// `decision_id` der Community-Decision (32 Hex-Zeichen).
        decision_id: String,
        /// Grund (hoechstens 256 Zeichen).
        #[arg(long)]
        reason: Option<String>,
    },
}

/// Community-Befehle.
#[derive(Debug, Subcommand)]
pub enum CommunityCmd {
    /// Zeigt offene Kandidaten, Canary-/verteilte Decisions und Disputes.
    Status,
    /// Tritt einem Access-Master bei (kleiner Master, admin@master). Das Token wird nie
    /// als Argument uebergeben: Datei (nicht lesbar fuer Gruppe/Andere) oder `-` (stdin).
    Join {
        /// Datei mit dem Access-Token oder `-` fuer stdin.
        #[arg(long = "token-file", value_name = "PFAD|-")]
        join_token_file: PathBuf,
        /// Decisions an den Access-Master senden (Standard: nein).
        #[arg(long)]
        send: bool,
        /// Empfangsmodus fuer Community-Vorschlaege (Standard: none).
        #[arg(long, value_enum)]
        receive: Option<ReceiveModeArg>,
        /// JSON-Datei mit der Annahme-Policy der durchgereichten Vorschlaege.
        #[arg(long)]
        accept_policy: Option<PathBuf>,
    },
    /// Verlaesst den Access-Master (Verbindung und Zugangsdaten loeschen).
    Leave,
}

/// Access-Master-Befehle (Rolle `access`).
#[derive(Debug, Subcommand)]
pub enum AccessCmd {
    /// Listet die Accounts (Identitaet maskiert).
    List,
    /// Legt einen Account an (admin@master).
    Create {
        /// Optional: Datei mit der E-Mail-Adresse oder `-` fuer stdin (wird nur als Hash
        /// gespeichert). Die Adresse steht nie als Argument.
        #[arg(long)]
        identity_file: Option<PathBuf>,
        /// Neuanlage trotz Sperreintrag freigeben.
        #[arg(long)]
        approve_banned: bool,
    },
    /// Zeigt einen Account mit Schluesseln und Zaehlern.
    Show {
        /// Account-ID.
        id: String,
    },
    /// Zeigt die Zaehler eines Accounts.
    Stats {
        /// Account-ID.
        id: String,
    },
    /// Sperrt einen Account (admin@master).
    Suspend {
        /// Account-ID.
        id: String,
    },
    /// Gibt einen gesperrten Account wieder frei (admin@master).
    Resume {
        /// Account-ID.
        id: String,
    },
    /// Entfernt einen Account (admin@master); Zertifikate und Schluessel kommen auf die
    /// Sperrliste.
    Remove {
        /// Account-ID.
        id: String,
        /// Zusaetzlich Sperreintrag aus dem Identitaets-Hash anlegen.
        #[arg(long)]
        ban: bool,
        /// Mit `--ban`: Datei mit der E-Mail-Adresse (`-` = stdin), aus der der Sperrhash
        /// berechnet wird; noetig bei Altaccounts ohne Identitaets-Hash. Die Adresse steht nie
        /// als Argument.
        #[arg(long, requires = "ban")]
        identity_file: Option<PathBuf>,
    },
    /// Traegt die Identitaet eines Altaccounts nach (admin@master). Die Adresse kommt aus
    /// einer Datei oder von stdin (`-`), nie aus einem Argument.
    SetIdentity {
        /// Account-ID.
        id: String,
        /// Datei mit der E-Mail-Adresse oder `-` fuer stdin.
        identity_file: PathBuf,
    },
    /// Hebt den Sperreintrag einer Adresse samt ihrer OIDC-Zuordnungen auf (admin@master).
    /// Die Adresse kommt aus einer Datei oder von stdin (`-`), nie aus einem Argument.
    Unban {
        /// Datei mit der E-Mail-Adresse oder `-` fuer stdin.
        identity_file: PathBuf,
    },
    /// Widerruft einen Schluessel eines Accounts (admin@master).
    RevokeKey {
        /// Account-ID.
        id: String,
        /// Key-ID (64 Hex-Zeichen).
        key_id: String,
    },
    /// Enrollment-Tokens eines Accounts.
    Token {
        /// Unterbefehl.
        #[command(subcommand)]
        command: AccessTokenCmd,
    },
}

/// Token-Befehle eines Accounts.
#[derive(Debug, Subcommand)]
pub enum AccessTokenCmd {
    /// Stellt ein Token aus (admin@master); einmalig, kurzlebig.
    Create {
        /// Account-ID.
        id: String,
    },
    /// Invalidiert alle offenen Tokens des Accounts (admin@master).
    Invalidate {
        /// Account-ID.
        id: String,
    },
}

/// Zonen-Befehle.
#[derive(Debug, Subcommand)]
pub enum ZoneCmd {
    /// Listet die Zonen.
    List,
    /// Legt eine Zone an (admin@master).
    Create {
        /// Zone-ID.
        zone: String,
        /// Policy-Datei (JSON); sonst Standard-Policy.
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Policy lesen oder setzen.
    Policy {
        /// Unterbefehl.
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Zonen-Dry-Run.
    DryRun {
        /// Zone.
        zone: String,
        /// Zustand.
        #[command(flatten)]
        args: DryRunArgs,
    },
}

/// Policy-Befehle.
#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Gibt die Policy als JSON aus.
    Get {
        /// Zone.
        zone: String,
    },
    /// Setzt die Policy aus einer JSON-Datei.
    Set {
        /// Zone.
        zone: String,
        /// Policy-Datei (JSON).
        file: PathBuf,
    },
}

/// Client-Befehle.
#[derive(Debug, Subcommand)]
pub enum ClientCmd {
    /// Listet Clients einer Zone.
    List {
        /// Zone.
        #[arg(long)]
        zone: String,
    },
    /// Gibt einen wartenden Client frei.
    Approve {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client-ID.
        id: String,
    },
    /// Sperrt einen Client.
    Suspend {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client-ID.
        id: String,
    },
    /// Entfernt einen Client.
    Remove {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client-ID.
        id: String,
    },
    /// Client-Dry-Run.
    DryRun {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client-ID.
        id: String,
        /// Zustand.
        #[command(flatten)]
        args: DryRunArgs,
    },
}

/// Enrollment-Token-Befehle.
#[derive(Debug, Subcommand)]
pub enum TokenCmd {
    /// Erzeugt ein Enrollment-Token (Ausgabe: nur das Token auf stdout).
    Create {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Art.
        #[arg(long, value_enum)]
        kind: KindArg,
        /// Gueltigkeit.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
}

/// Decision-Befehle.
#[derive(Debug, Subcommand)]
pub enum DecisionCmd {
    /// Listet aktive Decisions.
    List {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Filter: block, allow, observe.
        #[arg(long)]
        action: Option<String>,
        /// Filter: local, peer, community, manual.
        #[arg(long)]
        source: Option<String>,
        /// Filter: Adresse oder CIDR.
        #[arg(long)]
        target: Option<String>,
        /// Seitengroesse.
        #[arg(long)]
        limit: Option<usize>,
        /// Cursor (Version).
        #[arg(long)]
        after_version: Option<u64>,
    },
    /// Manueller Block.
    Block {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Adresse oder CIDR.
        target: String,
        /// Gueltigkeit.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
        /// Begruendung (Pflicht bei breiten Blocks).
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Manueller Allow.
    Allow {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Adresse oder CIDR.
        target: String,
        /// Gueltigkeit.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
        /// Begruendung.
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Entfernt eine Decision.
    Remove {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Decision-ID (hex).
        id: String,
    },
}

/// Master-Befehle.
#[derive(Debug, Subcommand)]
pub enum MasterCmd {
    /// Master-Dry-Run (admin@master).
    DryRun {
        /// Zustand.
        #[command(flatten)]
        args: DryRunArgs,
    },
}

/// Allowlist-Befehle.
#[derive(Debug, Subcommand)]
pub enum AllowlistCmd {
    /// Zeigt die Liste.
    Get {
        /// Zone (ohne Angabe: global).
        #[arg(long)]
        zone: Option<String>,
    },
    /// Ersetzt die Liste durch die Eintraege der Datei (eine Adresse/CIDR je Zeile; `-` = stdin).
    Set {
        /// Zone (ohne Angabe: global).
        #[arg(long)]
        zone: Option<String>,
        /// Datei mit Eintraegen.
        file: PathBuf,
    },
}

/// API-Token-Befehle.
#[derive(Debug, Subcommand)]
pub enum ApiTokenCmd {
    /// Listet API-Tokens.
    List,
    /// Erzeugt ein API-Token (Ausgabe: nur das Token auf stdout).
    Create {
        /// Name (Audit-Akteur).
        #[arg(long)]
        name: String,
        /// Rolle.
        #[arg(long, value_enum)]
        role: RoleArg,
        /// `master` oder `zone:<id>`.
        #[arg(long)]
        scope: String,
        /// Gueltigkeit.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
    /// Widerruft ein API-Token.
    Revoke {
        /// Token-ID.
        token_id: String,
    },
}

/// Benutzer-Befehle.
#[derive(Debug, Subcommand)]
pub enum UserCmd {
    /// Listet Panel-Benutzer.
    List,
    /// Legt einen Benutzer an. Das Passwort steht nie in den Argumenten: Datei oder `-` (stdin).
    /// Das TOTP-Geheimnis wird einmalig ausgegeben.
    Create {
        /// Benutzername, `[a-z0-9._-]{1,64}`.
        #[arg(long)]
        name: String,
        /// Rolle.
        #[arg(long, value_enum)]
        role: RoleArg,
        /// `master` oder `zone:<id>`.
        #[arg(long)]
        scope: String,
        /// Datei mit dem Passwort (eine Zeile, mindestens 12 Zeichen); `-` liest von stdin.
        #[arg(long)]
        password_file: PathBuf,
    },
    /// Loescht einen Benutzer samt Sessions.
    Delete {
        /// Benutzername.
        name: String,
    },
    /// Sperrt einen Benutzer (beendet seine Sessions).
    Disable {
        /// Benutzername.
        name: String,
    },
    /// Entsperrt einen Benutzer.
    Enable {
        /// Benutzername.
        name: String,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(args: &[&str]) -> Result<Cli, clap::Error> {
        Cli::try_parse_from(std::iter::once("swarmblockctl").chain(args.iter().copied()))
    }

    #[test]
    fn durations() {
        assert_eq!(parse_duration("90s").unwrap(), Duration::from_secs(90));
        assert_eq!(parse_duration("2h").unwrap(), Duration::from_secs(7200));
        assert!(parse_duration("5").is_err());
        assert!(parse_duration("5w").is_err());
    }

    #[test]
    fn parses_representative_commands() {
        let c = parse(&["--json", "--url", "https://h:8443", "zone", "list"]).unwrap();
        assert!(c.json);
        assert!(matches!(
            c.command,
            Command::Zone {
                command: ZoneCmd::List
            }
        ));
        let c = parse(&["zone", "dry-run", "z", "on", "--until", "2h"]).unwrap();
        match c.command {
            Command::Zone {
                command: ZoneCmd::DryRun { zone, args },
            } => {
                assert_eq!(zone, "z");
                assert_eq!(args.state, OnOff::On);
                assert_eq!(args.until, Some(Duration::from_secs(7200)));
            }
            _ => panic!(),
        }
        let c = parse(&[
            "decision", "block", "--zone", "z", "1.2.3.4", "--ttl", "1h", "--reason", "x",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            Command::Decision {
                command: DecisionCmd::Block { .. }
            }
        ));
        let c = parse(&[
            "token", "create", "--zone", "z", "--kind", "bouncer", "--ttl", "15m",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            Command::Token {
                command: TokenCmd::Create {
                    kind: KindArg::Bouncer,
                    ..
                }
            }
        ));
        let c = parse(&[
            "api-token",
            "create",
            "--name",
            "ci",
            "--role",
            "viewer",
            "--scope",
            "master",
            "--ttl",
            "7d",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            Command::ApiToken {
                command: ApiTokenCmd::Create {
                    role: RoleArg::Viewer,
                    ..
                }
            }
        ));
        assert!(parse(&["allowlist", "set", "--zone", "z", "f.txt"]).is_ok());
        assert!(parse(&["master", "dry-run", "off"]).is_ok());
        assert!(parse(&["stats", "--zone", "z"]).is_ok());
        assert!(parse(&["audit", "--limit", "5"]).is_ok());
        assert!(parse(&[
            "user",
            "create",
            "--name",
            "a",
            "--role",
            "admin",
            "--scope",
            "master",
            "--password-file",
            "-"
        ])
        .is_ok());
        assert!(
            parse(&["user", "create", "--name", "a", "--role", "admin", "--scope", "master"])
                .is_err()
        );
        assert!(parse(&[
            "user",
            "create",
            "--name",
            "a",
            "--role",
            "admin",
            "--scope",
            "master",
            "--password",
            "x"
        ])
        .is_err());
        for ok in [
            &["user", "list"][..],
            &["user", "delete", "a"],
            &["user", "disable", "a"],
            &["user", "enable", "a"],
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
    }

    #[test]
    fn parses_peer_commands() {
        let c = parse(&[
            "peer",
            "add",
            "offer.txt",
            "--role",
            "upstream_community",
            "--trust-level",
            "trusted",
            "--send-enabled",
            "true",
            "--receive-mode",
            "observe",
            "--operator-id",
            "op1",
            "--disabled",
        ])
        .unwrap();
        match c.command {
            Command::Peer {
                command:
                    PeerCmd::Add {
                        file,
                        opts,
                        disabled,
                    },
            } => {
                assert_eq!(file, PathBuf::from("offer.txt"));
                assert_eq!(opts.role, Some(PeerRoleArg::UpstreamCommunity));
                assert_eq!(opts.trust_level, Some(TrustLevelArg::Trusted));
                assert_eq!(opts.send_enabled, Some(true));
                assert_eq!(opts.receive_mode, Some(ReceiveModeArg::Observe));
                assert_eq!(opts.operator_id.as_deref(), Some("op1"));
                assert!(disabled);
            }
            _ => panic!(),
        }
        for ok in [
            &["peer", "list"][..],
            &["peer", "show", "m2"],
            &["peer", "remove", "m2"],
            &["peer", "remove", "m2", "--keep-key"],
            &["peer", "disable", "m2"],
            &["peer", "enable", "m2"],
            &["peer", "withdraw", "m2"],
            &[
                "peer",
                "dispute",
                "c1",
                "203.0.113.5",
                "0123456789abcdef0123456789abcdef",
            ],
            &["peer", "update", "m2", "--canary", "true"],
            &["community", "status"],
            &[
                "peer",
                "update",
                "m2",
                "--receive-mode",
                "none",
                "--trust-score",
                "0.5",
            ],
            &["peer", "update", "m2", "--endpoint", "h:7445"],
            &["peer", "add", "-"],
        ] {
            assert!(parse(ok).is_ok(), "{ok:?}");
        }
        assert!(parse(&["peer", "add"]).is_err());
        assert!(parse(&["peer", "show"]).is_err());
        assert!(parse(&["peer", "add", "f", "--role", "boss"]).is_err());
        assert!(parse(&["peer", "add", "f", "--receive-mode", "maybe"]).is_err());
        assert!(parse(&["peer", "update", "m2", "--send-enabled", "x"]).is_err());
    }

    #[test]
    fn rejects_bad_arguments_and_token_as_argument() {
        assert!(parse(&["zone", "dry-run", "z", "maybe"]).is_err());
        assert!(parse(&["decision", "block", "--zone", "z", "1.2.3.4"]).is_err());
        assert!(parse(&["token", "create", "--zone", "z", "--kind", "x", "--ttl", "1h"]).is_err());
        assert!(parse(&["--token", "swbt1.x.y", "zone", "list"]).is_err());
        assert!(parse(&[]).is_err());
    }

    #[test]
    fn access_create_takes_the_identity_only_from_a_file_or_stdin() {
        let c = parse(&["access", "create", "--identity-file", "-"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Access {
                command: AccessCmd::Create {
                    identity_file: Some(_),
                    ..
                }
            }
        ));
        // Ohne Identitaet bleibt der Account anlegbar.
        let c = parse(&["access", "create"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Access {
                command: AccessCmd::Create {
                    identity_file: None,
                    ..
                }
            }
        ));
        // Keine Adresse als Argument-Flag mehr.
        assert!(parse(&["access", "create", "--login-identity", "x@y.example"]).is_err());
    }

    #[test]
    fn the_identity_of_a_ban_or_a_legacy_account_comes_only_from_a_file() {
        let c = Cli::try_parse_from([
            "swarmblockctl",
            "access",
            "remove",
            "a-1",
            "--ban",
            "--identity-file",
            "-",
        ])
        .unwrap();
        assert!(matches!(
            c.command,
            Command::Access {
                command: AccessCmd::Remove {
                    ban: true,
                    identity_file: Some(_),
                    ..
                }
            }
        ));
        // Ohne --ban ist die Datei sinnlos.
        assert!(Cli::try_parse_from([
            "swarmblockctl",
            "access",
            "remove",
            "a-1",
            "--identity-file",
            "-",
        ])
        .is_err());
        let c =
            Cli::try_parse_from(["swarmblockctl", "access", "set-identity", "a-1", "-"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Access {
                command: AccessCmd::SetIdentity { .. }
            }
        ));
        // Keine Adresse als Argument-Flag.
        assert!(Cli::try_parse_from([
            "swarmblockctl",
            "access",
            "set-identity",
            "a-1",
            "--identity",
            "a@b.example",
        ])
        .is_err());
    }

    #[test]
    fn access_unban_takes_the_identity_only_from_a_file_or_stdin() {
        let c = Cli::try_parse_from(["swarmblockctl", "access", "unban", "-"]).unwrap();
        match c.command {
            Command::Access {
                command: AccessCmd::Unban { identity_file },
            } => assert_eq!(identity_file, PathBuf::from("-")),
            other => panic!("unexpected {other:?}"),
        }
        let c = Cli::try_parse_from(["swarmblockctl", "access", "unban", "/run/ban-id"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Access {
                command: AccessCmd::Unban { .. }
            }
        ));
        // Die Datei ist Pflicht; ein Adressfeld als Flag gibt es nicht.
        assert!(Cli::try_parse_from(["swarmblockctl", "access", "unban"]).is_err());
        assert!(Cli::try_parse_from([
            "swarmblockctl",
            "access",
            "unban",
            "--login-identity",
            "a@b.example",
        ])
        .is_err());
    }

    #[test]
    fn community_join_takes_the_token_only_from_a_file_or_stdin() {
        let c = Cli::try_parse_from([
            "swarmblockctl",
            "--token-file",
            "/api.token",
            "community",
            "join",
            "--token-file",
            "-",
            "--send",
            "--receive",
            "observe",
        ])
        .unwrap();
        assert_eq!(c.token_file, Some(PathBuf::from("/api.token")));
        match c.command {
            Command::Community {
                command:
                    CommunityCmd::Join {
                        join_token_file,
                        send,
                        receive,
                        ..
                    },
            } => {
                assert_eq!(join_token_file, PathBuf::from("-"));
                assert!(send);
                assert_eq!(receive, Some(ReceiveModeArg::Observe));
            }
            other => panic!("unexpected {other:?}"),
        }
        // Kein Argument fuer das Token selbst.
        assert!(Cli::try_parse_from(["swarmblockctl", "community", "join", "swba1.abc"]).is_err());
        assert!(Cli::try_parse_from(["swarmblockctl", "community", "join"]).is_err());
        let c = Cli::try_parse_from(["swarmblockctl", "access", "remove", "a-1", "--ban"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Access {
                command: AccessCmd::Remove { ban: true, .. }
            }
        ));
    }

    #[test]
    fn peer_remove_keep_key_flag() {
        let c = Cli::try_parse_from(["swarmblockctl", "peer", "remove", "m2"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Peer {
                command: PeerCmd::Remove {
                    keep_key: false,
                    ..
                }
            }
        ));
        let c =
            Cli::try_parse_from(["swarmblockctl", "peer", "remove", "m2", "--keep-key"]).unwrap();
        assert!(matches!(
            c.command,
            Command::Peer {
                command: PeerCmd::Remove { keep_key: true, .. }
            }
        ));
    }
}
