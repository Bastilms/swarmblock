//! Command-line arguments.

use std::path::PathBuf;
use std::time::Duration;

use clap::{Args, Parser, Subcommand, ValueEnum};

/// Parses a duration such as `90s`, `15m`, `12h`, `7d`.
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

/// Parses the address of `client protect-address --address`: an IPv4 or IPv6 address, returned
/// in canonical form.
pub fn parse_client_address(text: &str) -> Result<String, String> {
    text.trim()
        .parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| format!("invalid address '{text}', expected an IPv4 or IPv6 address"))
}

/// Parses a starting trust for `client approve --trust`: a finite number greater than 0.
/// The upper bound (the zone's `max_trust`) is checked by the master.
pub fn parse_start_trust(text: &str) -> Result<f64, String> {
    let value: f64 = text
        .trim()
        .parse()
        .map_err(|_| format!("invalid trust '{text}', expected a number"))?;
    if !value.is_finite() || value <= 0.0 {
        return Err(format!("trust '{text}' must be finite and greater than 0"));
    }
    Ok(value)
}

/// `swarmblockctl`.
#[derive(Debug, Parser)]
#[command(
    name = "swarmblockctl",
    version,
    about = "swarmblock admin CLI (REST admin API)"
)]
pub struct Cli {
    /// URL of the admin API (https://host:port); otherwise `url` from the configuration file.
    #[arg(long, global = true)]
    pub url: Option<String>,
    /// CA certificate (PEM or DER) of the master, against which is pinned.
    #[arg(long, global = true)]
    pub ca: Option<PathBuf>,
    /// File with the API token (not readable for group/others). Not global: after
    /// the subcommand `community join`, `--token-file` denotes the file with the
    /// access token; the API token then comes before the subcommand.
    #[arg(long)]
    pub token_file: Option<PathBuf>,
    /// Reads the API token from stdin (one line).
    #[arg(long, global = true)]
    pub token_stdin: bool,
    /// Configuration file (default: ~/.config/swarmblock/ctl.toml).
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// Output as JSON instead of a table.
    #[arg(long, global = true)]
    pub json: bool,
    /// Command.
    #[command(subcommand)]
    pub command: Command,
}

/// Switches on or off.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum OnOff {
    /// Switch on.
    On,
    /// Switch off.
    Off,
}

/// Kind of a participant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KindArg {
    /// Client daemon.
    Client,
    /// Remote bouncer.
    Bouncer,
}

/// Role of an API token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RoleArg {
    /// Read only.
    Viewer,
    /// Operator.
    Operator,
    /// Administrator.
    Admin,
}

/// Parameters of a dry-run switch.
#[derive(Debug, Args)]
pub struct DryRunArgs {
    /// `on` or `off`.
    #[arg(value_enum)]
    pub state: OnOff,
    /// Expiry when switching on, as a duration from now (e.g. 2h).
    #[arg(long, value_parser = parse_duration)]
    pub until: Option<Duration>,
}

/// Commands.
#[derive(Debug, Subcommand)]
pub enum Command {
    /// Zones.
    Zone {
        /// Subcommand.
        #[command(subcommand)]
        command: ZoneCmd,
    },
    /// Clients and bouncers.
    Client {
        /// Subcommand.
        #[command(subcommand)]
        command: ClientCmd,
    },
    /// Enrollment tokens.
    Token {
        /// Subcommand.
        #[command(subcommand)]
        command: TokenCmd,
    },
    /// Decisions.
    Decision {
        /// Subcommand.
        #[command(subcommand)]
        command: DecisionCmd,
    },
    /// Master settings.
    Master {
        /// Subcommand.
        #[command(subcommand)]
        command: MasterCmd,
    },
    /// Allowlists (without `--zone`: global).
    Allowlist {
        /// Subcommand.
        #[command(subcommand)]
        command: AllowlistCmd,
    },
    /// Known services (allowlists downloaded from vendors, e.g. CDNs and crawlers).
    KnownService {
        /// Subcommand.
        #[command(subcommand)]
        command: KnownServiceCmd,
    },
    /// Statistics of a zone.
    Stats {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Period of the signal counters.
        #[arg(long, value_parser = parse_duration)]
        since: Option<Duration>,
    },
    /// Audit log (admin).
    Audit {
        /// Number of entries.
        #[arg(long)]
        limit: Option<u32>,
        /// Only entries with a smaller ID.
        #[arg(long)]
        before_id: Option<i64>,
    },
    /// API tokens (admin@master).
    ApiToken {
        /// Subcommand.
        #[command(subcommand)]
        command: ApiTokenCmd,
    },
    /// Panel users (admin@master).
    User {
        /// Subcommand.
        #[command(subcommand)]
        command: UserCmd,
    },
    /// Peers (master to master); import and changes only by admin@master.
    Peer {
        /// Subcommand.
        #[command(subcommand)]
        command: PeerCmd,
    },
    /// Community master: status of candidates, canary decisions and disputes;
    /// small master: joining an access master.
    Community {
        /// Subcommand.
        #[command(subcommand)]
        command: CommunityCmd,
    },
    /// Access master: accounts, tokens, keys (writing only by admin@master).
    Access {
        /// Subcommand.
        #[command(subcommand)]
        command: AccessCmd,
    },
}

/// Role of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum PeerRoleArg {
    /// Equal-ranking peer.
    #[value(name = "peer")]
    Peer,
    /// Community master above.
    #[value(name = "upstream_community")]
    UpstreamCommunity,
    /// Sub-master below.
    #[value(name = "downstream_submaster")]
    DownstreamSubmaster,
}

impl PeerRoleArg {
    /// Text form of the API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Peer => "peer",
            Self::UpstreamCommunity => "upstream_community",
            Self::DownstreamSubmaster => "downstream_submaster",
        }
    }
}

/// Trust level of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum TrustLevelArg {
    /// Not trusted.
    Untrusted,
    /// Observer.
    Observer,
    /// Trusted.
    Trusted,
    /// Core.
    Core,
}

impl TrustLevelArg {
    /// Text form of the API.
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

/// Receive mode of a peer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReceiveModeArg {
    /// Apply.
    Apply,
    /// Only store/display.
    Observe,
    /// Not subscribed.
    None,
}

impl ReceiveModeArg {
    /// Text form of the API.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Apply => "apply",
            Self::Observe => "observe",
            Self::None => "none",
        }
    }
}

/// Settings of a peer (import and change); unspecified ones remain
/// unchanged or restrictive (import: `peer`, `untrusted`, no sending, receive `none`).
#[derive(Debug, Args)]
pub struct PeerOpts {
    /// Role.
    #[arg(long, value_enum)]
    pub role: Option<PeerRoleArg>,
    /// Trust level.
    #[arg(long, value_enum)]
    pub trust_level: Option<TrustLevelArg>,
    /// Trust value.
    #[arg(long)]
    pub trust_score: Option<f64>,
    /// Sending to the peer (`true`/`false`).
    #[arg(long)]
    pub send_enabled: Option<bool>,
    /// Receive mode.
    #[arg(long, value_enum)]
    pub receive_mode: Option<ReceiveModeArg>,
    /// Operator ID (empty clears it on update).
    #[arg(long)]
    pub operator_id: Option<String>,
    /// Voluntary canary subset (only `downstream_submaster`; `true`/`false`):
    /// receives new community decisions first with `action = observe`.
    #[arg(long)]
    pub canary: Option<bool>,
    /// Acceptance policy (JSON file, object).
    #[arg(long)]
    pub accept_policy: Option<PathBuf>,
    /// Forwarding policy (JSON file, object).
    #[arg(long)]
    pub forward_policy: Option<PathBuf>,
    /// Rate limits (JSON file, object).
    #[arg(long)]
    pub rate_limits: Option<PathBuf>,
}

/// Peer commands.
#[derive(Debug, Subcommand)]
pub enum PeerCmd {
    /// Lists the peers.
    List,
    /// Imports a peer offer (`swarmblock-master peer export` of the other
    /// master). Compare the displayed fingerprints out-of-band with the
    /// operator of the peer.
    Add {
        /// File with the peer offer (`-` = stdin).
        file: PathBuf,
        /// Settings.
        #[command(flatten)]
        opts: PeerOpts,
        /// Do not activate the peer.
        #[arg(long)]
        disabled: bool,
    },
    /// Shows a peer.
    Show {
        /// Peer ID.
        id: String,
    },
    /// Changes the settings of a peer.
    Update {
        /// Peer ID.
        id: String,
        /// New endpoint `host:port`.
        #[arg(long)]
        endpoint: Option<String>,
        /// New TLS server name.
        #[arg(long)]
        tls_server_name: Option<String>,
        /// Settings.
        #[command(flatten)]
        opts: PeerOpts,
    },
    /// Removes a peer (the key goes onto the revocation list).
    Remove {
        /// Peer ID.
        id: String,
        /// Do not revoke the key (provisional disconnection; afterwards a renewed import
        /// of the same peer is possible).
        #[arg(long)]
        keep_key: bool,
    },
    /// Deactivates a peer and disconnects running streams.
    Disable {
        /// Peer ID.
        id: String,
    },
    /// Emergency stop: withdraws all decisions adopted from this peer.
    Withdraw {
        /// Peer ID.
        id: String,
    },
    /// Activates a peer.
    Enable {
        /// Peer ID.
        id: String,
    },
    /// Sends a dispute (`dispute`) against a community decision to an
    /// `upstream_community` peer (admin@master).
    Dispute {
        /// Peer ID of the community master.
        id: String,
        /// Affected IP or CIDR (within the target of the community decision).
        target: String,
        /// `decision_id` of the community decision (32 hex characters).
        decision_id: String,
        /// Reason (at most 256 characters).
        #[arg(long)]
        reason: Option<String>,
    },
}

/// Community commands.
#[derive(Debug, Subcommand)]
pub enum CommunityCmd {
    /// Shows open candidates, canary/distributed decisions and disputes.
    Status,
    /// Joins an access master (small master, admin@master). The token is never
    /// passed as an argument: a file (not readable for group/others) or `-` (stdin).
    Join {
        /// File with the access token, or `-` for stdin.
        #[arg(long = "token-file", value_name = "PFAD|-")]
        join_token_file: PathBuf,
        /// Send decisions to the access master (default: no).
        #[arg(long)]
        send: bool,
        /// Receive mode for community proposals (default: none).
        #[arg(long, value_enum)]
        receive: Option<ReceiveModeArg>,
        /// JSON file with the acceptance policy for the relayed proposals.
        #[arg(long)]
        accept_policy: Option<PathBuf>,
    },
    /// Leaves the access master (deletes the connection and credentials).
    Leave,
}

/// Access master commands (role `access`).
#[derive(Debug, Subcommand)]
pub enum AccessCmd {
    /// Lists the accounts (identity masked).
    List,
    /// Creates an account (admin@master).
    Create {
        /// Optional: file with the e-mail address or `-` for stdin (stored only as a hash;
        /// the address never appears as an argument).
        #[arg(long)]
        identity_file: Option<PathBuf>,
        /// Allow creation despite a block entry.
        #[arg(long)]
        approve_banned: bool,
    },
    /// Shows an account with keys and counters.
    Show {
        /// Account ID.
        id: String,
    },
    /// Shows the counters of an account.
    Stats {
        /// Account ID.
        id: String,
    },
    /// Suspends an account (admin@master).
    Suspend {
        /// Account ID.
        id: String,
    },
    /// Lifts the suspension of an account (admin@master).
    Resume {
        /// Account ID.
        id: String,
    },
    /// Removes an account (admin@master); certificates and keys go onto the
    /// revocation list.
    Remove {
        /// Account ID.
        id: String,
        /// Additionally create a block entry from the identity hash.
        #[arg(long)]
        ban: bool,
        /// With `--ban`: file with the e-mail address (`-` = stdin), from which the block
        /// hash is computed; needed for legacy accounts without an identity hash. The
        /// address never appears as an argument.
        #[arg(long, requires = "ban")]
        identity_file: Option<PathBuf>,
    },
    /// Backfills the identity of a legacy account (admin@master). The address comes from
    /// a file or from stdin (`-`), never from an argument.
    SetIdentity {
        /// Account ID.
        id: String,
        /// File with the e-mail address or `-` for stdin.
        identity_file: PathBuf,
    },
    /// Lifts the block entry of an address including its OIDC assignments (admin@master).
    /// The address comes from a file or from stdin (`-`), never from an argument.
    Unban {
        /// File with the e-mail address or `-` for stdin.
        identity_file: PathBuf,
    },
    /// Revokes a key of an account (admin@master).
    RevokeKey {
        /// Account ID.
        id: String,
        /// Key ID (64 hex characters).
        key_id: String,
    },
    /// Enrollment tokens of an account.
    Token {
        /// Subcommand.
        #[command(subcommand)]
        command: AccessTokenCmd,
    },
}

/// Token commands of an account.
#[derive(Debug, Subcommand)]
pub enum AccessTokenCmd {
    /// Issues a token (admin@master); single use, short-lived.
    Create {
        /// Account ID.
        id: String,
    },
    /// Invalidates all open tokens of the account (admin@master).
    Invalidate {
        /// Account ID.
        id: String,
    },
}

/// Zone commands.
#[derive(Debug, Subcommand)]
pub enum ZoneCmd {
    /// Lists the zones.
    List,
    /// Creates a zone (admin@master).
    Create {
        /// Zone ID.
        zone: String,
        /// Policy file (JSON); otherwise the default policy.
        #[arg(long)]
        policy: Option<PathBuf>,
    },
    /// Reads or sets the policy.
    Policy {
        /// Subcommand.
        #[command(subcommand)]
        command: PolicyCmd,
    },
    /// Zone dry run.
    DryRun {
        /// Zone.
        zone: String,
        /// State.
        #[command(flatten)]
        args: DryRunArgs,
    },
}

/// Policy commands.
#[derive(Debug, Subcommand)]
pub enum PolicyCmd {
    /// Outputs the policy as JSON.
    Get {
        /// Zone.
        zone: String,
    },
    /// Sets the policy from a JSON file.
    Set {
        /// Zone.
        zone: String,
        /// Policy file (JSON).
        file: PathBuf,
    },
}

/// Client commands.
#[derive(Debug, Subcommand)]
pub enum ClientCmd {
    /// Lists the clients of a zone.
    List {
        /// Zone.
        #[arg(long)]
        zone: String,
    },
    /// Shows one client with the latest report of its enforcer (role `operator` or above).
    Show {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client ID.
        id: String,
    },
    /// Approves a waiting client.
    Approve {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Starting trust: greater than 0 and at most the zone's `max_trust`. Replaces the
        /// current trust. Requires the admin role; without it the zone default applies.
        #[arg(long, value_parser = parse_start_trust)]
        trust: Option<f64>,
        /// The current address of the client, as reviewed (IPv4 or IPv6). If the client's address
        /// differs, the client stays pending and the approval is refused (409).
        #[arg(long = "expect-address", value_parser = parse_client_address)]
        expect_address: Option<String>,
        /// Client ID.
        id: String,
    },
    /// Confirms the current address of an active client: blocks that cover it are cut or
    /// withdrawn, as at approval. Refused (409) if the client's address is not `--address`.
    ProtectAddress {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// The current address of the client, as reviewed (IPv4 or IPv6).
        #[arg(long, value_parser = parse_client_address)]
        address: String,
        /// Client ID.
        id: String,
    },
    /// Suspends a client.
    Suspend {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client ID.
        id: String,
    },
    /// Lifts the suspension of a client (it returns to pending and must be approved again).
    Unsuspend {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client ID.
        id: String,
    },
    /// Removes a client.
    Remove {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client ID.
        id: String,
    },
    /// Client dry run.
    DryRun {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Client ID.
        id: String,
        /// State.
        #[command(flatten)]
        args: DryRunArgs,
    },
}

/// Enrollment token commands.
#[derive(Debug, Subcommand)]
pub enum TokenCmd {
    /// Creates an enrollment token (output: only the token on stdout).
    Create {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Kind.
        #[arg(long, value_enum)]
        kind: KindArg,
        /// Validity.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
}

/// Decision commands.
#[derive(Debug, Subcommand)]
pub enum DecisionCmd {
    /// Lists active decisions.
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
        /// Filter: address or CIDR.
        #[arg(long)]
        target: Option<String>,
        /// Page size.
        #[arg(long)]
        limit: Option<usize>,
        /// Cursor (version).
        #[arg(long)]
        after_version: Option<u64>,
    },
    /// Manual block.
    Block {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Address or CIDR.
        target: String,
        /// Validity.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
        /// Reason (mandatory for broad blocks).
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Manual allow.
    Allow {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Address or CIDR.
        target: String,
        /// Validity.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
        /// Reason.
        #[arg(long, default_value = "")]
        reason: String,
    },
    /// Removes a decision.
    Remove {
        /// Zone.
        #[arg(long)]
        zone: String,
        /// Decision ID (hex).
        id: String,
    },
}

/// Master commands.
#[derive(Debug, Subcommand)]
pub enum MasterCmd {
    /// Master dry run (admin@master).
    DryRun {
        /// State.
        #[command(flatten)]
        args: DryRunArgs,
    },
}

/// Allowlist commands.
#[derive(Debug, Subcommand)]
pub enum AllowlistCmd {
    /// Shows the list.
    Get {
        /// Zone (without specification: global).
        #[arg(long)]
        zone: Option<String>,
    },
    /// Replaces the list with the entries of the file (one address/CIDR per line; `-` = stdin).
    Set {
        /// Zone (without specification: global).
        #[arg(long)]
        zone: Option<String>,
        /// File with entries.
        file: PathBuf,
    },
}

/// Known-service commands.
#[derive(Debug, Subcommand)]
pub enum KnownServiceCmd {
    /// Shows the known services, their state and the pending difference.
    List,
    /// Confirms the pending state of a known service (admin).
    Confirm {
        /// Name of the known service.
        name: String,
        /// Fingerprint of the pending state that was reviewed (`hash` in `known-service list --json`).
        #[arg(long)]
        hash: String,
    },
}

/// API token commands.
#[derive(Debug, Subcommand)]
pub enum ApiTokenCmd {
    /// Lists API tokens.
    List,
    /// Creates an API token (output: only the token on stdout).
    Create {
        /// Name (audit actor).
        #[arg(long)]
        name: String,
        /// Role.
        #[arg(long, value_enum)]
        role: RoleArg,
        /// `master` or `zone:<id>`.
        #[arg(long)]
        scope: String,
        /// Validity.
        #[arg(long, value_parser = parse_duration)]
        ttl: Duration,
    },
    /// Revokes an API token.
    Revoke {
        /// Token ID.
        token_id: String,
    },
}

/// User commands.
#[derive(Debug, Subcommand)]
pub enum UserCmd {
    /// Lists panel users.
    List,
    /// Creates a user. The password never appears in the arguments: file or `-` (stdin).
    /// The TOTP secret is output once.
    Create {
        /// User name, `[a-z0-9._-]{1,64}`.
        #[arg(long)]
        name: String,
        /// Role.
        #[arg(long, value_enum)]
        role: RoleArg,
        /// `master` or `zone:<id>`.
        #[arg(long)]
        scope: String,
        /// File with the password (one line, at least 12 characters); `-` reads from stdin.
        #[arg(long)]
        password_file: PathBuf,
    },
    /// Deletes a user including sessions.
    Delete {
        /// User name.
        name: String,
    },
    /// Disables a user (ends their sessions).
    Disable {
        /// User name.
        name: String,
    },
    /// Enables a disabled user again.
    Enable {
        /// User name.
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
    fn client_show_takes_zone_and_id() {
        let cli = parse(&["client", "show", "--zone", "z1", "c1"]).unwrap();
        match cli.command {
            Command::Client {
                command: ClientCmd::Show { zone, id },
            } => {
                assert_eq!(zone, "z1");
                assert_eq!(id, "c1");
            }
            _ => panic!("expected client show"),
        }
        assert!(parse(&["client", "show", "c1"]).is_err());
    }

    #[test]
    fn approve_trust_is_optional_and_validated() {
        let approve = |args: &[&str]| -> Result<Option<f64>, clap::Error> {
            let mut full = vec!["client", "approve", "--zone", "z1"];
            full.extend_from_slice(args);
            match parse(&full)?.command {
                Command::Client {
                    command: ClientCmd::Approve { trust, id, .. },
                } => {
                    assert_eq!(id, "c1");
                    Ok(trust)
                }
                _ => panic!("expected client approve"),
            }
        };
        assert_eq!(approve(&["c1"]).unwrap(), None);
        assert_eq!(approve(&["--trust", "0.5", "c1"]).unwrap(), Some(0.5));
        assert_eq!(approve(&["--trust", "0.9", "c1"]).unwrap(), Some(0.9));
        for bad in ["0", "-0.1", "NaN", "inf", "abc", ""] {
            assert!(
                approve(&["--trust", bad, "c1"]).is_err(),
                "accepted {bad:?}"
            );
        }
    }

    #[test]
    fn approve_takes_an_expected_address() {
        let parsed = parse(&[
            "client",
            "approve",
            "--zone",
            "z1",
            "--expect-address",
            "203.0.113.7",
            "c1",
        ])
        .unwrap();
        match parsed.command {
            Command::Client {
                command:
                    ClientCmd::Approve {
                        expect_address, id, ..
                    },
            } => {
                assert_eq!(id, "c1");
                assert_eq!(expect_address.as_deref(), Some("203.0.113.7"));
            }
            _ => panic!("expected client approve"),
        }
        assert!(parse(&[
            "client",
            "approve",
            "--zone",
            "z1",
            "--expect-address",
            "nope",
            "c1"
        ])
        .is_err());
    }

    #[test]
    fn protect_address_requires_a_valid_address() {
        let parse_addr = |args: &[&str]| -> Result<String, clap::Error> {
            let mut full = vec!["client", "protect-address", "--zone", "z1"];
            full.extend_from_slice(args);
            match parse(&full)?.command {
                Command::Client {
                    command: ClientCmd::ProtectAddress { address, id, .. },
                } => {
                    assert_eq!(id, "c1");
                    Ok(address)
                }
                _ => panic!("expected client protect-address"),
            }
        };
        assert_eq!(
            parse_addr(&["--address", " 2001:DB8::0:1 ", "c1"]).unwrap(),
            "2001:db8::1"
        );
        assert_eq!(
            parse_addr(&["--address", "203.0.113.7", "c1"]).unwrap(),
            "203.0.113.7"
        );
        for bad in [
            "",
            "203.0.113",
            "203.0.113.7/32",
            "example.test",
            "1.2.3.4:80",
        ] {
            assert!(
                parse_addr(&["--address", bad, "c1"]).is_err(),
                "accepted {bad:?}"
            );
        }
        assert!(parse(&["client", "protect-address", "--zone", "z1", "c1"]).is_err());
    }

    #[test]
    fn start_trust_parser_accepts_only_finite_positive_numbers() {
        assert_eq!(parse_start_trust(" 0.25 ").unwrap(), 0.25);
        assert!(parse_start_trust("0").is_err());
        assert!(parse_start_trust("-1").is_err());
        assert!(parse_start_trust("NaN").is_err());
        assert!(parse_start_trust("infinity").is_err());
        assert!(parse_start_trust("x").is_err());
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
        // The account can still be created without an identity.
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
        // No address as an argument flag any more.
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
        // Without --ban the file is pointless.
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
        // No address as an argument flag.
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
        // The file is mandatory; there is no address flag.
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
        // No argument for the token itself.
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
