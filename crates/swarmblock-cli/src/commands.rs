//! Execution of the commands against the admin API.

use std::io::Read;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{bail, Context};
use reqwest::Method;
use serde::Serialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::cli::{
    AccessCmd, AccessTokenCmd, AllowlistCmd, ApiTokenCmd, Cli, ClientCmd, Command, CommunityCmd,
    DecisionCmd, DryRunArgs, KindArg, KnownServiceCmd, MasterCmd, OnOff, PeerCmd, PeerOpts,
    PolicyCmd, RoleArg, UserCmd, ZoneCmd,
};
use crate::conn::ApiClient;
use crate::output::{field, fmt_ms, table, time_field};

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn dry_run_body(a: &DryRunArgs) -> Value {
    let enabled = a.state == OnOff::On;
    let until = if enabled {
        a.until
            .map(|d| now_ms().saturating_add(i64::try_from(d.as_millis()).unwrap_or(i64::MAX)))
    } else {
        None
    };
    json!({ "enabled": enabled, "until_ms": until })
}

fn read_json_file(path: &Path) -> anyhow::Result<Value> {
    let text =
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?;
    serde_json::from_str(&text).with_context(|| format!("{} is not valid JSON", path.display()))
}

fn read_entries(path: &Path) -> anyhow::Result<Vec<String>> {
    let text = if path == Path::new("-") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        s
    } else {
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))?
    };
    Ok(text
        .lines()
        .map(|l| l.split('#').next().unwrap_or("").trim())
        .filter(|l| !l.is_empty())
        .map(str::to_owned)
        .collect())
}

/// Peer settings as JSON fields of the API (only options that are set).
fn peer_opts_body(opts: &PeerOpts) -> anyhow::Result<serde_json::Map<String, Value>> {
    let mut m = serde_json::Map::new();
    if let Some(v) = opts.role {
        m.insert("role".into(), v.as_str().into());
    }
    if let Some(v) = opts.trust_level {
        m.insert("trust_level".into(), v.as_str().into());
    }
    if let Some(v) = opts.trust_score {
        m.insert("trust_score".into(), v.into());
    }
    if let Some(v) = opts.send_enabled {
        m.insert("send_enabled".into(), v.into());
    }
    if let Some(v) = opts.receive_mode {
        m.insert("receive_mode".into(), v.as_str().into());
    }
    if let Some(v) = &opts.operator_id {
        m.insert("operator_id".into(), v.clone().into());
    }
    if let Some(v) = opts.canary {
        m.insert("canary".into(), v.into());
    }
    for (key, path) in [
        ("accept_policy", &opts.accept_policy),
        ("forward_policy", &opts.forward_policy),
        ("rate_limits", &opts.rate_limits),
    ] {
        if let Some(p) = path {
            m.insert(key.into(), read_json_file(p)?);
        }
    }
    Ok(m)
}

/// Masked identity; for legacy accounts without a hash, the note `(legacy)`.
fn legacy_identity(a: &Value) -> String {
    if a.get("identity_hash_legacy").and_then(Value::as_bool) == Some(true) {
        format!("{} (legacy)", field(a, "login_identity"))
    } else {
        field(a, "login_identity")
    }
}

fn read_text(path: &Path) -> anyhow::Result<String> {
    if path == Path::new("-") {
        let mut s = String::new();
        std::io::stdin().read_to_string(&mut s)?;
        Ok(s)
    } else {
        std::fs::read_to_string(path).with_context(|| format!("cannot read {}", path.display()))
    }
}

/// Upper limit for identity files; an e-mail address has at most 254 bytes.
const MAX_IDENTITY_BYTES: u64 = 4096;

/// Reads a login identity from `path` (`-` = stdin), at most
/// [`MAX_IDENTITY_BYTES`] bytes, also from stdin.
fn read_identity(path: &Path) -> anyhow::Result<String> {
    if path == Path::new("-") {
        read_capped_identity(std::io::stdin().lock(), "stdin")
    } else {
        let file =
            std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
        read_capped_identity(file, &path.display().to_string())
    }
}

fn read_capped_identity(reader: impl Read, what: &str) -> anyhow::Result<String> {
    let mut buf = Vec::new();
    // Read one byte more than permitted, to detect overlength without reading everything.
    reader
        .take(MAX_IDENTITY_BYTES + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("cannot read {what}"))?;
    if buf.len() as u64 > MAX_IDENTITY_BYTES {
        bail!("{what} is larger than {MAX_IDENTITY_BYTES} bytes");
    }
    String::from_utf8(buf).with_context(|| format!("{what} is not valid UTF-8"))
}

/// Reads a secret from `path` (`-` = stdin). Files with permissions for group or
/// others are rejected (stdin excepted).
fn read_secret_text(path: &Path) -> anyhow::Result<Zeroizing<String>> {
    let mut text = Zeroizing::new(String::new());
    if path == Path::new("-") {
        std::io::stdin().read_to_string(&mut text)?;
    } else {
        let mut file =
            std::fs::File::open(path).with_context(|| format!("cannot read {}", path.display()))?;
        check_private_file(&file, path)?;
        file.read_to_string(&mut text)
            .with_context(|| format!("cannot read {}", path.display()))?;
    }
    Ok(text)
}

#[cfg(unix)]
fn check_private_file(file: &std::fs::File, path: &Path) -> anyhow::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let meta = file.metadata()?;
    if !meta.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        bail!(
            "{} is accessible by group or others; restrict it first (chmod 600)",
            path.display()
        );
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_private_file(_file: &std::fs::File, _path: &Path) -> anyhow::Result<()> {
    Ok(())
}

/// First line without line ending; the input buffer is zeroed when it is discarded.
fn first_line(text: Zeroizing<String>) -> Zeroizing<String> {
    Zeroizing::new(text.lines().next().unwrap_or("").to_owned())
}

/// User name according to the master's rule (`[a-z0-9._-]{1,64}`); additionally not
/// `.`/`..`, because the name serves as a path segment of the URL.
fn checked_known_service_name(name: &str) -> anyhow::Result<&str> {
    let ok = (1..=48).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
    if ok {
        Ok(name)
    } else {
        bail!("known service name must match [a-z0-9-]{{1,48}}")
    }
}

fn checked_user_name(name: &str) -> anyhow::Result<&str> {
    let ok = (1..=64).contains(&name.len())
        && name.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
        && name != "."
        && name != "..";
    if ok {
        Ok(name)
    } else {
        bail!("user name must match [a-z0-9._-]{{1,64}} (and not be '.' or '..')")
    }
}

fn print_peer_fingerprints(v: &Value) {
    println!("ca fingerprint: {}", field(v, "ca_fingerprint"));
    println!("master key id:  {}", field(v, "key_id"));
    if v["cert_fingerprint"].is_string() {
        println!(
            "cert fingerprint (informational): {}",
            field(v, "cert_fingerprint")
        );
    }
}

fn secs(d: Duration) -> u64 {
    d.as_secs()
}

fn rows(v: &Value, f: impl Fn(&Value) -> Vec<String>) -> Vec<Vec<String>> {
    v.as_array()
        .map(|a| a.iter().map(f).collect())
        .unwrap_or_default()
}

fn print_json(v: &Value) {
    println!("{}", serde_json::to_string_pretty(v).unwrap_or_default());
}

/// Text below the table of `known-service list`: per pending state the covered IPv4 addresses
/// before and after, then every network it adds and removes.
fn known_pending_text(v: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    for s in v.as_array().into_iter().flatten() {
        let Some(p) = s["pending"].as_object() else {
            continue;
        };
        let count = |key: &str| p.get(key).and_then(Value::as_u64).unwrap_or_default();
        let _ = writeln!(
            out,
            "\n{}: IPv4 addresses {} -> {}",
            s["name"].as_str().unwrap_or_default(),
            count("ipv4_before"),
            count("ipv4_after"),
        );
        for key in ["added", "removed"] {
            for net in p.get(key).and_then(Value::as_array).into_iter().flatten() {
                let _ = writeln!(out, "  {key} {}", net.as_str().unwrap_or_default());
            }
        }
    }
    out
}

/// Text of `client show`: the client and, if present, the latest enforcer report.
fn client_show(v: &Value) -> String {
    use std::fmt::Write;
    let mut out = String::new();
    let _ = writeln!(out, "client:      {}", field(v, "client_id"));
    let _ = writeln!(
        out,
        "kind:        {}   status: {}   trust: {}",
        field(v, "kind"),
        field(v, "status"),
        v["trust"]
            .as_f64()
            .map_or("-".into(), |t| format!("{t:.2}"))
    );
    let _ = writeln!(
        out,
        "dry-run:     {}   last-seen: {}   addr: {}",
        field(v, "dry_run"),
        time_field(v, "last_seen"),
        field(v, "last_addr")
    );
    let report = &v["enforcer_report"];
    if !report.is_object() {
        let _ = writeln!(
            out,
            "enforcer:    no report (none received yet, or role operator required)"
        );
        if v["enforcer_unreachable"] == true {
            let _ = writeln!(out, "enforcer:    unreachable at the last heartbeat");
        }
        return out;
    }
    let _ = writeln!(
        out,
        "enforcer:    unreachable at last heartbeat: {}",
        if v["enforcer_unreachable"] == true {
            "yes"
        } else {
            "no"
        }
    );
    let _ = writeln!(
        out,
        "report:      sent {}   received {}",
        time_field(report, "report_time_ms"),
        time_field(report, "received_at_ms")
    );
    let st = &report["state"];
    let _ = writeln!(
        out,
        "state:       backend {}   dry-run {}   list-version {}   fallback {}   list-expired {}",
        field(st, "backend"),
        field(st, "dry_run_active"),
        field(st, "list_version"),
        field(st, "fallback_active"),
        field(st, "list_expired")
    );
    if let Some(counters) = report["counters"].as_object() {
        let _ = writeln!(out, "counters:");
        for (key, value) in counters {
            let _ = writeln!(out, "  {key:<28} {value}");
        }
    }
    let cases = report["cases"]
        .as_array()
        .map(Vec::as_slice)
        .unwrap_or_default();
    let _ = writeln!(out, "cases ({}, oldest first):", cases.len());
    if !cases.is_empty() {
        out.push_str(&table(
            &["KIND", "TARGET", "DECISION", "TIME"],
            &rows(&report["cases"], |c| {
                vec![
                    field(c, "kind"),
                    field(c, "target"),
                    field(c, "decision_id"),
                    time_field(c, "time_ms"),
                ]
            }),
        ));
    }
    out
}

fn decisions_table(v: &Value) -> String {
    table(
        &[
            "ID", "TARGET", "ACTION", "SOURCE", "ORIGIN", "ENFORCED", "SCORE", "EXPIRES",
        ],
        &rows(v, |d| {
            vec![
                field(d, "decision_id"),
                field(d, "target"),
                field(d, "action"),
                field(d, "source"),
                field(d, "origin_master_id"),
                field(d, "enforced"),
                d["score"]
                    .as_f64()
                    .map_or("-".into(), |s| format!("{s:.1}")),
                time_field(d, "expires_at_ms"),
            ]
        }),
    )
}

fn query(pairs: &[(&str, Option<String>)]) -> String {
    let parts: Vec<String> = pairs
        .iter()
        .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}={}", encode(v))))
        .collect();
    if parts.is_empty() {
        String::new()
    } else {
        format!("?{}", parts.join("&"))
    }
}

fn encode(s: &str) -> String {
    s.bytes()
        .map(|b| match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                (b as char).to_string()
            }
            _ => format!("%{b:02X}"),
        })
        .collect()
}

/// Executes the command.
pub async fn run(cli: Cli) -> anyhow::Result<()> {
    let api = ApiClient::from_cli(&cli)?;
    execute(&api, &cli.command, cli.json).await
}

/// Executes a command with an existing client.
#[allow(clippy::too_many_lines)]
pub async fn execute(api: &ApiClient, command: &Command, json_out: bool) -> anyhow::Result<()> {
    let mut v = match command {
        Command::Zone { command } => match command {
            ZoneCmd::List => api.call(Method::GET, "/zones", None).await?,
            ZoneCmd::Create { zone, policy } => {
                let policy = policy.as_deref().map(read_json_file).transpose()?;
                api.call(
                    Method::POST,
                    "/zones",
                    Some(json!({ "zone_id": zone, "policy": policy })),
                )
                .await?
            }
            ZoneCmd::Policy {
                command: PolicyCmd::Get { zone },
            } => {
                let v = api
                    .call(Method::GET, &format!("/zones/{zone}/policy"), None)
                    .await?;
                print_json(&v);
                return Ok(());
            }
            ZoneCmd::Policy {
                command: PolicyCmd::Set { zone, file },
            } => {
                let body = read_json_file(file)?;
                api.call(Method::PUT, &format!("/zones/{zone}/policy"), Some(body))
                    .await?;
                eprintln!("policy of zone '{zone}' set");
                return Ok(());
            }
            ZoneCmd::DryRun { zone, args } => {
                api.call(
                    Method::PUT,
                    &format!("/zones/{zone}/dry-run"),
                    Some(dry_run_body(args)),
                )
                .await?;
                eprintln!("dry-run of zone '{zone}' set");
                return Ok(());
            }
        },
        Command::Client { command } => match command {
            ClientCmd::List { zone } => {
                api.call(Method::GET, &format!("/zones/{zone}/clients"), None)
                    .await?
            }
            ClientCmd::Show { zone, id } => {
                // There is no single-client endpoint: the list carries the report.
                let list = api
                    .call(Method::GET, &format!("/zones/{zone}/clients"), None)
                    .await?;
                list.as_array()
                    .into_iter()
                    .flatten()
                    .find(|c| c["client_id"].as_str() == Some(id.as_str()))
                    .cloned()
                    .with_context(|| format!("client '{id}' not found in zone '{zone}'"))?
            }
            ClientCmd::Approve {
                zone,
                trust,
                expect_address,
                id,
            } => {
                let mut body = serde_json::Map::new();
                if let Some(value) = trust {
                    body.insert("trust".into(), json!(value));
                }
                if let Some(address) = expect_address {
                    body.insert("expected_address".into(), json!(address));
                }
                let body = serde_json::Value::Object(body);
                api.call(
                    Method::POST,
                    &format!("/zones/{zone}/clients/{id}/approve"),
                    Some(body),
                )
                .await?;
                eprintln!("client '{id}' approved");
                return Ok(());
            }
            ClientCmd::ProtectAddress { zone, address, id } => {
                let out = api
                    .call(
                        Method::POST,
                        &format!("/zones/{zone}/clients/{id}/protect-address"),
                        Some(json!({ "address": address })),
                    )
                    .await?;
                eprintln!(
                    "client '{id}': address {address} confirmed (cut {}, revoked {}, failed {}, kept admin-wide {})",
                    out["cut"], out["revoked"], out["decisions_failed"], out["kept_admin_wide"]
                );
                return Ok(());
            }
            ClientCmd::Suspend { zone, id } => {
                api.call(
                    Method::POST,
                    &format!("/zones/{zone}/clients/{id}/suspend"),
                    Some(json!({})),
                )
                .await?;
                eprintln!("client '{id}' suspended");
                return Ok(());
            }
            ClientCmd::Unsuspend { zone, id } => {
                api.call(
                    Method::POST,
                    &format!("/zones/{zone}/clients/{id}/unsuspend"),
                    Some(json!({})),
                )
                .await?;
                eprintln!("client '{id}' unsuspended (pending approval)");
                return Ok(());
            }
            ClientCmd::Remove { zone, id } => {
                api.call(Method::DELETE, &format!("/zones/{zone}/clients/{id}"), None)
                    .await?;
                eprintln!("client '{id}' removed");
                return Ok(());
            }
            ClientCmd::DryRun { zone, id, args } => {
                api.call(
                    Method::PUT,
                    &format!("/zones/{zone}/clients/{id}/dry-run"),
                    Some(dry_run_body(args)),
                )
                .await?;
                eprintln!("dry-run of client '{id}' set");
                return Ok(());
            }
        },
        Command::Token {
            command: crate::cli::TokenCmd::Create { zone, kind, ttl },
        } => {
            let kind = match kind {
                KindArg::Client => "client",
                KindArg::Bouncer => "bouncer",
            };
            let v = api
                .call(
                    Method::POST,
                    &format!("/zones/{zone}/enrollment-tokens"),
                    Some(json!({ "kind": kind, "ttl_secs": secs(*ttl) })),
                )
                .await?;
            if json_out {
                print_json(&v);
            } else {
                eprintln!("token is valid once; transfer it to the host out-of-band");
                println!("{}", field(&v, "token"));
            }
            return Ok(());
        }
        Command::Decision { command } => match command {
            DecisionCmd::List {
                zone,
                action,
                source,
                target,
                limit,
                after_version,
            } => {
                let q = query(&[
                    ("action", action.clone()),
                    ("source", source.clone()),
                    ("target", target.clone()),
                    ("limit", limit.map(|l| l.to_string())),
                    ("after_version", after_version.map(|a| a.to_string())),
                ]);
                api.call(Method::GET, &format!("/zones/{zone}/decisions{q}"), None)
                    .await?
            }
            DecisionCmd::Block {
                zone,
                target,
                ttl,
                reason,
            } => {
                api.call(
                    Method::POST,
                    &format!("/zones/{zone}/decisions/block"),
                    Some(json!({ "target": target, "ttl_secs": secs(*ttl), "reason": reason })),
                )
                .await?
            }
            DecisionCmd::Allow {
                zone,
                target,
                ttl,
                reason,
            } => {
                api.call(
                    Method::POST,
                    &format!("/zones/{zone}/decisions/allow"),
                    Some(json!({ "target": target, "ttl_secs": secs(*ttl), "reason": reason })),
                )
                .await?
            }
            DecisionCmd::Remove { zone, id } => {
                api.call(
                    Method::DELETE,
                    &format!("/zones/{zone}/decisions/{id}"),
                    None,
                )
                .await?;
                eprintln!("decision removed");
                return Ok(());
            }
        },
        Command::Master {
            command: MasterCmd::DryRun { args },
        } => {
            api.call(Method::PUT, "/master/dry-run", Some(dry_run_body(args)))
                .await?;
            eprintln!("master dry-run set");
            return Ok(());
        }
        Command::Allowlist { command } => match command {
            AllowlistCmd::Get { zone } => {
                let path = zone.as_ref().map_or("/allowlist/global".to_owned(), |z| {
                    format!("/zones/{z}/allowlist")
                });
                api.call(Method::GET, &path, None).await?
            }
            AllowlistCmd::Set { zone, file } => {
                let path = zone.as_ref().map_or("/allowlist/global".to_owned(), |z| {
                    format!("/zones/{z}/allowlist")
                });
                let entries = read_entries(file)?;
                api.call(Method::PUT, &path, Some(json!({ "entries": entries })))
                    .await?
            }
        },
        Command::KnownService { command } => match command {
            KnownServiceCmd::List => api.call(Method::GET, "/known-services", None).await?,
            KnownServiceCmd::Confirm { name, hash } => {
                checked_known_service_name(name)?;
                api.call(
                    Method::POST,
                    &format!("/known-services/{name}/confirm"),
                    Some(json!({ "hash": hash })),
                )
                .await?;
                eprintln!("known service '{name}' confirmed");
                return Ok(());
            }
        },
        Command::Stats { zone, since } => {
            let q = query(&[("since_secs", since.map(|s| s.as_secs().to_string()))]);
            api.call(Method::GET, &format!("/zones/{zone}/stats{q}"), None)
                .await?
        }
        Command::Audit { limit, before_id } => {
            let q = query(&[
                ("limit", limit.map(|l| l.to_string())),
                ("before_id", before_id.map(|b| b.to_string())),
            ]);
            api.call(Method::GET, &format!("/audit{q}"), None).await?
        }
        Command::Community {
            command:
                CommunityCmd::Join {
                    join_token_file,
                    send,
                    receive,
                    accept_policy,
                },
        } => {
            let token = first_line(read_secret_text(join_token_file)?);
            let mut body = serde_json::Map::new();
            body.insert("token".into(), token.trim().into());
            body.insert("send_enabled".into(), (*send).into());
            if let Some(r) = receive {
                body.insert("receive_mode".into(), r.as_str().into());
            }
            if let Some(p) = accept_policy {
                body.insert("accept_policy".into(), read_json_file(p)?);
            }
            let v = api
                .call(Method::POST, "/community/join", Some(Value::Object(body)))
                .await?;
            if json_out {
                print_json(&v);
            } else {
                eprintln!("joined the access master");
                println!("account: {}", field(&v, "account_id"));
                println!("access master: {}", field(&v, "access_master_id"));
                println!("community master: {}", field(&v, "community_master_id"));
                println!(
                    "key grace until: {}",
                    fmt_ms(v["grace_until_ms"].as_i64().unwrap_or(0))
                );
            }
            return Ok(());
        }
        Command::Community {
            command: CommunityCmd::Leave,
        } => {
            api.call(Method::DELETE, "/community/join", None).await?;
            eprintln!("left the access master");
            return Ok(());
        }
        Command::Access { command } => {
            match command {
                AccessCmd::List => {
                    let v = api.call(Method::GET, "/access/accounts", None).await?;
                    if json_out {
                        print_json(&v);
                    } else {
                        print!(
                            "{}",
                            table(
                                &["ACCOUNT", "IDENTITY", "TRUST", "STATUS", "CREATED"],
                                &rows(&v, |a| vec![
                                    field(a, "account_id"),
                                    legacy_identity(a),
                                    field(a, "trust"),
                                    field(a, "status"),
                                    time_field(a, "created_at"),
                                ])
                            )
                        );
                    }
                }
                AccessCmd::Create {
                    identity_file,
                    approve_banned,
                } => {
                    let login_identity = identity_file
                        .as_deref()
                        .map(|f| read_identity(f).map(|t| t.trim().to_owned()))
                        .transpose()?;
                    let v = api
                        .call(
                            Method::POST,
                            "/access/accounts",
                            Some(json!({
                                "login_identity": login_identity,
                                "approve_banned": approve_banned,
                            })),
                        )
                        .await?;
                    if json_out {
                        print_json(&v);
                    } else {
                        println!("{}", field(&v, "account_id"));
                    }
                }
                AccessCmd::Show { id } => {
                    let v = api
                        .call(Method::GET, &format!("/access/accounts/{id}"), None)
                        .await?;
                    print_json(&v);
                }
                AccessCmd::Stats { id } => {
                    let v = api
                        .call(Method::GET, &format!("/access/accounts/{id}/stats"), None)
                        .await?;
                    print_json(&v);
                }
                AccessCmd::Suspend { id } => {
                    api.call(
                        Method::POST,
                        &format!("/access/accounts/{id}/suspend"),
                        Some(json!({})),
                    )
                    .await?;
                    eprintln!("account '{id}' suspended");
                }
                AccessCmd::Resume { id } => {
                    api.call(
                        Method::POST,
                        &format!("/access/accounts/{id}/resume"),
                        Some(json!({})),
                    )
                    .await?;
                    eprintln!("account '{id}' resumed");
                }
                AccessCmd::Remove {
                    id,
                    ban,
                    identity_file,
                } => {
                    let q = if *ban { "?ban=true" } else { "" };
                    let body = identity_file
                        .as_deref()
                        .map(|f| read_identity(f).map(|t| json!({ "login_identity": t.trim() })))
                        .transpose()?;
                    api.call(Method::DELETE, &format!("/access/accounts/{id}{q}"), body)
                        .await?;
                    eprintln!("account '{id}' removed");
                }
                AccessCmd::SetIdentity { id, identity_file } => {
                    let text = read_identity(identity_file)?;
                    let v = api
                        .call(
                            Method::POST,
                            &format!("/access/accounts/{id}/identity"),
                            Some(json!({ "login_identity": text.trim() })),
                        )
                        .await?;
                    if json_out {
                        print_json(&v);
                    } else {
                        eprintln!("identity of account '{id}' set");
                    }
                }
                AccessCmd::Unban { identity_file } => {
                    let text = read_identity(identity_file)?;
                    api.call(
                        Method::POST,
                        "/access/bans/unban",
                        Some(json!({ "login_identity": text.trim() })),
                    )
                    .await?;
                    eprintln!(
                        "ban removed; the address and its OIDC accounts are no longer banned"
                    );
                }
                AccessCmd::RevokeKey { id, key_id } => {
                    api.call(
                        Method::DELETE,
                        &format!("/access/accounts/{id}/keys/{key_id}"),
                        None,
                    )
                    .await?;
                    eprintln!("key revoked");
                }
                AccessCmd::Token {
                    command: AccessTokenCmd::Create { id },
                } => {
                    let v = api
                        .call(
                            Method::POST,
                            &format!("/access/accounts/{id}/tokens"),
                            Some(json!({})),
                        )
                        .await?;
                    if json_out {
                        print_json(&v);
                    } else {
                        eprintln!(
                            "token is valid once; transfer it to the small master out-of-band"
                        );
                        println!("{}", field(&v, "token"));
                    }
                }
                AccessCmd::Token {
                    command: AccessTokenCmd::Invalidate { id },
                } => {
                    let v = api
                        .call(
                            Method::DELETE,
                            &format!("/access/accounts/{id}/tokens"),
                            None,
                        )
                        .await?;
                    print_json(&v);
                }
            }
            return Ok(());
        }
        Command::Community {
            command: CommunityCmd::Status,
        } => api.call(Method::GET, "/community", None).await?,
        Command::Peer { command } => match command {
            PeerCmd::List => api.call(Method::GET, "/peers", None).await?,
            PeerCmd::Show { id } => api.call(Method::GET, &format!("/peers/{id}"), None).await?,
            PeerCmd::Add {
                file,
                opts,
                disabled,
            } => {
                let mut body = peer_opts_body(opts)?;
                body.insert("offer".into(), read_text(file)?.trim().into());
                if *disabled {
                    body.insert("enabled".into(), false.into());
                }
                api.call(Method::POST, "/peers", Some(Value::Object(body)))
                    .await?
            }
            PeerCmd::Update {
                id,
                endpoint,
                tls_server_name,
                opts,
            } => {
                let mut body = peer_opts_body(opts)?;
                if let Some(e) = endpoint {
                    body.insert("endpoint".into(), e.clone().into());
                }
                if let Some(n) = tls_server_name {
                    body.insert("tls_server_name".into(), n.clone().into());
                }
                api.call(
                    Method::PUT,
                    &format!("/peers/{id}"),
                    Some(Value::Object(body)),
                )
                .await?
            }
            PeerCmd::Remove { id, keep_key } => {
                let q = if *keep_key { "?keep_key=true" } else { "" };
                api.call(Method::DELETE, &format!("/peers/{id}{q}"), None)
                    .await?;
                if *keep_key {
                    eprintln!("peer '{id}' removed; its key was kept (not revoked)");
                } else {
                    eprintln!("peer '{id}' removed; its key is on the revocation list");
                }
                return Ok(());
            }
            PeerCmd::Dispute {
                id,
                target,
                decision_id,
                reason,
            } => {
                api.call(
                    Method::POST,
                    &format!("/peers/{id}/dispute"),
                    Some(json!({
                        "target": target,
                        "community_decision_id": decision_id,
                        "reason": reason,
                    })),
                )
                .await?;
                eprintln!("dispute sent to '{id}'");
                return Ok(());
            }
            PeerCmd::Withdraw { id } => {
                let v = api
                    .call(Method::POST, &format!("/peers/{id}/withdraw"), None)
                    .await?;
                eprintln!(
                    "peer '{id}': {} decision(s) withdrawn",
                    field(&v, "withdrawn")
                );
                return Ok(());
            }
            PeerCmd::Disable { id } | PeerCmd::Enable { id } => {
                let enabled = matches!(command, PeerCmd::Enable { .. });
                api.call(
                    Method::PUT,
                    &format!("/peers/{id}/enabled"),
                    Some(json!({ "enabled": enabled })),
                )
                .await?;
                eprintln!(
                    "peer '{id}' {}",
                    if enabled { "enabled" } else { "disabled" }
                );
                return Ok(());
            }
        },
        Command::ApiToken { command } => match command {
            ApiTokenCmd::List => api.call(Method::GET, "/api-tokens", None).await?,
            ApiTokenCmd::Create {
                name,
                role,
                scope,
                ttl,
            } => {
                let role = match role {
                    RoleArg::Viewer => "viewer",
                    RoleArg::Operator => "operator",
                    RoleArg::Admin => "admin",
                };
                let v = api
                    .call(
                        Method::POST,
                        "/api-tokens",
                        Some(json!({ "name": name, "role": role, "scope": scope, "ttl_secs": secs(*ttl) })),
                    )
                    .await?;
                if json_out {
                    print_json(&v);
                } else {
                    eprintln!("the token is shown only once");
                    println!("{}", field(&v, "token"));
                }
                return Ok(());
            }
            ApiTokenCmd::Revoke { token_id } => {
                api.call(Method::DELETE, &format!("/api-tokens/{token_id}"), None)
                    .await?;
                eprintln!("token revoked");
                return Ok(());
            }
        },
        Command::User { command } => {
            match command {
                UserCmd::List => api.call(Method::GET, "/users", None).await?,
                UserCmd::Create {
                    name,
                    role,
                    scope,
                    password_file,
                } => {
                    let role = match role {
                        RoleArg::Viewer => "viewer",
                        RoleArg::Operator => "operator",
                        RoleArg::Admin => "admin",
                    };
                    checked_user_name(name)?;
                    let password = first_line(read_secret_text(password_file)?);
                    #[derive(Serialize)]
                    struct CreateUser<'a> {
                        name: &'a str,
                        password: &'a str,
                        role: &'a str,
                        scope: &'a str,
                    }
                    let mut body = Zeroizing::new(Vec::new());
                    serde_json::to_writer(
                        &mut *body,
                        &CreateUser {
                            name,
                            password: &password,
                            role,
                            scope,
                        },
                    )?;
                    let v = api.call_secret(Method::POST, "/users", body).await?;
                    if json_out {
                        print_json(&v);
                    } else {
                        eprintln!("the totp secret is shown only once; add it to an authenticator app now");
                        println!("otpauth_uri: {}", field(&v, "totp_uri"));
                        println!("totp_secret: {}", field(&v, "totp_secret"));
                    }
                    return Ok(());
                }
                UserCmd::Delete { name } => {
                    checked_user_name(name)?;
                    api.call(Method::DELETE, &format!("/users/{name}"), None)
                        .await?;
                    eprintln!("user '{name}' deleted");
                    return Ok(());
                }
                UserCmd::Disable { name } | UserCmd::Enable { name } => {
                    checked_user_name(name)?;
                    let disabled = matches!(command, UserCmd::Disable { .. });
                    api.call(
                        Method::PUT,
                        &format!("/users/{name}/disabled"),
                        Some(json!({ "disabled": disabled })),
                    )
                    .await?;
                    eprintln!(
                        "user '{name}' {}",
                        if disabled { "disabled" } else { "enabled" }
                    );
                    return Ok(());
                }
            }
        }
    };
    if json_out {
        print_json(&v);
        return Ok(());
    }
    print_table(command, &mut v)
}

fn print_table(command: &Command, v: &mut Value) -> anyhow::Result<()> {
    match command {
        Command::Zone {
            command: ZoneCmd::List,
        } => print!(
            "{}",
            table(
                &["ZONE", "DRY-RUN", "DRY-RUN-UNTIL", "VERSION"],
                &rows(v, |z| vec![
                    field(z, "zone_id"),
                    field(z, "dry_run"),
                    time_field(z, "dry_run_until"),
                    field(z, "version"),
                ])
            )
        ),
        Command::Zone {
            command: ZoneCmd::Create { .. },
        } => println!("zone '{}' created", field(v, "zone_id")),
        Command::Client {
            command: ClientCmd::List { .. },
        } => print!(
            "{}",
            table(
                &[
                    "ID",
                    "KIND",
                    "STATUS",
                    "TRUST",
                    "DRY-RUN",
                    "LAST-SEEN",
                    "ADDR"
                ],
                &rows(v, |c| vec![
                    field(c, "client_id"),
                    field(c, "kind"),
                    field(c, "status"),
                    c["trust"]
                        .as_f64()
                        .map_or("-".into(), |t| format!("{t:.2}")),
                    field(c, "dry_run"),
                    time_field(c, "last_seen"),
                    field(c, "last_addr"),
                ])
            )
        ),
        Command::Client {
            command: ClientCmd::Show { .. },
        } => print!("{}", client_show(v)),
        Command::Decision {
            command: DecisionCmd::List { .. },
        } => {
            print!("{}", decisions_table(&v["decisions"]));
            if let Some(n) = v["next_after_version"].as_u64() {
                eprintln!("more results: --after-version {n}");
            }
        }
        Command::Decision {
            command: DecisionCmd::Block { .. },
        } => {
            print!("{}", decisions_table(&v["decisions"]));
            if let Some(a) = v["cut_out"].as_array().filter(|a| !a.is_empty()) {
                println!(
                    "cut out (protected): {}",
                    a.iter()
                        .filter_map(Value::as_str)
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
        }
        Command::Decision {
            command: DecisionCmd::Allow { .. },
        } => {
            print!("{}", decisions_table(&json!([v["decision"].clone()])));
            let n = v["removed_blocks"].as_array().map_or(0, Vec::len);
            println!("removed blocks: {n}");
        }
        Command::KnownService {
            command: KnownServiceCmd::List,
        } => {
            print!(
                "{}",
                table(
                    &[
                        "NAME",
                        "SCOPE",
                        "ENTRIES",
                        "LAST-SUCCESS",
                        "LAST-ERROR",
                        "PENDING"
                    ],
                    &rows(v, |s| vec![
                        field(s, "name"),
                        field(s, "scope"),
                        field(s, "entries"),
                        time_field(s, "last_success_at"),
                        field(s, "last_error"),
                        s["pending"].as_object().map_or("-".into(), |p| format!(
                            "{} entries, +{} -{}, hash {}",
                            p.get("entries").and_then(Value::as_u64).unwrap_or_default(),
                            p.get("added_count")
                                .and_then(Value::as_u64)
                                .unwrap_or_default(),
                            p.get("removed_count")
                                .and_then(Value::as_u64)
                                .unwrap_or_default(),
                            p.get("hash").and_then(Value::as_str).unwrap_or_default(),
                        )),
                    ])
                )
            );
            print!("{}", known_pending_text(v));
        }
        Command::Allowlist { .. } => {
            for e in v["entries"]
                .as_array()
                .into_iter()
                .flatten()
                .filter_map(Value::as_str)
            {
                println!("{e}");
            }
        }
        Command::Stats { .. } => {
            println!("zone: {}", field(v, "zone_id"));
            println!(
                "clients: {} active, {} pending, {} suspended",
                field(&v["clients"], "active"),
                field(&v["clients"], "pending"),
                field(&v["clients"], "suspended")
            );
            println!(
                "decisions: {} active ({} block, {} allow, {} admin-wide)",
                field(&v["decisions"], "total"),
                field(&v["decisions"], "block"),
                field(&v["decisions"], "allow"),
                field(&v["decisions"], "admin_wide")
            );
            if v["top_targets"].as_array().is_some_and(|a| !a.is_empty()) {
                println!("\ntop targets:");
                print!(
                    "{}",
                    table(
                        &["TARGET", "SCORE", "EXPIRES", "SCENARIOS"],
                        &rows(&v["top_targets"], |t| vec![
                            field(t, "target"),
                            t["score"]
                                .as_f64()
                                .map_or("-".into(), |s| format!("{s:.1}")),
                            time_field(t, "expires_at_ms"),
                            t["scenarios"].as_array().map_or(String::new(), |a| a
                                .iter()
                                .filter_map(Value::as_str)
                                .collect::<Vec<_>>()
                                .join(",")),
                        ])
                    )
                );
            }
            println!(
                "\nsignals since {} (in-memory, max 24h): {}",
                v["since_ms"].as_i64().map_or("-".into(), fmt_ms),
                field(v, "signals_total")
            );
            print!(
                "{}",
                table(
                    &["CLIENT", "SCENARIO", "COUNT"],
                    &rows(&v["signals"], |s| vec![
                        field(s, "client_id"),
                        field(s, "scenario"),
                        field(s, "count")
                    ])
                )
            );
        }
        Command::Audit { .. } => {
            print!(
                "{}",
                table(
                    &["ID", "TIME", "ACTOR", "ACTION", "TARGET"],
                    &rows(&v["events"], |e| vec![
                        field(e, "id"),
                        time_field(e, "at"),
                        field(e, "actor"),
                        field(e, "action"),
                        field(e, "target"),
                    ])
                )
            );
            if let Some(n) = v["next_before_id"].as_i64() {
                eprintln!("more results: --before-id {n}");
            }
        }
        Command::Peer {
            command: PeerCmd::List,
        } => print!(
            "{}",
            table(
                &[
                    "PEER",
                    "ROLE",
                    "TRUST",
                    "SEND",
                    "RECEIVE",
                    "CANARY",
                    "ENABLED",
                    "CONNECTED",
                    "ENDPOINT"
                ],
                &rows(v, |p| vec![
                    field(p, "peer_id"),
                    field(p, "role"),
                    field(p, "trust_level"),
                    field(p, "send_enabled"),
                    field(p, "receive_mode"),
                    field(p, "canary"),
                    field(p, "enabled"),
                    field(p, "connected"),
                    field(p, "endpoint"),
                ])
            )
        ),
        Command::Peer {
            command: PeerCmd::Add { .. },
        } => {
            println!("peer '{}' imported", field(v, "peer_id"));
            print_peer_fingerprints(v);
            eprintln!(
                "verify the fingerprints with the operator of the other master out-of-band; \
                 remove the peer if they differ"
            );
        }
        Command::Peer {
            command: PeerCmd::Show { .. } | PeerCmd::Update { .. },
        } => {
            for key in [
                "peer_id",
                "endpoint",
                "tls_server_name",
                "operator_id",
                "canary",
                "role",
                "trust_level",
                "trust_score",
                "send_enabled",
                "receive_mode",
                "enabled",
                "connected",
                "out_seq",
                "in_seq",
            ] {
                println!("{key}: {}", field(v, key));
            }
            println!("created_at: {}", time_field(v, "created_at"));
            println!("active_applied: {}", field(v, "active_applied"));
            println!("active_observed: {}", field(v, "active_observed"));
            println!("decision_results: {}", v["decision_results"]);
            for key in ["accept_policy", "forward_policy", "rate_limits"] {
                println!("{key}: {}", v[key]);
            }
            print_peer_fingerprints(v);
        }
        Command::Community {
            command: CommunityCmd::Status,
        } => {
            println!("enabled: {}", field(v, "enabled"));
            println!("candidates:");
            print!(
                "{}",
                table(
                    &["TARGET", "VOTERS", "WEIGHT"],
                    &rows(&v["candidates"], |c| vec![
                        field(c, "target"),
                        field(c, "voters"),
                        field(c, "weight"),
                    ])
                )
            );
            println!("decisions:");
            print!(
                "{}",
                table(
                    &[
                        "TARGET",
                        "STATE",
                        "CONFIDENCE",
                        "CANARY-UNTIL",
                        "PAUSED-UNTIL",
                        "DISPUTES",
                        "CONFIRMS",
                        "OBSERVE-ID",
                        "BLOCK-ID"
                    ],
                    &rows(&v["decisions"], |d| vec![
                        field(d, "target"),
                        field(d, "state"),
                        field(d, "confidence"),
                        time_field(d, "canary_until"),
                        time_field(d, "paused_until"),
                        d["disputes"].as_array().map_or(0, Vec::len).to_string(),
                        field(d, "confirmations"),
                        field(d, "observe_id"),
                        field(d, "block_id"),
                    ])
                )
            );
        }
        Command::ApiToken {
            command: ApiTokenCmd::List,
        } => print!(
            "{}",
            table(
                &[
                    "TOKEN-ID",
                    "NAME",
                    "ROLE",
                    "SCOPE",
                    "EXPIRES",
                    "LAST-USED",
                    "REVOKED"
                ],
                &rows(v, |t| vec![
                    field(t, "token_id"),
                    field(t, "name"),
                    field(t, "role"),
                    field(t, "scope"),
                    time_field(t, "expires_at"),
                    time_field(t, "last_used_at"),
                    time_field(t, "revoked_at"),
                ])
            )
        ),
        Command::User {
            command: UserCmd::List,
        } => print!(
            "{}",
            table(
                &["NAME", "ROLE", "SCOPE", "LAST-LOGIN", "STATUS"],
                &rows(v, |u| vec![
                    field(u, "name"),
                    field(u, "role"),
                    field(u, "scope"),
                    time_field(u, "last_login"),
                    if u["disabled"] == true {
                        "disabled".to_owned()
                    } else {
                        "active".to_owned()
                    },
                ])
            )
        ),
        _ => bail!("internal error: no output format"),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_oversized_identity_is_rejected_from_stdin_and_from_a_file() {
        let max = MAX_IDENTITY_BYTES as usize;
        assert!(read_capped_identity(&b"a".repeat(max)[..], "stdin").is_ok());
        let err = read_capped_identity(&b"a".repeat(max + 1)[..], "stdin").unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");

        let path = std::env::temp_dir().join(format!("swb-identity-test-{}", std::process::id()));
        std::fs::write(&path, "a".repeat(max + 1)).unwrap();
        let res = read_identity(&path);
        std::fs::remove_file(&path).unwrap();
        let err = res.unwrap_err();
        assert!(err.to_string().contains("larger than"), "{err}");
    }

    #[test]
    fn user_names_follow_the_master_rule() {
        for ok in ["a", "alice.b_c-1", &"a".repeat(64)] {
            assert!(checked_user_name(ok).is_ok(), "{ok}");
        }
        for bad in [
            "",
            "Alice",
            "a b",
            "a/b",
            "a?b",
            "a%2fb",
            "../x",
            ".",
            "..",
            &"a".repeat(65),
        ] {
            assert!(checked_user_name(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn first_line_strips_line_endings() {
        for (input, want) in [
            ("secret\n", "secret"),
            ("secret\r\nmore", "secret"),
            ("secret", "secret"),
            ("", ""),
        ] {
            assert_eq!(&*first_line(Zeroizing::new(input.to_owned())), want);
        }
    }

    #[cfg(unix)]
    #[test]
    fn password_files_must_be_private() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("swb-cli-pw-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("pw");
        std::fs::write(&path, "correct horse battery\n").unwrap();
        for (mode, ok) in [
            (0o600, true),
            (0o400, true),
            (0o640, false),
            (0o644, false),
            (0o660, false),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            let got = read_secret_text(&path);
            assert_eq!(got.is_ok(), ok, "{mode:o}");
            if ok {
                assert_eq!(&*first_line(got.unwrap()), "correct horse battery");
            }
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod client_show_tests {
    use super::*;

    fn client_with_report() -> Value {
        json!({
            "client_id": "c1",
            "kind": "client",
            "status": "active",
            "trust": 1.5,
            "dry_run": false,
            "last_seen": null,
            "last_addr": "192.0.2.7",
            "enforcer_unreachable": false,
            "enforcer_report": {
                "report_time_ms": 1_700_000_000_000i64,
                "received_at_ms": 1_700_000_001_000i64,
                "counters": { "immediate_blocked": 4, "rejected_entries": 2 },
                "state": {
                    "backend": "nftables",
                    "dry_run_active": true,
                    "list_version": 9,
                    "fallback_active": false,
                    "list_expired": true
                },
                "cases": [{
                    "kind": "rejected_budget",
                    "target": "198.51.100.0/24",
                    "decision_id": "0909090909090909090909090909090909",
                    "time_ms": 1_700_000_000_000i64
                }]
            }
        })
    }

    #[test]
    fn client_show_prints_the_report_counters_state_and_cases() {
        let text = client_show(&client_with_report());
        assert!(text.contains("client:      c1"), "{text}");
        assert!(text.contains("unreachable at last heartbeat: no"), "{text}");
        assert!(text.contains("backend nftables"), "{text}");
        assert!(text.contains("dry-run true"), "{text}");
        assert!(text.contains("list-version 9"), "{text}");
        assert!(text.contains("list-expired true"), "{text}");
        assert!(text.contains("immediate_blocked"), "{text}");
        assert!(text.contains("rejected_entries"), "{text}");
        assert!(text.contains("cases (1, oldest first):"), "{text}");
        assert!(text.contains("rejected_budget"), "{text}");
        assert!(text.contains("198.51.100.0/24"), "{text}");
    }

    #[test]
    fn client_show_without_report_says_why() {
        let v = json!({
            "client_id": "c2",
            "kind": "client",
            "status": "active",
            "trust": 1.0,
            "dry_run": false,
            "last_seen": null,
            "last_addr": null,
            "enforcer_report": null,
            "enforcer_unreachable": true
        });
        let text = client_show(&v);
        assert!(text.contains("no report"), "{text}");
        assert!(text.contains("unreachable at the last heartbeat"), "{text}");
        assert!(!text.contains("cases ("), "{text}");
    }
}
