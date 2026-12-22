//! `status` command: one read-only status request to the enforcer.
//!
//! The request goes to `enforcer_socket` of the client configuration, the same
//! socket the daemon uses. The enforcer admits only its configured peer user
//! (`ipc.peer_uid`, optionally `ipc.peer_gid`); any other peer, root included,
//! is disconnected without an answer. The command therefore reports that case
//! and names the service user to run it as.

use std::fmt::Write as _;
use std::path::Path;
use std::time::Duration;

use prost::Message;
use serde_json::{json, Value};
use tokio::net::UnixStream;

use crate::config::ClientConfig;
use crate::error::{ClientError, Result};
use crate::ipc::{
    self, Counters, DryRunSourceKind, ListState, Outcome, Request, Response, StatusInfo,
};

/// Time limit for the whole status request.
pub const STATUS_TIMEOUT: Duration = Duration::from_secs(5);

/// Answer of the enforcer to a status request.
#[derive(Debug, Clone, PartialEq)]
pub struct StatusReply {
    /// Status of the enforcer.
    pub status: StatusInfo,
    /// Counters sent with the status (`None` if the enforcer sent none).
    pub counters: Option<Counters>,
}

/// Replaces control characters by `\u{..}` so that values from the enforcer
/// cannot change the terminal output.
#[must_use]
pub fn escape_control(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if c.is_control() {
            let _ = write!(out, "\\u{{{:x}}}", c as u32);
        } else {
            out.push(c);
        }
    }
    out
}

fn connect_error(
    socket: &Path,
    e: &std::io::Error,
    service_user: &str,
    config: &Path,
) -> ClientError {
    match e.kind() {
        std::io::ErrorKind::PermissionDenied => ClientError::Ipc(format!(
            "no access to the enforcer socket {}; run this command as the service user: \
             sudo -u {service_user} swarmblock-client status --config {}",
            socket.display(),
            config.display()
        )),
        _ => ClientError::Ipc(format!(
            "cannot reach the enforcer at {}: {e}; check that the enforcer service is running",
            socket.display()
        )),
    }
}

fn refused_error(socket: &Path, service_user: &str, config: &Path) -> ClientError {
    ClientError::Ipc(format!(
        "the enforcer at {} closed the connection without an answer; it admits only its \
         configured peer user, so run this command as the service user: \
         sudo -u {service_user} swarmblock-client status --config {}",
        socket.display(),
        config.display()
    ))
}

/// Sends one status request to the enforcer and returns its answer.
///
/// `service_user` and `config` are only used in the error messages that tell the
/// administrator which user to run the command as.
pub async fn fetch(socket: &Path, service_user: &str, config: &Path) -> Result<StatusReply> {
    let exchange = async {
        let mut stream = UnixStream::connect(socket)
            .await
            .map_err(|e| connect_error(socket, &e, service_user, config))?;
        ipc::write_frame(&mut stream, &Request::status().encode_to_vec())
            .await
            .map_err(|_| refused_error(socket, service_user, config))?;
        // A peer the enforcer does not admit is disconnected: depending on timing the
        // client sees a clean end of stream or a reset, both mean "no answer".
        let body = match ipc::read_frame(&mut stream, ipc::DEFAULT_MAX_FRAME_BYTES).await {
            Ok(Some(body)) => body,
            Ok(None) | Err(ipc::FrameError::Io(_) | ipc::FrameError::Truncated) => {
                return Err(refused_error(socket, service_user, config));
            }
            Err(e @ ipc::FrameError::TooLarge { .. }) => {
                return Err(ClientError::Ipc(format!(
                    "bad answer from the enforcer: {e}"
                )));
            }
        };
        let resp = Response::decode(body.as_slice())
            .map_err(|e| ClientError::Ipc(format!("bad response: {e}")))?;
        reply_from(resp)
    };
    tokio::time::timeout(STATUS_TIMEOUT, exchange)
        .await
        .map_err(|_| {
            ClientError::Ipc(format!(
                "the enforcer at {} did not answer within {} s",
                socket.display(),
                STATUS_TIMEOUT.as_secs()
            ))
        })?
}

fn reply_from(resp: Response) -> Result<StatusReply> {
    let outcome = resp.outcome();
    if outcome != Outcome::Applied {
        return Err(ClientError::Ipc(format!(
            "the enforcer refused the status request ({outcome:?}): {}",
            escape_control(&resp.detail)
        )));
    }
    let status = resp
        .status
        .ok_or_else(|| ClientError::Ipc("the enforcer answer contains no status".into()))?;
    Ok(StatusReply {
        status,
        counters: resp.counters,
    })
}

/// Entry point of the command: loads the configuration, asks the enforcer and
/// returns the text to print (text, or one JSON object with `json`).
pub async fn run(config: &Path, json: bool) -> Result<String> {
    let cfg = ClientConfig::load(config)?;
    let reply = fetch(&cfg.enforcer_socket, &cfg.service_user, config).await?;
    if json {
        Ok(format!("{}\n", render_json(&reply)))
    } else {
        Ok(render_text(&reply))
    }
}

/// Name of a dry-run source.
fn dry_run_source_name(value: i32) -> String {
    match DryRunSourceKind::try_from(value) {
        Ok(DryRunSourceKind::Local) => "local".into(),
        Ok(DryRunSourceKind::MasterGlobal) => "master-global".into(),
        Ok(DryRunSourceKind::Zone) => "zone".into(),
        Ok(DryRunSourceKind::Target) => "target".into(),
        Ok(DryRunSourceKind::AwaitingControl) => "awaiting-control".into(),
        Ok(DryRunSourceKind::Unspecified) => "unspecified".into(),
        Err(_) => format!("unknown({value})"),
    }
}

/// Name of the blocklist state.
fn list_state_name(value: i32) -> String {
    match ListState::try_from(value) {
        Ok(ListState::Empty) => "empty".into(),
        Ok(ListState::Valid) => "valid".into(),
        Ok(ListState::Expired) => "expired".into(),
        Err(_) => format!("unknown({value})"),
    }
}

/// Alarms: (key in JSON, text in the report, active).
fn alarms(s: &StatusInfo) -> [(&'static str, &'static str, bool); 4] {
    [
        (
            "dry_run_control_expired",
            "dry-run control information expired (master unreachable)",
            s.dry_run_control_expired,
        ),
        (
            "dry_run_max_duration_reached",
            "dry run ended by the maximum duration",
            s.dry_run_max_duration_reached,
        ),
        (
            "fallback_active",
            "fallback: the most recent valid state is enforced",
            s.fallback_active,
        ),
        (
            "blocklist_expired",
            "blocklist expired",
            s.list_state == ListState::Expired as i32,
        ),
    ]
}

/// Every counter with its name, in the order of the message.
fn counter_fields(c: &Counters) -> [(&'static str, u64); 18] {
    [
        ("immediate_blocked", c.immediate_blocked),
        ("immediate_rejected_invalid", c.immediate_rejected_invalid),
        (
            "immediate_rejected_protected",
            c.immediate_rejected_protected,
        ),
        ("immediate_rejected_limit", c.immediate_rejected_limit),
        ("would_block_total", c.would_block_total),
        ("would_block_current", c.would_block_current),
        ("would_reject_total", c.would_reject_total),
        ("cut_entries", c.cut_entries),
        ("rejected_entries", c.rejected_entries),
        ("rejected_wide_blocks", c.rejected_wide_blocks),
        ("evicted_set_entries", c.evicted_set_entries),
        ("set_entries", c.set_entries),
        ("forwards_accepted", c.forwards_accepted),
        ("forwards_rejected", c.forwards_rejected),
        ("discarded_entries", c.discarded_entries),
        ("receiver_evicted", c.receiver_evicted),
        ("sync_errors", c.sync_errors),
        ("peers_rejected", c.peers_rejected),
    ]
}

/// Human-readable report. Strings from the enforcer are escaped.
#[must_use]
pub fn render_text(reply: &StatusReply) -> String {
    let s = &reply.status;
    let mut out = String::new();
    let _ = writeln!(out, "backend: {}", escape_control(&s.backend));
    let _ = writeln!(
        out,
        "dry run: {}",
        if s.dry_run_active {
            "active"
        } else {
            "inactive"
        }
    );
    let sources: Vec<String> = s
        .dry_run_sources
        .iter()
        .map(|v| dry_run_source_name(*v))
        .collect();
    let _ = writeln!(
        out,
        "dry run sources: {}",
        if sources.is_empty() {
            "none".into()
        } else {
            sources.join(", ")
        }
    );
    let active: Vec<&str> = alarms(s)
        .iter()
        .filter(|(_, _, on)| *on)
        .map(|(_, text, _)| *text)
        .collect();
    if active.is_empty() {
        let _ = writeln!(out, "alarms: none");
    } else {
        let _ = writeln!(out, "alarms:");
        for text in active {
            let _ = writeln!(out, "  - {text}");
        }
    }
    let _ = writeln!(out, "blocklist state: {}", list_state_name(s.list_state));
    let _ = writeln!(out, "blocklist version: {}", s.list_version);
    let _ = writeln!(out, "local immediate blocks: {}", s.local_entries);
    let _ = writeln!(out, "protected entries: {}", s.protected_entries);
    if s.extra_protected.is_empty() {
        let _ = writeln!(out, "additionally protected master addresses: none");
    } else {
        let _ = writeln!(out, "additionally protected master addresses:");
        for addr in &s.extra_protected {
            let _ = writeln!(out, "  - {}", escape_control(addr));
        }
    }
    match &reply.counters {
        Some(c) => {
            let _ = writeln!(out, "counters:");
            for (name, value) in counter_fields(c) {
                let _ = writeln!(out, "  {name}: {value}");
            }
        }
        None => {
            let _ = writeln!(out, "counters: not reported");
        }
    }
    out
}

/// JSON object with stable field names (strings are escaped by the JSON encoder).
#[must_use]
pub fn render_json(reply: &StatusReply) -> Value {
    let s = &reply.status;
    let alarm_obj: serde_json::Map<String, Value> = alarms(s)
        .iter()
        .map(|(key, _, on)| ((*key).to_owned(), Value::Bool(*on)))
        .collect();
    let counters = match &reply.counters {
        Some(c) => Value::Object(
            counter_fields(c)
                .iter()
                .map(|(name, value)| ((*name).to_owned(), json!(value)))
                .collect(),
        ),
        None => Value::Null,
    };
    json!({
        "backend": s.backend,
        "dry_run": {
            "active": s.dry_run_active,
            "sources": s
                .dry_run_sources
                .iter()
                .map(|v| dry_run_source_name(*v))
                .collect::<Vec<_>>(),
        },
        "alarms": alarm_obj,
        "blocklist": {
            "state": list_state_name(s.list_state),
            "version": s.list_version,
        },
        "local_immediate_blocks": s.local_entries,
        "protected_entries": s.protected_entries,
        "additionally_protected_master_addresses": s.extra_protected,
        "counters": counters,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> StatusReply {
        StatusReply {
            status: StatusInfo {
                backend: "nft\x1b[31m".into(),
                dry_run_active: true,
                dry_run_sources: vec![
                    DryRunSourceKind::Zone as i32,
                    DryRunSourceKind::Local as i32,
                ],
                dry_run_control_expired: true,
                dry_run_max_duration_reached: false,
                list_state: ListState::Valid as i32,
                list_version: 7,
                local_entries: 2,
                protected_entries: 40,
                fallback_active: false,
                extra_protected: vec!["203.0.113.5/32".into(), "bad\nline\u{7}".into()],
                recent_cases: Vec::new(),
            },
            counters: Some(Counters {
                immediate_blocked: 3,
                set_entries: 9,
                peers_rejected: 1,
                ..Default::default()
            }),
        }
    }

    #[test]
    fn escapes_control_characters_only() {
        assert_eq!(escape_control("a\x1bb\n\u{7f}ü"), "a\\u{1b}b\\u{a}\\u{7f}ü");
        assert_eq!(escape_control("plain 192.0.2.1/32"), "plain 192.0.2.1/32");
    }

    #[test]
    fn text_report_has_all_fields_and_escapes_strings() {
        let text = render_text(&sample());
        assert!(text.contains("backend: nft\\u{1b}[31m\n"), "{text}");
        assert!(text.contains("dry run: active\n"));
        assert!(text.contains("dry run sources: zone, local\n"));
        assert!(text.contains("alarms:\n  - dry-run control information expired"));
        assert!(!text.contains("maximum duration"));
        assert!(text.contains("blocklist state: valid\n"));
        assert!(text.contains("blocklist version: 7\n"));
        assert!(text.contains("local immediate blocks: 2\n"));
        assert!(text.contains("protected entries: 40\n"));
        assert!(text.contains("  - 203.0.113.5/32\n"));
        assert!(text.contains("  - bad\\u{a}line\\u{7}\n"));
        assert!(text.contains("  immediate_blocked: 3\n"));
        assert!(text.contains("  set_entries: 9\n"));
        assert!(text.contains("  peers_rejected: 1\n"));
        // one alarm line, two address lines, 18 counter lines
        assert_eq!(text.matches("\n  ").count(), 1 + 2 + 18);
        assert!(!text.contains('\x1b'));
    }

    #[test]
    fn text_report_without_alarms_or_counters() {
        let mut reply = sample();
        reply.status.dry_run_active = false;
        reply.status.dry_run_sources.clear();
        reply.status.dry_run_control_expired = false;
        reply.status.extra_protected.clear();
        reply.counters = None;
        let text = render_text(&reply);
        assert!(text.contains("dry run: inactive\n"));
        assert!(text.contains("dry run sources: none\n"));
        assert!(text.contains("alarms: none\n"));
        assert!(text.contains("additionally protected master addresses: none\n"));
        assert!(text.contains("counters: not reported\n"));
    }

    #[test]
    fn json_report_has_stable_fields() {
        let v = render_json(&sample());
        assert_eq!(v["backend"], "nft\u{1b}[31m");
        assert_eq!(v["dry_run"]["active"], true);
        assert_eq!(v["dry_run"]["sources"], json!(["zone", "local"]));
        assert_eq!(v["alarms"]["dry_run_control_expired"], true);
        assert_eq!(v["alarms"]["dry_run_max_duration_reached"], false);
        assert_eq!(v["alarms"]["fallback_active"], false);
        assert_eq!(v["alarms"]["blocklist_expired"], false);
        assert_eq!(v["blocklist"]["state"], "valid");
        assert_eq!(v["blocklist"]["version"], 7);
        assert_eq!(v["local_immediate_blocks"], 2);
        assert_eq!(v["protected_entries"], 40);
        assert_eq!(
            v["additionally_protected_master_addresses"],
            json!(["203.0.113.5/32", "bad\nline\u{7}"])
        );
        assert_eq!(v["counters"]["immediate_blocked"], 3);
        assert_eq!(v["counters"]["peers_rejected"], 1);
        assert_eq!(
            v["counters"].as_object().map(serde_json::Map::len),
            Some(18)
        );
        // one line of JSON, control characters encoded by the JSON encoder
        let line = format!("{v}");
        assert!(!line.contains('\n'));
        assert!(!line.contains('\x1b'));
        assert!(line.contains("\\u001b"));
    }

    #[test]
    fn json_without_counters_is_null_and_unknown_enums_are_named() {
        let mut reply = sample();
        reply.counters = None;
        reply.status.list_state = 99;
        reply.status.dry_run_sources = vec![42];
        let v = render_json(&reply);
        assert!(v["counters"].is_null());
        assert_eq!(v["blocklist"]["state"], "unknown(99)");
        assert_eq!(v["dry_run"]["sources"], json!(["unknown(42)"]));
    }

    #[test]
    fn refused_outcome_is_an_error() {
        let resp = Response::simple(Outcome::RejectedInvalid, "bad\x07");
        let err = reply_from(resp).unwrap_err().to_string();
        assert!(err.contains("refused"), "{err}");
        assert!(err.contains("bad\\u{7}"), "{err}");
    }
}
