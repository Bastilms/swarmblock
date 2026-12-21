//! Docker source in the daemon: reads the log lines forwarded by the
//! `docker-reader` process over a local Unix socket.
//!
//! The daemon never has access to the Docker socket. The reader process
//! (see [`crate::docker_reader`]) listens; this client connects,
//! checks via `SO_PEERCRED` that the peer belongs to the configured reader user,
//! and reads frames (`u32` big-endian length + JSON, limit
//! [`MAX_FRAME`]). Frames with an unknown source, invalid fields or
//! control characters in the text are discarded; an oversized or undecodable
//! frame ends the connection. The daemon reads only as fast as
//! the detection consumes the lines (backpressure up to
//! Reader).
//!
//! Each line carries the Docker timestamp (`ts_ms`). It counts as the event time
//! (not the receipt time), so that after a backlog or restart old lines
//! are not counted as simultaneous; lines older than `max_line_age`
//! are discarded and counted; timestamps more than 60 s in the future are
//! replaced by the receipt time.
//!
//! The source identifier is `docker:<source_name>` (its own scenario source type),
//! the trust level is always [`SourceTrust::Container`].

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::net::UnixStream;
use tokio::sync::{mpsc, watch};
use tracing::{debug, warn};

use super::{effective_time, LogLine, SourceTrust};
use crate::ipc::{read_frame, FrameError};

/// Largest frame between reader and daemon (payload in bytes).
pub const MAX_FRAME: usize = 64 * 1024;
/// Longest log line (text) on this path.
pub const MAX_LINE_LEN: usize = 8192;

/// A log line on the reader socket (JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireLine {
    /// Logical source name (from the configuration, not from the container).
    pub src: String,
    /// Containername.
    pub ctr: String,
    /// `stdout` or `stderr`.
    pub stream: String,
    /// Text without line ending.
    pub msg: String,
    /// Timestamp of the line according to Docker (Unix time in milliseconds).
    pub ts_ms: i64,
}

/// Reason why a [`WireLine`] does not become a log line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineDrop {
    /// Source, fields or text not permitted.
    Invalid,
    /// Older than the maximum age.
    TooOld,
}

/// Configuration of the Docker source in the daemon.
#[derive(Debug, Clone)]
pub struct DockerSourceConfig {
    /// Socket of the reader process.
    pub socket: PathBuf,
    /// UID that the reader process must belong to.
    pub reader_uid: u32,
    /// Permitted logical source names (from the configuration).
    pub sources: BTreeSet<String>,
    /// Maximum age of a line according to its Docker timestamp.
    pub max_line_age: Duration,
}

fn valid_container_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

impl WireLine {
    /// Converts into a [`LogLine`] with the Docker timestamp as event time
    /// (see [`effective_time`]); `now` is the receipt time.
    ///
    /// # Errors
    ///
    /// [`LineDrop::Invalid`] if the source or fields are not permitted,
    /// [`LineDrop::TooOld`] if the line is older than `max_age`.
    pub fn into_log_line(
        self,
        allowed: &BTreeSet<String>,
        now: OffsetDateTime,
        max_age: Duration,
    ) -> Result<LogLine, LineDrop> {
        let stream_ok = matches!(self.stream.as_str(), "stdout" | "stderr");
        if !allowed.contains(&self.src)
            || !stream_ok
            || !valid_container_label(&self.ctr)
            || self.msg.len() > MAX_LINE_LEN
            || self.msg.bytes().any(|b| matches!(b, b'\n' | b'\r' | 0))
            || self.msg.is_empty()
        {
            return Err(LineDrop::Invalid);
        }
        let original = i128::from(self.ts_ms)
            .checked_mul(1_000_000)
            .and_then(|ns| OffsetDateTime::from_unix_timestamp_nanos(ns).ok())
            .ok_or(LineDrop::Invalid)?;
        let received_at = effective_time(original, now, max_age).ok_or(LineDrop::TooOld)?;
        Ok(LogLine {
            source_id: format!("docker:{}", self.src),
            text: self.msg,
            fields: Some(BTreeMap::from([
                ("container".to_owned(), self.ctr),
                ("stream".to_owned(), self.stream),
            ])),
            received_at,
            trust: SourceTrust::Container,
        })
    }
}

enum End {
    Shutdown,
    Closed,
}

async fn session(
    cfg: &DockerSourceConfig,
    tx: &mpsc::Sender<LogLine>,
    shutdown: &mut watch::Receiver<bool>,
    connected: &mut bool,
) -> Result<End, String> {
    let mut stream = UnixStream::connect(&cfg.socket)
        .await
        .map_err(|e| format!("cannot connect to {}: {e}", cfg.socket.display()))?;
    let cred = stream
        .peer_cred()
        .map_err(|e| format!("peer credentials unavailable: {e}"))?;
    if cred.uid() != cfg.reader_uid {
        return Err(format!(
            "reader socket is served by uid {} (expected {}); refusing",
            cred.uid(),
            cfg.reader_uid
        ));
    }
    *connected = true;
    let (mut dropped, mut dropped_old) = (0u64, 0u64);
    loop {
        let frame = tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return Ok(End::Shutdown);
                }
                continue;
            }
            f = read_frame(&mut stream, MAX_FRAME) => f,
        };
        let body = match frame {
            Ok(Some(b)) => b,
            Ok(None) => return Ok(End::Closed),
            Err(FrameError::Io(e)) => return Err(format!("read error: {e}")),
            Err(e) => return Err(e.to_string()),
        };
        let line = serde_json::from_slice::<WireLine>(&body)
            .map_err(|_| LineDrop::Invalid)
            .and_then(|w| {
                w.into_log_line(&cfg.sources, OffsetDateTime::now_utc(), cfg.max_line_age)
            });
        match line {
            Ok(l) => {
                if tx.send(l).await.is_err() {
                    return Ok(End::Shutdown);
                }
            }
            Err(LineDrop::Invalid) => {
                dropped += 1;
                if dropped.is_power_of_two() {
                    warn!(dropped, "docker reader: invalid line dropped");
                }
            }
            Err(LineDrop::TooOld) => {
                dropped_old += 1;
                if dropped_old.is_power_of_two() {
                    warn!(
                        dropped = dropped_old,
                        "docker reader: line older than max_line_age dropped"
                    );
                }
            }
        }
    }
}

/// Runs until `shutdown` or until `tx` is closed; reconnects with
/// exponential backoff (1 s to 30 s).
pub async fn run(
    cfg: DockerSourceConfig,
    tx: mpsc::Sender<LogLine>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut backoff = Duration::from_secs(1);
    loop {
        let mut connected = false;
        match session(&cfg, &tx, &mut shutdown, &mut connected).await {
            Ok(End::Shutdown) => return,
            Ok(End::Closed) => debug!("docker reader closed the connection"),
            Err(e) => warn!("docker source: {e}"),
        }
        if connected {
            backoff = Duration::from_secs(1);
        }
        tokio::select! {
            r = shutdown.changed() => {
                if r.is_err() || *shutdown.borrow() {
                    return;
                }
            }
            () = tokio::time::sleep(backoff) => {}
        }
        backoff = (backoff * 2).min(Duration::from_secs(30));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn allowed() -> BTreeSet<String> {
        ["nginx".to_owned()].into()
    }

    fn wire(src: &str, stream: &str, msg: &str) -> WireLine {
        WireLine {
            src: src.into(),
            ctr: "web".into(),
            stream: stream.into(),
            msg: msg.into(),
            ts_ms: OffsetDateTime::now_utc().unix_timestamp() * 1000,
        }
    }

    const AGE: Duration = Duration::from_secs(600);

    #[test]
    fn valid_line_becomes_container_log_line() {
        let l = wire("nginx", "stdout", "hello")
            .into_log_line(&allowed(), OffsetDateTime::now_utc(), AGE)
            .unwrap();
        assert_eq!(l.source_id, "docker:nginx");
        assert_eq!(l.trust, SourceTrust::Container);
        assert_eq!(l.fields.unwrap()["container"], "web");
    }

    #[test]
    fn invalid_lines_are_dropped() {
        let now = OffsetDateTime::now_utc();
        let a = allowed();
        let long = "x".repeat(MAX_LINE_LEN + 1);
        for w in [
            wire("other", "stdout", "x"),
            wire("nginx", "stdin", "x"),
            wire("nginx", "stdout", "a\nb"),
            wire("nginx", "stdout", "a\rb"),
            wire("nginx", "stdout", "a\0b"),
            wire("nginx", "stdout", ""),
            wire("nginx", "stdout", &long),
            WireLine {
                ctr: String::new(),
                ..wire("nginx", "stdout", "x")
            },
            WireLine {
                ctr: "a\nb".into(),
                ..wire("nginx", "stdout", "x")
            },
        ] {
            assert_eq!(
                w.clone().into_log_line(&a, now, AGE).unwrap_err(),
                LineDrop::Invalid,
                "{w:?}"
            );
        }
    }

    #[test]
    fn docker_timestamp_is_the_event_time_and_old_lines_are_dropped() {
        let now = OffsetDateTime::now_utc();
        let at = |secs: i64| WireLine {
            ts_ms: (now.unix_timestamp() + secs) * 1000 + 250,
            ..wire("nginx", "stdout", "x")
        };
        // Within the window: original time (here 2 minutes old).
        let l = at(-120).into_log_line(&allowed(), now, AGE).unwrap();
        assert_eq!(l.received_at.unix_timestamp(), now.unix_timestamp() - 120);
        assert_eq!(l.received_at.millisecond(), 250);
        // Older than the window: discarded.
        assert_eq!(
            at(-601).into_log_line(&allowed(), now, AGE).unwrap_err(),
            LineDrop::TooOld
        );
        // Far in the future: receipt time.
        let l = at(3600).into_log_line(&allowed(), now, AGE).unwrap();
        assert_eq!(l.received_at, now);
        // Nonsensical timestamps are invalid, not a panic.
        let bad = WireLine {
            ts_ms: i64::MAX,
            ..wire("nginx", "stdout", "x")
        };
        assert!(bad.into_log_line(&allowed(), now, AGE).is_err());
    }

    #[test]
    fn unknown_wire_fields_are_rejected() {
        let j = br#"{"src":"nginx","ctr":"w","stream":"stdout","msg":"x","ts_ms":1,"extra":1}"#;
        assert!(serde_json::from_slice::<WireLine>(j).is_err());
    }
}
