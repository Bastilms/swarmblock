//! Docker-Quelle im Daemon: liest die vom `docker-reader`-Prozess
//! weitergereichten Logzeilen über einen lokalen Unix-Socket.
//!
//! Der Daemon hat nie Zugriff auf den Docker-Socket. Der Reader-Prozess
//! (siehe [`crate::docker_reader`]) lauscht; dieser Client verbindet sich,
//! prüft per `SO_PEERCRED`, dass der Peer dem konfigurierten Reader-Benutzer
//! gehört, und liest Rahmen (`u32` Big-Endian Länge + JSON, Limit
//! [`MAX_FRAME`]). Rahmen mit unbekannter Quelle, ungültigen Feldern oder
//! Steuerzeichen im Text werden verworfen; ein zu großer oder nicht
//! dekodierbarer Rahmen beendet die Verbindung. Der Daemon liest nur so
//! schnell, wie die Erkennung die Zeilen abnimmt (Backpressure bis in den
//! Reader).
//!
//! Jede Zeile trägt den Docker-Zeitstempel (`ts_ms`). Er gilt als Ereigniszeit
//! (nicht die Empfangszeit), damit nach einem Stau oder Neustart alte Zeilen
//! nicht als gleichzeitig gewertet werden; Zeilen älter als `max_line_age`
//! werden verworfen und gezählt, Zeitstempel weiter als 60 s in der Zukunft
//! durch die Empfangszeit ersetzt.
//!
//! Die Quellkennung ist `docker:<source_name>` (eigene Szenario-Quellart),
//! die Vertrauensstufe immer [`SourceTrust::Container`].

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

/// Größter Rahmen zwischen Reader und Daemon (Nutzdaten in Bytes).
pub const MAX_FRAME: usize = 64 * 1024;
/// Längste Logzeile (Text) auf diesem Weg.
pub const MAX_LINE_LEN: usize = 8192;

/// Eine Logzeile auf dem Reader-Socket (JSON).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WireLine {
    /// Logischer Quellname (aus der Konfiguration, nicht vom Container).
    pub src: String,
    /// Containername.
    pub ctr: String,
    /// `stdout` oder `stderr`.
    pub stream: String,
    /// Text ohne Zeilenende.
    pub msg: String,
    /// Zeitstempel der Zeile laut Docker (Unix-Zeit in Millisekunden).
    pub ts_ms: i64,
}

/// Grund, aus dem eine [`WireLine`] nicht zur Logzeile wird.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LineDrop {
    /// Quelle, Felder oder Text nicht zulässig.
    Invalid,
    /// Älter als das Höchstalter.
    TooOld,
}

/// Konfiguration der Docker-Quelle im Daemon.
#[derive(Debug, Clone)]
pub struct DockerSourceConfig {
    /// Socket des Reader-Prozesses.
    pub socket: PathBuf,
    /// UID, der der Reader-Prozess gehören muss.
    pub reader_uid: u32,
    /// Erlaubte logische Quellnamen (aus der Konfiguration).
    pub sources: BTreeSet<String>,
    /// Höchstalter einer Zeile nach ihrem Docker-Zeitstempel.
    pub max_line_age: Duration,
}

fn valid_container_label(s: &str) -> bool {
    !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control)
}

impl WireLine {
    /// Wandelt in eine [`LogLine`] mit dem Docker-Zeitstempel als Ereigniszeit
    /// (siehe [`effective_time`]); `now` ist die Empfangszeit.
    ///
    /// # Errors
    ///
    /// [`LineDrop::Invalid`], wenn Quelle oder Felder nicht zulässig sind,
    /// [`LineDrop::TooOld`], wenn die Zeile älter als `max_age` ist.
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

/// Läuft bis `shutdown` oder bis `tx` geschlossen ist; verbindet sich mit
/// exponentiellem Backoff (1 s bis 30 s) neu.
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
        // Innerhalb des Fensters: Originalzeit (hier 2 Minuten alt).
        let l = at(-120).into_log_line(&allowed(), now, AGE).unwrap();
        assert_eq!(l.received_at.unix_timestamp(), now.unix_timestamp() - 120);
        assert_eq!(l.received_at.millisecond(), 250);
        // Älter als das Fenster: verworfen.
        assert_eq!(
            at(-601).into_log_line(&allowed(), now, AGE).unwrap_err(),
            LineDrop::TooOld
        );
        // Weit in der Zukunft: Empfangszeit.
        let l = at(3600).into_log_line(&allowed(), now, AGE).unwrap();
        assert_eq!(l.received_at, now);
        // Unsinnige Zeitstempel sind ungültig, nicht panisch.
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
