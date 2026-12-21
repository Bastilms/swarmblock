//! Log-Quellen: Dateien, journald, Syslog-TCP, Docker- und Kubernetes-Container.
//!
//! Container-Quellen (`docker`, `kubernetes`) liefern Zeilen mit der
//! Vertrauensstufe [`SourceTrust::Container`] (keine Sofortsperre) und der
//! Quellkennung `docker:<source_name>` bzw. `k8s:<source_name>`; `source_name`
//! kommt aus der Client-Konfiguration (`sources.docker`/`sources.kubernetes`).
//! Die Namensräume sind von `syslog:` getrennt, ein Syslog-Absender kann sich
//! nicht als Container ausgeben.

use std::collections::BTreeMap;
use std::io;
use std::time::Duration;

use time::OffsetDateTime;
use tokio::io::{AsyncBufRead, AsyncBufReadExt};

pub mod cri;
pub mod docker;
pub mod file;
pub mod journald;
pub mod kubernetes;
pub mod syslog;

/// Standard für das Höchstalter einer Container-Logzeile (Originalzeitstempel).
pub const DEFAULT_MAX_LINE_AGE: Duration = Duration::from_secs(600);
/// Höchstens so weit darf ein Originalzeitstempel in der Zukunft liegen.
const MAX_FUTURE_SKEW: time::Duration = time::Duration::seconds(60);

/// Zeit, mit der eine Zeile mit Originalzeitstempel (Docker, CRI) erkannt wird.
///
/// Der Originalzeitstempel gilt, damit nach einem Stau oder Neustart alte
/// Zeilen nicht als gleichzeitig gewertet werden (Burst-Fehlalarme). Liegt er
/// mehr als 60 s in der Zukunft (Uhrabweichung, gefälscht), gilt die
/// Empfangszeit `now`. Ist die Zeile älter als `max_age`, ist das Ergebnis
/// `None` (verwerfen und zählen).
#[must_use]
pub(crate) fn effective_time(
    original: OffsetDateTime,
    now: OffsetDateTime,
    max_age: Duration,
) -> Option<OffsetDateTime> {
    if original > now + MAX_FUTURE_SKEW {
        return Some(now);
    }
    let max_age = time::Duration::try_from(max_age).unwrap_or(time::Duration::MAX);
    if now - original > max_age {
        return None;
    }
    Some(original)
}

/// Vertrauensstufe einer Quelle.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTrust {
    /// Lokale, rechtegeprüfte Datei.
    LocalFile,
    /// Lokale Datei, die world-writable ist (reduziertes Vertrauen).
    LocalFileUntrusted,
    /// journald des Hosts.
    Journald,
    /// Syslog über TLS mit Client-Zertifikat des Absenders.
    SyslogTls,
    /// Syslog über Klartext-TCP.
    SyslogPlain,
    /// Container-Log (Docker, Kubernetes): der Inhalt stammt vom Container.
    Container,
}

impl SourceTrust {
    /// Ob Ereignisse dieser Quelle eine lokale Sofortsperre auslösen dürfen
    /// (5.5): nur `LocalFile`, `Journald`, `SyslogTls`.
    #[must_use]
    pub fn allows_immediate_block(self) -> bool {
        matches!(self, Self::LocalFile | Self::Journald | Self::SyslogTls)
    }
}

/// Eine Logzeile mit Herkunft.
#[derive(Debug, Clone)]
pub struct LogLine {
    /// Quellkennung: `file:<pfad>`, `journald:<unit>`, `syslog:<programm>`, `docker:<name>`, `k8s:<name>`.
    pub source_id: String,
    /// Text (ohne Zeilenende).
    pub text: String,
    /// Strukturierte Felder (journald; bei Syslog z. B. `sender`).
    pub fields: Option<BTreeMap<String, String>>,
    /// Empfangszeit.
    pub received_at: OffsetDateTime,
    /// Vertrauensstufe der Quelle.
    pub trust: SourceTrust,
}

/// Ergebnis von [`read_line_limited`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LineRead {
    /// Vollständige Zeile (ohne `\n`).
    Line(Vec<u8>),
    /// Zeile länger als das Limit; der Rest bis `\n` wurde verworfen.
    TooLong,
    /// Ende des Stroms (ein unvollständiger Rest wird verworfen).
    Eof,
}

/// Liest bis `\n` mit hartem Längenlimit (kein unbegrenztes Puffern).
pub(crate) async fn read_line_limited<R>(r: &mut R, max: usize) -> io::Result<LineRead>
where
    R: AsyncBufRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut too_long = false;
    loop {
        let chunk = r.fill_buf().await?;
        if chunk.is_empty() {
            return Ok(LineRead::Eof);
        }
        match chunk.iter().position(|b| *b == b'\n') {
            Some(i) => {
                if !too_long {
                    if buf.len() + i > max {
                        too_long = true;
                    } else {
                        buf.extend_from_slice(&chunk[..i]);
                    }
                }
                r.consume(i + 1);
                return Ok(if too_long {
                    LineRead::TooLong
                } else {
                    LineRead::Line(buf)
                });
            }
            None => {
                let n = chunk.len();
                if !too_long {
                    if buf.len() + n > max {
                        too_long = true;
                        buf.clear();
                    } else {
                        buf.extend_from_slice(chunk);
                    }
                }
                r.consume(n);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn limited_lines() {
        let data = b"abc\n0123456789\nok\npartial";
        let mut r = tokio::io::BufReader::with_capacity(4, &data[..]);
        assert_eq!(
            read_line_limited(&mut r, 5).await.unwrap(),
            LineRead::Line(b"abc".to_vec())
        );
        assert_eq!(
            read_line_limited(&mut r, 5).await.unwrap(),
            LineRead::TooLong
        );
        assert_eq!(
            read_line_limited(&mut r, 5).await.unwrap(),
            LineRead::Line(b"ok".to_vec())
        );
        assert_eq!(read_line_limited(&mut r, 5).await.unwrap(), LineRead::Eof);
    }

    #[test]
    fn effective_time_bounds_the_original_timestamp() {
        let now = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let age = Duration::from_secs(600);
        let at = |d: i64| now + time::Duration::seconds(d);
        // Original innerhalb des Fensters bleibt erhalten.
        assert_eq!(effective_time(at(-30), now, age), Some(at(-30)));
        assert_eq!(effective_time(at(-600), now, age), Some(at(-600)));
        // Zu alt: verwerfen.
        assert_eq!(effective_time(at(-601), now, age), None);
        // Leicht in der Zukunft: Original; weiter als 60 s: Empfangszeit.
        assert_eq!(effective_time(at(60), now, age), Some(at(60)));
        assert_eq!(effective_time(at(61), now, age), Some(now));
        assert_eq!(effective_time(at(86_400 * 365), now, age), Some(now));
    }

    #[test]
    fn immediate_block_trust() {
        assert!(SourceTrust::LocalFile.allows_immediate_block());
        assert!(SourceTrust::Journald.allows_immediate_block());
        assert!(SourceTrust::SyslogTls.allows_immediate_block());
        assert!(!SourceTrust::SyslogPlain.allows_immediate_block());
        assert!(!SourceTrust::Container.allows_immediate_block());
        assert!(!SourceTrust::LocalFileUntrusted.allows_immediate_block());
    }
}
