//! Log sources: files, journald, syslog TCP, Docker and Kubernetes containers.
//!
//! Container sources (`docker`, `kubernetes`) deliver lines with the
//! trust level [`SourceTrust::Container`] (no immediate block) and the
//! source identifier `docker:<source_name>` or `k8s:<source_name>`; `source_name`
//! comes from the client configuration (`sources.docker`/`sources.kubernetes`).
//! The namespaces are separate from `syslog:`, so a syslog sender cannot
//! pose as a container.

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

/// Default for the maximum age of a container log line (original timestamp).
pub const DEFAULT_MAX_LINE_AGE: Duration = Duration::from_secs(600);
/// At most this far may an original timestamp lie in the future.
const MAX_FUTURE_SKEW: time::Duration = time::Duration::seconds(60);

/// Time with which a line with an original timestamp (Docker, CRI) is assessed.
///
/// The original timestamp applies, so that after a backlog or restart old
/// lines are not counted as simultaneous (burst false alarms). If it lies
/// more than 60 s in the future (clock skew, forged), the receipt time
/// `now` applies. If the line is older than `max_age`, the result is
/// `None` (discard and count).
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

/// Trust level of a source.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SourceTrust {
    /// Local file, checked for permissions.
    LocalFile,
    /// Local file that is world-writable (reduced trust).
    LocalFileUntrusted,
    /// journald of the host.
    Journald,
    /// Syslog over TLS with the sender's client certificate.
    SyslogTls,
    /// Syslog over plaintext TCP.
    SyslogPlain,
    /// Container log (Docker, Kubernetes): the content comes from the container.
    Container,
}

impl SourceTrust {
    /// Whether events of this source may trigger a local immediate block
    /// (5.5): only `LocalFile`, `Journald`, `SyslogTls`.
    #[must_use]
    pub fn allows_immediate_block(self) -> bool {
        matches!(self, Self::LocalFile | Self::Journald | Self::SyslogTls)
    }
}

/// A log line with origin.
#[derive(Debug, Clone)]
pub struct LogLine {
    /// Source identifier: `file:<path>`, `journald:<unit>`, `syslog:<program>`, `docker:<name>`,
    /// `k8s:<name>`.
    pub source_id: String,
    /// Text (without line ending).
    pub text: String,
    /// Structured fields (journald; for syslog e.g. `sender`).
    pub fields: Option<BTreeMap<String, String>>,
    /// Empfangszeit.
    pub received_at: OffsetDateTime,
    /// Trust level of the source.
    pub trust: SourceTrust,
}

/// Result of [`read_line_limited`].
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum LineRead {
    /// Complete line (without `\n`).
    Line(Vec<u8>),
    /// Line longer than the limit; the rest up to `\n` was discarded.
    TooLong,
    /// End of the stream (an incomplete remainder is discarded).
    Eof,
}

/// Reads up to `\n` with a hard length limit (no unbounded buffering).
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
        // Original within the window is preserved.
        assert_eq!(effective_time(at(-30), now, age), Some(at(-30)));
        assert_eq!(effective_time(at(-600), now, age), Some(at(-600)));
        // Too old: discard.
        assert_eq!(effective_time(at(-601), now, age), None);
        // Slightly in the future: original; more than 60 s: receipt time.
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
