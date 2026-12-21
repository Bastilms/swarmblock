//! CRI log format (`/var/log/pods/.../<container>/<n>.log`).
//!
//! A line has the form `<RFC3339 timestamp> <stdout|stderr> <F|P> <text>`.
//! `P` marks a part of a long line (partial), `F` the end (full).
//! Parts are assembled per stream (`stdout`/`stderr`); the two
//! streams never mix. Lines that do not match the format
//! (including injected lines after a `\n` in the container text)
//! are discarded and never passed on as log lines. The length limit applies to the
//! assembled line; if it is longer, it is discarded up to the next
//! `F`.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Output stream of a container.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriStream {
    /// Standardausgabe.
    Stdout,
    /// Standardfehlerausgabe.
    Stderr,
}

impl CriStream {
    /// Name for fields (`stdout`/`stderr`).
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Stdout => "stdout",
            Self::Stderr => "stderr",
        }
    }

    fn index(self) -> usize {
        match self {
            Self::Stdout => 0,
            Self::Stderr => 1,
        }
    }
}

/// A parsed CRI line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriRecord<'a> {
    /// Timestamp of the line.
    pub timestamp: OffsetDateTime,
    /// Strom.
    pub stream: CriStream,
    /// `true` for `P` (the line continues).
    pub partial: bool,
    /// Text without header.
    pub message: &'a [u8],
}

/// Parses a CRI line (without `\n`); `None` on any deviation from the format.
#[must_use]
pub fn parse_line(line: &[u8]) -> Option<CriRecord<'_>> {
    let mut parts = line.splitn(4, |b| *b == b' ');
    let ts = parts.next()?;
    let stream = parts.next()?;
    let tag = parts.next()?;
    let message = parts.next().unwrap_or(&[]);
    if ts.len() < 20 || ts.len() > 40 || !ts.iter().all(|b| b.is_ascii_graphic()) {
        return None;
    }
    let timestamp = OffsetDateTime::parse(std::str::from_utf8(ts).ok()?, &Rfc3339).ok()?;
    let stream = match stream {
        b"stdout" => CriStream::Stdout,
        b"stderr" => CriStream::Stderr,
        _ => return None,
    };
    let partial = match tag {
        b"F" => false,
        b"P" => true,
        _ => return None,
    };
    Some(CriRecord {
        timestamp,
        stream,
        partial,
        message,
    })
}

/// Assembles `P` parts into complete lines.
#[derive(Debug)]
pub struct CriAssembler {
    max_len: usize,
    buf: [Vec<u8>; 2],
    discarding: [bool; 2],
    /// Lines discarded because they are too long.
    pub dropped_too_long: u64,
    /// Discarded lines that do not match the CRI format.
    pub dropped_malformed: u64,
}

/// A complete line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriLine {
    /// Strom.
    pub stream: CriStream,
    /// Timestamp of the closing (`F`) part.
    pub timestamp: OffsetDateTime,
    /// Text.
    pub text: Vec<u8>,
}

impl CriAssembler {
    /// New assembler with a length limit in bytes.
    #[must_use]
    pub fn new(max_len: usize) -> Self {
        Self {
            max_len,
            buf: [Vec::new(), Vec::new()],
            discarding: [false; 2],
            dropped_too_long: 0,
            dropped_malformed: 0,
        }
    }

    /// Discards partially started lines (rotation, truncate).
    pub fn reset(&mut self) {
        for b in &mut self.buf {
            b.clear();
        }
        self.discarding = [false; 2];
    }

    /// Processes a raw line; returns a finished line as soon as an
    /// `F` part completes it.
    pub fn push(&mut self, raw: &[u8]) -> Option<CriLine> {
        let Some(rec) = parse_line(raw) else {
            self.dropped_malformed += 1;
            return None;
        };
        let i = rec.stream.index();
        if !self.discarding[i] {
            if self.buf[i].len() + rec.message.len() > self.max_len {
                self.buf[i].clear();
                self.discarding[i] = true;
                self.dropped_too_long += 1;
            } else {
                self.buf[i].extend_from_slice(rec.message);
            }
        }
        if rec.partial {
            return None;
        }
        let was_discarding = std::mem::take(&mut self.discarding[i]);
        let mut text = std::mem::take(&mut self.buf[i]);
        if was_discarding {
            return None;
        }
        if text.last() == Some(&b'\r') {
            text.pop();
        }
        Some(CriLine {
            stream: rec.stream,
            timestamp: rec.timestamp,
            text,
        })
    }

    /// Discards a raw line that exceeded the caller's length limit and therefore never
    /// reaches [`CriAssembler::push`] as a whole. `prefix`
    /// is the start of the raw line (at least the CRI header). A `P` part
    /// puts its stream into the discard state (up to and including the
    /// next `F`); an `F` part discards the partial line and ends it.
    /// The header is parsed from the start, so that only the affected stream
    /// (`stdout`/`stderr`) is discarded; a remainder of this line can thus
    /// never appear as an independent line. If the header cannot be parsed,
    /// the raw line is not a valid CRI part and is counted as faulty.
    pub fn discard_raw(&mut self, prefix: &[u8]) {
        let Some(rec) = parse_line(prefix) else {
            self.dropped_malformed += 1;
            return;
        };
        let i = rec.stream.index();
        if !self.discarding[i] {
            self.dropped_too_long += 1;
        }
        self.buf[i].clear();
        self.discarding[i] = rec.partial;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TS: &str = "2024-05-01T10:20:30.123456789Z";

    fn l(stream: &str, tag: &str, msg: &str) -> Vec<u8> {
        format!("{TS} {stream} {tag} {msg}").into_bytes()
    }

    #[test]
    fn parses_full_and_partial() {
        let raw = l("stdout", "F", "hello world");
        let r = parse_line(&raw).unwrap();
        assert_eq!(r.stream, CriStream::Stdout);
        assert!(!r.partial);
        assert_eq!(r.message, b"hello world");
        assert_eq!(r.timestamp.unix_timestamp(), 1_714_558_830);
        let raw = l("stderr", "P", "a b  c");
        let r = parse_line(&raw).unwrap();
        assert!(r.partial);
        assert_eq!(r.stream, CriStream::Stderr);
        assert_eq!(r.message, b"a b  c");
        // Empty message (with and without a trailing space).
        assert_eq!(parse_line(&l("stdout", "F", "")).unwrap().message, b"");
        assert_eq!(
            parse_line(format!("{TS} stdout F").as_bytes())
                .unwrap()
                .message,
            b""
        );
    }

    #[test]
    fn rejects_malformed_lines() {
        for raw in [
            "".to_owned(),
            "garbage".to_owned(),
            format!("{TS} stdin F x"),
            format!("{TS} stdout X x"),
            format!("{TS} stdout"),
            "yesterday stdout F x".to_owned(),
            "2024-13-45T99:99:99Z stdout F x".to_owned(),
            format!("{TS}\tstdout F x"),
            format!("{TS} stdout FF x"),
        ] {
            assert!(parse_line(raw.as_bytes()).is_none(), "{raw:?}");
        }
        assert!(parse_line(b"\xff\xfe stdout F x").is_none());
    }

    #[test]
    fn assembles_partial_lines_per_stream() {
        let mut a = CriAssembler::new(100);
        assert!(a.push(&l("stdout", "P", "Failed pass")).is_none());
        // The other stream does not mix in.
        let e = a.push(&l("stderr", "F", "err line")).unwrap();
        assert_eq!(
            (e.stream, e.text.as_slice()),
            (CriStream::Stderr, &b"err line"[..])
        );
        assert!(a.push(&l("stdout", "P", "word for ")).is_none());
        let o = a.push(&l("stdout", "F", "root")).unwrap();
        assert_eq!(o.text, b"Failed password for root");
        // Afterwards a new line begins again.
        assert_eq!(a.push(&l("stdout", "F", "next")).unwrap().text, b"next");
    }

    #[test]
    fn overlong_line_is_dropped_until_the_end_marker() {
        let mut a = CriAssembler::new(10);
        assert!(a.push(&l("stdout", "P", "123456")).is_none());
        assert!(a.push(&l("stdout", "P", "789012")).is_none());
        assert!(a.push(&l("stdout", "P", "x")).is_none());
        assert!(a.push(&l("stdout", "F", "y")).is_none());
        assert_eq!(a.dropped_too_long, 1);
        assert_eq!(a.push(&l("stdout", "F", "ok")).unwrap().text, b"ok");
        // Exactly at the limit is allowed.
        assert!(a.push(&l("stdout", "F", "0123456789")).is_some());
        assert!(a.push(&l("stdout", "F", "01234567890")).is_none());
    }

    #[test]
    fn injected_lines_are_not_cri_records() {
        // A container outputs "x\nFailed password ...": the runtime writer
        // produces two CRI lines with their own header from it. If the text reaches the file raw
        // (without a header), the second line is not a CRI entry.
        let mut a = CriAssembler::new(100);
        let raw = format!("{TS} stdout F x\nFailed password for root from 203.0.113.9");
        let mut out = Vec::new();
        for line in raw.split('\n') {
            out.extend(a.push(line.as_bytes()));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, b"x");
        assert_eq!(a.dropped_malformed, 1);
        // A forged header in the text remains text.
        let forged = format!("{TS} stdout F {TS} stderr F pwned");
        let r = a.push(forged.as_bytes()).unwrap();
        assert_eq!(r.stream, CriStream::Stdout);
        assert_eq!(r.text, format!("{TS} stderr F pwned").into_bytes());
    }

    #[test]
    fn discard_raw_drops_the_rest_of_the_line() {
        let mut a = CriAssembler::new(10);
        // Overlong P part (only the beginning known here): discard up to the F.
        a.discard_raw(&l("stdout", "P", &"x".repeat(50)));
        assert_eq!(a.dropped_too_long, 1);
        // The other stream is untouched.
        assert_eq!(a.push(&l("stderr", "F", "err")).unwrap().text, b"err");
        assert!(a.push(&l("stdout", "P", "mid")).is_none());
        assert!(a
            .push(&l("stdout", "F", "Failed password for root"))
            .is_none());
        assert_eq!(a.dropped_too_long, 1);
        assert_eq!(a.push(&l("stdout", "F", "next")).unwrap().text, b"next");
        // Overlong F part after a partial line: discard everything, end.
        assert!(a.push(&l("stdout", "P", "abc")).is_none());
        a.discard_raw(&l("stdout", "F", &"y".repeat(50)));
        assert_eq!(a.push(&l("stdout", "F", "ok")).unwrap().text, b"ok");
        // No valid header: faulty, state remains.
        let m = a.dropped_malformed;
        a.discard_raw(b"garbage");
        assert_eq!(a.dropped_malformed, m + 1);
    }

    #[test]
    fn reset_discards_partial_state() {
        let mut a = CriAssembler::new(100);
        a.push(&l("stdout", "P", "old"));
        a.reset();
        assert_eq!(a.push(&l("stdout", "F", "new")).unwrap().text, b"new");
    }
}
