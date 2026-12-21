//! CRI-Logformat (`/var/log/pods/.../<container>/<n>.log`).
//!
//! Eine Zeile hat die Form `<RFC3339-Zeitstempel> <stdout|stderr> <F|P> <Text>`.
//! `P` markiert den Teil einer langen Zeile (partial), `F` das Ende (full).
//! Teile werden je Strom (`stdout`/`stderr`) zusammengesetzt; die beiden
//! Ströme vermischen sich nie. Zeilen, die dem Format nicht entsprechen
//! (auch eingeschleuste Zeilen nach einem `\n` im Container-Text), werden
//! verworfen und nie als Logzeile weitergegeben. Das Längenlimit gilt für die
//! zusammengesetzte Zeile; ist sie länger, wird sie bis zum nächsten `F`
//! verworfen.

use time::format_description::well_known::Rfc3339;
use time::OffsetDateTime;

/// Ausgabestrom eines Containers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CriStream {
    /// Standardausgabe.
    Stdout,
    /// Standardfehlerausgabe.
    Stderr,
}

impl CriStream {
    /// Name für Felder (`stdout`/`stderr`).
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

/// Eine geparste CRI-Zeile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriRecord<'a> {
    /// Zeitstempel der Zeile.
    pub timestamp: OffsetDateTime,
    /// Strom.
    pub stream: CriStream,
    /// `true` bei `P` (Zeile geht weiter).
    pub partial: bool,
    /// Text ohne Kopf.
    pub message: &'a [u8],
}

/// Parst eine CRI-Zeile (ohne `\n`); `None` bei jeder Abweichung vom Format.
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

/// Setzt `P`-Teile zu vollständigen Zeilen zusammen.
#[derive(Debug)]
pub struct CriAssembler {
    max_len: usize,
    buf: [Vec<u8>; 2],
    discarding: [bool; 2],
    /// Wegen Überlänge verworfene Zeilen.
    pub dropped_too_long: u64,
    /// Verworfene, nicht dem CRI-Format entsprechende Zeilen.
    pub dropped_malformed: u64,
}

/// Eine vollständige Zeile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CriLine {
    /// Strom.
    pub stream: CriStream,
    /// Zeitstempel des abschließenden (`F`-)Teils.
    pub timestamp: OffsetDateTime,
    /// Text.
    pub text: Vec<u8>,
}

impl CriAssembler {
    /// Neuer Assembler mit Längenlimit in Bytes.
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

    /// Verwirft angefangene Zeilen (Rotation, Truncate).
    pub fn reset(&mut self) {
        for b in &mut self.buf {
            b.clear();
        }
        self.discarding = [false; 2];
    }

    /// Verarbeitet eine rohe Zeile; liefert eine fertige Zeile, sobald ein
    /// `F`-Teil sie abschließt.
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

    /// Verwirft eine rohe Zeile, die das Längenlimit des Aufrufers überschritt
    /// und deshalb nie als Ganzes an [`CriAssembler::push`] gelangt. `prefix`
    /// ist der Anfang der Rohzeile (mindestens der CRI-Kopf). Ein `P`-Teil
    /// versetzt seinen Strom in den Verwerfen-Zustand (bis einschließlich des
    /// nächsten `F`), ein `F`-Teil verwirft die angefangene Zeile und beendet
    /// sie. Der Kopf wird aus dem Anfang geparst, damit nur der betroffene
    /// Strom (`stdout`/`stderr`) verworfen wird; ein Rest dieser Zeile kann so
    /// nie als eigenständige Zeile erscheinen. Ist der Kopf nicht parsebar, ist
    /// die Rohzeile kein gültiger CRI-Teil und wird als fehlerhaft gezählt.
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
        // Leere Nachricht (mit und ohne abschließendes Leerzeichen).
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
        // Der andere Strom vermischt sich nicht.
        let e = a.push(&l("stderr", "F", "err line")).unwrap();
        assert_eq!(
            (e.stream, e.text.as_slice()),
            (CriStream::Stderr, &b"err line"[..])
        );
        assert!(a.push(&l("stdout", "P", "word for ")).is_none());
        let o = a.push(&l("stdout", "F", "root")).unwrap();
        assert_eq!(o.text, b"Failed password for root");
        // Danach beginnt wieder eine neue Zeile.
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
        // Genau am Limit ist erlaubt.
        assert!(a.push(&l("stdout", "F", "0123456789")).is_some());
        assert!(a.push(&l("stdout", "F", "01234567890")).is_none());
    }

    #[test]
    fn injected_lines_are_not_cri_records() {
        // Ein Container gibt "x\nFailed password ..." aus: der Runtime-Schreiber
        // erzeugt daraus zwei CRI-Zeilen mit eigenem Kopf. Gelangt der Text roh
        // (ohne Kopf) in die Datei, ist die zweite Zeile kein CRI-Eintrag.
        let mut a = CriAssembler::new(100);
        let raw = format!("{TS} stdout F x\nFailed password for root from 203.0.113.9");
        let mut out = Vec::new();
        for line in raw.split('\n') {
            out.extend(a.push(line.as_bytes()));
        }
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].text, b"x");
        assert_eq!(a.dropped_malformed, 1);
        // Ein gefälschter Kopf im Text bleibt Text.
        let forged = format!("{TS} stdout F {TS} stderr F pwned");
        let r = a.push(forged.as_bytes()).unwrap();
        assert_eq!(r.stream, CriStream::Stdout);
        assert_eq!(r.text, format!("{TS} stderr F pwned").into_bytes());
    }

    #[test]
    fn discard_raw_drops_the_rest_of_the_line() {
        let mut a = CriAssembler::new(10);
        // Überlanger P-Teil (hier nur der Anfang bekannt): bis zum F verwerfen.
        a.discard_raw(&l("stdout", "P", &"x".repeat(50)));
        assert_eq!(a.dropped_too_long, 1);
        // Der andere Strom ist unberührt.
        assert_eq!(a.push(&l("stderr", "F", "err")).unwrap().text, b"err");
        assert!(a.push(&l("stdout", "P", "mid")).is_none());
        assert!(a
            .push(&l("stdout", "F", "Failed password for root"))
            .is_none());
        assert_eq!(a.dropped_too_long, 1);
        assert_eq!(a.push(&l("stdout", "F", "next")).unwrap().text, b"next");
        // Überlanger F-Teil nach angefangener Zeile: alles verwerfen, Ende.
        assert!(a.push(&l("stdout", "P", "abc")).is_none());
        a.discard_raw(&l("stdout", "F", &"y".repeat(50)));
        assert_eq!(a.push(&l("stdout", "F", "ok")).unwrap().text, b"ok");
        // Kein gültiger Kopf: fehlerhaft, Zustand bleibt.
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
