//! Kleine gemeinsame Helfer.

use std::io::Read;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::store::Millis;

/// Aktuelle Unix-Zeit in Millisekunden.
#[must_use]
pub fn now_millis() -> Millis {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| Millis::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

/// Liest eine regulaere Datei vollstaendig, hoechstens `max_len` Bytes. Sonderdateien (FIFO,
/// Socket, Geraet) werden mit einem Fehler abgelehnt und blockieren nie: die Datei wird mit
/// `O_NONBLOCK` geoeffnet (ein Open auf eine FIFO ohne Schreiber kehrt damit sofort zurueck),
/// danach wird am offenen Handle geprueft (kein Zeitfenster zwischen Pruefung und Oeffnen).
/// Symlinks werden wie bisher aufgeloest. Die Groesse wird beim Lesen begrenzt, also auch
/// fuer eine Datei, die waehrend des Lesens waechst.
///
/// # Errors
/// E/A-Fehler, keine regulaere Datei, oder mehr als `max_len` Bytes (`InvalidData`).
pub fn read_regular_file(path: &Path, max_len: u64) -> std::io::Result<Vec<u8>> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(rustix::fs::OFlags::NONBLOCK.bits().cast_signed());
    }
    let file = opts.open(path)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    // Ein Byte mehr lesen als erlaubt: wer mehr liefert, ist zu gross.
    let mut buf = Vec::new();
    file.take(max_len.saturating_add(1)).read_to_end(&mut buf)?;
    if u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_len {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "file too large",
        ));
    }
    Ok(buf)
}

/// Wie [`read_regular_file`], als UTF-8-Text.
///
/// # Errors
/// Wie `read_regular_file`; ungueltiges UTF-8 ist `InvalidData`.
pub fn read_regular_file_to_string(path: &Path, max_len: u64) -> std::io::Result<String> {
    String::from_utf8(read_regular_file(path, max_len)?)
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))
}

/// Hex-Kodierung (Kleinbuchstaben).
#[must_use]
pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Erzeugt eine UUIDv7 (RFC 9562): 48 Bit Unix-Millisekunden, Version 7,
/// Variante 10, Rest zufaellig.
#[must_use]
pub fn uuid_v7(now_ms: Millis) -> Option<[u8; 16]> {
    let mut out = [0u8; 16];
    aws_lc_rs::rand::fill(&mut out).ok()?;
    let ms = u64::try_from(now_ms).unwrap_or(0).to_be_bytes();
    out[..6].copy_from_slice(&ms[2..]);
    out[6] = (out[6] & 0x0f) | 0x70;
    out[8] = (out[8] & 0x3f) | 0x80;
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn regular_files_and_symlinks_are_read() {
        let d = std::env::temp_dir().join(format!("swb-util-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("a.txt");
        std::fs::write(&f, "hello").unwrap();
        assert_eq!(read_regular_file_to_string(&f, 64).unwrap(), "hello");
        #[cfg(unix)]
        {
            let l = d.join("link");
            let _ = std::fs::remove_file(&l);
            std::os::unix::fs::symlink(&f, &l).unwrap();
            assert_eq!(read_regular_file(&l, 64).unwrap(), b"hello");
        }
        assert!(
            read_regular_file(&d, 64).is_err(),
            "a directory is rejected"
        );
        let _ = std::fs::remove_dir_all(&d);
    }

    #[cfg(unix)]
    #[test]
    fn a_fifo_is_rejected_without_blocking() {
        let d = std::env::temp_dir().join(format!("swb-util-fifo-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("fifo");
        let _ = std::fs::remove_file(&p);
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &p,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // Laeuft in einem Thread mit Zeitgrenze: ein blockierendes Open wuerde haengen.
        let (tx, rx) = std::sync::mpsc::channel();
        let q = p.clone();
        std::thread::spawn(move || {
            let _ = tx.send(read_regular_file(&q, 64));
        });
        let r = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("reading a FIFO must not block");
        assert!(r.is_err());
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn a_file_at_the_limit_is_read_and_one_byte_more_is_rejected() {
        let d = std::env::temp_dir().join(format!("swb-util-limit-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let f = d.join("limit.txt");
        std::fs::write(&f, "0123456789").unwrap();
        assert_eq!(read_regular_file(&f, 10).unwrap(), b"0123456789");
        let err = read_regular_file(&f, 9).expect_err("one byte over the limit");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let err = read_regular_file_to_string(&f, 9).expect_err("one byte over the limit");
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidData);
        let _ = std::fs::remove_dir_all(&d);
    }

    #[test]
    fn uuid_v7_layout() {
        let a = uuid_v7(0x0123_4567_89ab).unwrap();
        assert_eq!(&a[..6], &[0x01, 0x23, 0x45, 0x67, 0x89, 0xab]);
        assert_eq!(a[6] >> 4, 7);
        assert_eq!(a[8] >> 6, 0b10);
        assert_ne!(a, uuid_v7(0x0123_4567_89ab).unwrap());
    }
}
