//! TOTP (RFC 6238, HMAC-SHA1, 6 Stellen, 30 s) und Base32 (RFC 4648, ohne Padding).
//!
//! SHA-1 ist hier nur der HMAC-Kern des TOTP-Standards (von Authenticator-Apps
//! erwartet); es werden keine Signaturen oder Hashes darueber gebildet.

use aws_lc_rs::hmac;

/// Laenge des Geheimnisses in Bytes (160 Bit, empfohlene SHA-1-Blockgroesse).
pub const SECRET_LEN: usize = 20;
/// Dauer eines Zeitschritts in Sekunden.
pub const STEP_SECS: i64 = 30;
/// Stellen des Codes.
pub const DIGITS: usize = 6;
/// Toleranz in Zeitschritten vor und nach dem aktuellen.
pub const WINDOW: i64 = 1;

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

/// Base32 ohne Padding.
#[must_use]
pub fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity((data.len() * 8).div_ceil(5));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(char::from(B32[((acc >> bits) & 31) as usize]));
        }
        acc &= (1 << bits) - 1;
    }
    if bits > 0 {
        out.push(char::from(B32[((acc << (5 - bits)) & 31) as usize]));
    }
    out
}

/// Zeitschritt zu einer Unix-Zeit in Millisekunden.
#[must_use]
pub fn step_for(now_ms: i64) -> i64 {
    now_ms.div_euclid(1000).div_euclid(STEP_SECS)
}

/// Code des Zeitschritts `step` (HOTP-Zaehler = Zeitschritt).
#[must_use]
pub fn code_for_step(secret: &[u8], step: i64) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY, secret);
    let counter = u64::try_from(step).unwrap_or(0).to_be_bytes();
    let tag = hmac::sign(&key, &counter);
    let h = tag.as_ref();
    let off = usize::from(h[h.len() - 1] & 0x0f);
    let bin = (u32::from(h[off] & 0x7f) << 24)
        | (u32::from(h[off + 1]) << 16)
        | (u32::from(h[off + 2]) << 8)
        | u32::from(h[off + 3]);
    format!("{:0width$}", bin % 1_000_000, width = DIGITS)
}

/// Prueft `code` gegen die Schritte `now-WINDOW ..= now+WINDOW` (alle werden
/// konstantzeitig verglichen) und liefert den passenden Zeitschritt.
#[must_use]
pub fn verify(secret: &[u8], code: &str, now_ms: i64) -> Option<i64> {
    if code.len() != DIGITS || !code.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let now = step_for(now_ms);
    let mut found = None;
    for step in now - WINDOW..=now + WINDOW {
        let expected = code_for_step(secret, step);
        if aws_lc_rs::constant_time::verify_slices_are_equal(expected.as_bytes(), code.as_bytes())
            .is_ok()
        {
            found = Some(step);
        }
    }
    found
}

/// `otpauth://`-URI fuer Authenticator-Apps (`issuer` und `account` duerfen nur
/// `[A-Za-z0-9._-]` enthalten).
#[must_use]
pub fn otpauth_uri(issuer: &str, account: &str, secret: &[u8]) -> String {
    format!(
        "otpauth://totp/{issuer}:{account}?secret={}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        base32_encode(secret)
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 6238 Anhang B (SHA-1, Geheimnis "12345678901234567890", 8 Stellen);
    // die letzten 6 Stellen entsprechen dem 6-stelligen Code.
    const RFC_SECRET: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_vectors() {
        for (t, eight) in [
            (59, "94287082"),
            (1_111_111_109, "07081804"),
            (1_111_111_111, "14050471"),
            (1_234_567_890, "89005924"),
            (2_000_000_000, "69279037"),
            (20_000_000_000, "65353130"),
        ] {
            let code = code_for_step(RFC_SECRET, t / STEP_SECS);
            assert_eq!(code, eight[2..], "t={t}");
        }
    }

    #[test]
    fn verify_window_and_format() {
        let now = 1_234_567_890_000;
        let step = step_for(now);
        for (s, ok) in [
            (step - 2, false),
            (step - 1, true),
            (step, true),
            (step + 1, true),
            (step + 2, false),
        ] {
            let code = code_for_step(RFC_SECRET, s);
            assert_eq!(verify(RFC_SECRET, &code, now), ok.then_some(s), "step {s}");
        }
        for bad in ["", "12345", "1234567", "12345a", "１２３４５６"] {
            assert_eq!(verify(RFC_SECRET, bad, now), None, "{bad}");
        }
    }

    #[test]
    fn base32_rfc4648_vectors() {
        for (i, o) in [
            ("", ""),
            ("f", "MY"),
            ("fo", "MZXQ"),
            ("foo", "MZXW6"),
            ("foob", "MZXW6YQ"),
            ("fooba", "MZXW6YTB"),
            ("foobar", "MZXW6YTBOI"),
        ] {
            assert_eq!(base32_encode(i.as_bytes()), o);
        }
    }

    #[test]
    fn uri_contains_parameters() {
        let u = otpauth_uri("swarmblock-m1", "alice", RFC_SECRET);
        assert!(u.starts_with(
            "otpauth://totp/swarmblock-m1:alice?secret=GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ&"
        ));
        assert!(u.contains("digits=6") && u.contains("period=30") && u.contains("algorithm=SHA1"));
    }
}
