//! AWS Signature Version 4 (nur das Nötige für JSON-POST-Aufrufe), auf Basis
//! von `aws-lc-rs` (kein `ring`, keine AWS-SDK-Crates).

use std::fmt::Write;

use aws_lc_rs::{digest, hmac};

/// Zugangsdaten.
#[derive(Clone)]
pub struct Credentials {
    /// Access-Key-ID.
    pub access_key: String,
    /// Geheimer Schlüssel.
    pub secret_key: String,
    /// Optionales Session-Token (temporäre Zugangsdaten).
    pub session_token: Option<String>,
}

impl std::fmt::Debug for Credentials {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Credentials")
            .field("access_key", &self.access_key)
            .finish_non_exhaustive()
    }
}

/// Eingaben der Signatur. `headers` enthält alle zu signierenden Header
/// (Namen klein geschrieben, inklusive `host` und `x-amz-date`).
#[derive(Debug)]
pub struct SignInput<'a> {
    /// HTTP-Methode.
    pub method: &'a str,
    /// Kanonischer, bereits kodierter Pfad.
    pub path: &'a str,
    /// Kanonische Query (sortiert, kodiert); leer ohne Query.
    pub query: &'a str,
    /// Zu signierende Header.
    pub headers: &'a [(&'a str, &'a str)],
    /// Anfragekörper.
    pub body: &'a [u8],
    /// Region.
    pub region: &'a str,
    /// Dienstname im Signaturbereich (`wafv2`).
    pub service: &'a str,
    /// Zeitstempel `YYYYMMDDTHHMMSSZ`.
    pub amz_date: &'a str,
}

fn hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

fn sha256_hex(data: &[u8]) -> String {
    hex(digest::digest(&digest::SHA256, data).as_ref())
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let k = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&k, data).as_ref().to_vec()
}

/// Leitet den Signierschlüssel ab.
#[must_use]
pub fn signing_key(secret: &str, date: &str, region: &str, service: &str) -> Vec<u8> {
    let k_date = hmac_sha256(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    hmac_sha256(&k_service, b"aws4_request")
}

/// Ergebnis der Signatur.
#[derive(Debug, PartialEq, Eq)]
pub struct Signature {
    /// Wert des `Authorization`-Headers.
    pub authorization: String,
    /// Hex-Signatur.
    pub signature: String,
}

fn canonical_value(v: &str) -> String {
    v.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Berechnet den `Authorization`-Header.
#[must_use]
pub fn sign(creds: &Credentials, input: &SignInput<'_>) -> Signature {
    let mut headers: Vec<(String, String)> = input
        .headers
        .iter()
        .map(|(n, v)| (n.to_ascii_lowercase(), canonical_value(v)))
        .collect();
    headers.sort();
    let mut canonical_headers = String::new();
    for (n, v) in &headers {
        let _ = writeln!(canonical_headers, "{n}:{v}");
    }
    let signed_headers = headers
        .iter()
        .map(|(n, _)| n.as_str())
        .collect::<Vec<_>>()
        .join(";");
    let canonical_request = format!(
        "{}\n{}\n{}\n{}\n{}\n{}",
        input.method,
        input.path,
        input.query,
        canonical_headers,
        signed_headers,
        sha256_hex(input.body)
    );
    let date = input.amz_date.get(..8).unwrap_or(input.amz_date);
    let scope = format!("{date}/{}/{}/aws4_request", input.region, input.service);
    let string_to_sign = format!(
        "AWS4-HMAC-SHA256\n{}\n{scope}\n{}",
        input.amz_date,
        sha256_hex(canonical_request.as_bytes())
    );
    let key = signing_key(&creds.secret_key, date, input.region, input.service);
    let signature = hex(&hmac_sha256(&key, string_to_sign.as_bytes()));
    Signature {
        authorization: format!(
            "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={signed_headers}, Signature={signature}",
            creds.access_key
        ),
        signature,
    }
}

/// Formatiert Unix-Sekunden als `YYYYMMDDTHHMMSSZ` (UTC).
#[must_use]
pub fn amz_date(unix_secs: u64) -> String {
    let days = i64::try_from(unix_secs / 86_400).unwrap_or(0);
    let rem = unix_secs % 86_400;
    // Datum aus Tagen seit 1970-01-01 (Algorithmus von H. Hinnant).
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    format!(
        "{y:04}{m:02}{d:02}T{:02}{:02}{:02}Z",
        rem / 3600,
        (rem % 3600) / 60,
        rem % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECRET: &str = "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY";

    fn creds() -> Credentials {
        Credentials {
            access_key: "AKIDEXAMPLE".into(),
            secret_key: SECRET.into(),
            session_token: None,
        }
    }

    /// Beispiel der AWS-Dokumentation ("Examples of how to derive a signing key").
    #[test]
    fn signing_key_matches_aws_documentation() {
        let k = signing_key(SECRET, "20150830", "us-east-1", "iam");
        assert_eq!(
            hex(&k),
            "c4afb1cc5771d871763a393e44b703571b55cc28424d1a5e86da6ed3c154a4b9"
        );
    }

    /// Testfall `get-vanilla` der AWS-Signature-V4-Testsuite.
    #[test]
    fn get_vanilla_test_vector() {
        let s = sign(
            &creds(),
            &SignInput {
                method: "GET",
                path: "/",
                query: "",
                headers: &[
                    ("Host", "example.amazonaws.com"),
                    ("X-Amz-Date", "20150830T123600Z"),
                ],
                body: b"",
                region: "us-east-1",
                service: "service",
                amz_date: "20150830T123600Z",
            },
        );
        assert_eq!(
            s.signature,
            "5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
        assert_eq!(
            s.authorization,
            "AWS4-HMAC-SHA256 Credential=AKIDEXAMPLE/20150830/us-east-1/service/aws4_request, \
             SignedHeaders=host;x-amz-date, \
             Signature=5fa00fa31553b73ebf1942676e86291e8372ff2a2260956d9b8aae1d763fbf31"
        );
    }

    /// Testfall `post-vanilla` der AWS-Signature-V4-Testsuite.
    #[test]
    fn post_vanilla_test_vector() {
        let s = sign(
            &creds(),
            &SignInput {
                method: "POST",
                path: "/",
                query: "",
                headers: &[
                    ("Host", "example.amazonaws.com"),
                    ("X-Amz-Date", "20150830T123600Z"),
                ],
                body: b"",
                region: "us-east-1",
                service: "service",
                amz_date: "20150830T123600Z",
            },
        );
        assert_eq!(
            s.signature,
            "5da7c1a2acd57cee7505fc6676e4e544621c30862966e37dddb68e92efbe5d6b"
        );
    }

    #[test]
    fn amz_date_formats_utc() {
        assert_eq!(amz_date(1_440_938_160), "20150830T123600Z");
        assert_eq!(amz_date(0), "19700101T000000Z");
        assert_eq!(amz_date(951_782_400), "20000229T000000Z");
        assert_eq!(amz_date(1_767_225_599), "20251231T235959Z");
    }

    #[test]
    fn debug_output_hides_secret() {
        let c = Credentials {
            session_token: Some("tok".into()),
            ..creds()
        };
        let d = format!("{c:?}");
        assert!(!d.contains("wJalr") && !d.contains("tok\""));
    }
}
