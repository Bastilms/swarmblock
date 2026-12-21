//! HTTP-Client für die Ziel-APIs: reqwest mit rustls und aws-lc-rs.
//!
//! Hinweis: Anders als die Verbindungen zwischen swarmblock-Komponenten
//! (TLS 1.3, nur X25519MLKEM768) sprechen die Drittanbieter-APIs TLS 1.2 und
//! 1.3 mit den Standard-Gruppen des Anbieters. Das ist eine dokumentierte
//! Ausnahme nur für Drittanbieter-Ziele (TECH_STACK 5.11, "best effort").

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::pki_types::pem::PemObject;
use rustls::pki_types::CertificateDer;

use crate::error::{BouncerError, Result, TargetError};

/// Obergrenze für Antworten der Ziel-APIs.
const MAX_RESPONSE: usize = 32 * 1024 * 1024;

/// Wiederholungsstrategie (Backoff mit Jitter).
#[derive(Debug, Clone, Copy)]
pub struct Retry {
    /// Gesamtzahl Versuche (mindestens 1).
    pub attempts: u32,
    /// Wartezeit vor dem zweiten Versuch; verdoppelt sich je Versuch.
    pub base_delay: Duration,
}

impl Default for Retry {
    fn default() -> Self {
        Self {
            attempts: 4,
            base_delay: Duration::from_millis(500),
        }
    }
}

/// HTTP-Client mit Wiederholungen.
#[derive(Debug, Clone)]
pub struct Http {
    client: reqwest::Client,
    retry: Retry,
    max_response: usize,
}

/// Baut die rustls-Konfiguration: Wurzeln aus `ca_pem` (Pinning) oder die
/// eingebauten Mozilla-Wurzeln.
pub fn tls_config(ca_pem: Option<&Path>) -> Result<rustls::ClientConfig> {
    let mut roots = rustls::RootCertStore::empty();
    match ca_pem {
        Some(path) => {
            let mut n = 0;
            for cert in CertificateDer::pem_file_iter(path).map_err(|e| {
                BouncerError::Config(format!("cannot read CA file {}: {e}", path.display()))
            })? {
                let cert = cert.map_err(|e| {
                    BouncerError::Config(format!("invalid CA file {}: {e}", path.display()))
                })?;
                roots
                    .add(cert)
                    .map_err(|e| BouncerError::Tls(format!("invalid CA certificate: {e}")))?;
                n += 1;
            }
            if n == 0 {
                return Err(BouncerError::Config(format!(
                    "CA file {} contains no certificate",
                    path.display()
                )));
            }
        }
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| BouncerError::Tls(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(cfg)
}

impl Http {
    /// Neuer Client.
    pub fn new(ca_pem: Option<&Path>, retry: Retry) -> Result<Self> {
        let client = reqwest::Client::builder()
            .use_preconfigured_tls(tls_config(ca_pem)?)
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(30))
            .build()
            .map_err(|e| BouncerError::Tls(e.to_string()))?;
        Ok(Self {
            client,
            retry: Retry {
                attempts: retry.attempts.max(1),
                ..retry
            },
            max_response: MAX_RESPONSE,
        })
    }

    /// Kleinere Antwortgrenze (nur Tests).
    #[cfg(test)]
    #[must_use]
    pub fn with_max_response(mut self, max: usize) -> Self {
        self.max_response = max;
        self
    }

    /// Liest den Körper chunkweise und bricht bei Überschreitung der Grenze
    /// ab, ohne die ganze Antwort zu puffern.
    async fn read_body(
        &self,
        mut resp: reqwest::Response,
    ) -> std::result::Result<Vec<u8>, TargetError> {
        let mut body = Vec::new();
        loop {
            match resp.chunk().await {
                Ok(Some(c)) => {
                    if body.len().saturating_add(c.len()) > self.max_response {
                        return Err(TargetError::Response("response too large".into()));
                    }
                    body.extend_from_slice(&c);
                }
                Ok(None) => return Ok(body),
                Err(e) => return Err(TargetError::Transport(e.without_url().to_string())),
            }
        }
    }

    /// Der zugrunde liegende Client (zum Bauen von Anfragen).
    #[must_use]
    pub fn client(&self) -> &reqwest::Client {
        &self.client
    }

    fn delay(&self, attempt: u32, hint: Option<Duration>) -> Duration {
        let exp = self
            .retry
            .base_delay
            .saturating_mul(2u32.saturating_pow(attempt));
        let mut b = [0u8; 4];
        let jittered = if aws_lc_rs::rand::fill(&mut b).is_ok() {
            let frac = f64::from(u32::from_le_bytes(b)) / f64::from(u32::MAX);
            exp.mul_f64(0.5 + 0.5 * frac)
        } else {
            exp
        };
        hint.map_or(jittered, |h| h.min(Duration::from_secs(30)).max(jittered))
    }

    /// Sendet die von `make` gebaute Anfrage. Transportfehler sowie 429/5xx
    /// werden mit Backoff wiederholt. Liefert Status und Körper der letzten
    /// Antwort (auch bei Fehlerstatus); `make` wird je Versuch neu aufgerufen
    /// (z. B. für frische Signaturen).
    pub async fn send(
        &self,
        make: impl Fn() -> reqwest::RequestBuilder + Send,
    ) -> std::result::Result<(u16, Vec<u8>), TargetError> {
        let mut last_err = String::new();
        for attempt in 0..self.retry.attempts {
            let mut hint = None;
            match make().send().await {
                Ok(resp) => {
                    let status = resp.status().as_u16();
                    if resp
                        .content_length()
                        .is_some_and(|l| l > self.max_response as u64)
                    {
                        return Err(TargetError::Response("response too large".into()));
                    }
                    if status == 429 {
                        hint = resp
                            .headers()
                            .get("retry-after")
                            .and_then(|v| v.to_str().ok())
                            .and_then(|v| v.trim().parse::<u64>().ok())
                            .map(Duration::from_secs);
                    }
                    let retryable = matches!(status, 429 | 500 | 502 | 503 | 504);
                    match self.read_body(resp).await {
                        Err(e @ TargetError::Response(_)) => return Err(e),
                        Ok(b) if !retryable || attempt + 1 == self.retry.attempts => {
                            return Ok((status, b));
                        }
                        Ok(_) => last_err = format!("status {status}"),
                        Err(e) => last_err = e.to_string(),
                    }
                }
                Err(e) => last_err = e.without_url().to_string(),
            }
            if attempt + 1 < self.retry.attempts {
                tracing::debug!("retrying request after: {last_err}");
                tokio::time::sleep(self.delay(attempt, hint)).await;
            }
        }
        Err(TargetError::Transport(format!(
            "giving up after {} attempts: {last_err}",
            self.retry.attempts
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Server, der endlos chunked antwortet, bis der Client abbricht.
    async fn endless_chunked() -> (String, Arc<AtomicUsize>) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        let sent = Arc::new(AtomicUsize::new(0));
        let sent2 = sent.clone();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let head = "HTTP/1.1 200 OK\r\ncontent-type: application/json\r\ntransfer-encoding: chunked\r\n\r\n";
            if s.write_all(head.as_bytes()).await.is_err() {
                return;
            }
            let chunk = format!("400\r\n{}\r\n", "x".repeat(1024));
            loop {
                if s.write_all(chunk.as_bytes()).await.is_err() {
                    return;
                }
                sent2.fetch_add(1024, Ordering::SeqCst);
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        });
        (format!("http://{addr}/"), sent)
    }

    #[tokio::test]
    async fn oversized_chunked_body_is_aborted_while_reading() {
        let (url, sent) = endless_chunked().await;
        let http = Http::new(
            None,
            Retry {
                attempts: 3,
                base_delay: Duration::from_millis(5),
            },
        )
        .unwrap()
        .with_max_response(16 * 1024);
        let c = http.client().clone();
        let e = http.send(|| c.get(&url)).await.unwrap_err();
        assert!(
            matches!(&e, TargetError::Response(m) if m.contains("too large")),
            "{e}"
        );
        // Der Server kam nicht weit über die Grenze hinaus (kein Vollpuffern).
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert!(sent.load(Ordering::SeqCst) < 1024 * 1024);
    }

    #[tokio::test]
    async fn declared_content_length_over_the_limit_is_refused() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap();
        tokio::spawn(async move {
            let (mut s, _) = l.accept().await.unwrap();
            let mut buf = [0u8; 4096];
            let _ = s.read(&mut buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\ncontent-length: 100000\r\n\r\nabc")
                .await;
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let http = Http::new(None, Retry::default())
            .unwrap()
            .with_max_response(1000);
        let c = http.client().clone();
        let url = format!("http://{addr}/");
        assert!(http.send(|| c.get(&url)).await.is_err());
    }
}
