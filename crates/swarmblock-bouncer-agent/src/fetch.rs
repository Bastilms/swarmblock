//! Abruf vom Pull-Endpunkt des Remote-Bouncers (TECH_STACK 2.10, 3, 5.11).
//!
//! * TLS 1.3, ausschließlich `X25519MLKEM768`
//!   (`swarmblock_core::tls::crypto_provider`), kein Fallback, keine
//!   Sitzungswiederaufnahme.
//! * Authentifizierung: mTLS mit dem Agent-Zertifikat der eigenen CA des
//!   Remote-Bouncers **und** hybride Kanalbindung gegen den beim Enrollment
//!   gepinnten hybriden Schlüssel des Endpunkts (vor HTTP, siehe
//!   `swarmblock_core::pull_transport`). Vertrauensanker ist nur die gepinnte
//!   CA; keine System-Wurzeln, keine Proxys, keine Weiterleitungen.
//! * Je Anfrage eine frische, gebundene Verbindung; Antworten werden gestreamt
//!   mit hartem Größenlimit gelesen; Zeitlimits für Aufbau und Anfrage.
//! * Das Zertifikat ist kurzlebig und wird vor Ablauf erneuert
//!   ([`Source::maintain`], `identity::renew`).
//!
//! Die Antworten sind unverändert vom Master signiert; dieses Modul prüft
//! nichts davon (das macht der privilegierte Prozess), es liefert nur die
//! dekodierten `Signed`-Nachrichten.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use hyper::StatusCode;
use prost::Message;
use swarmblock_core::pull_transport::{connect_pull, PullExpected};
use swarmblock_core::renewal::{random_unit, renewal_delay, retry_delay};
use swarmblock_proto::v1::Signed;
use tracing::{error, info, warn};

use crate::agent::now_ms;
use crate::config::AgentConfig;
use crate::error::{AgentError, Result};
use crate::http::exchange;
use crate::identity::{renew, resolve, split_endpoint, AgentIdentity};

/// Höchstzahl Deltas je Antwort.
const MAX_DELTAS_PER_RESPONSE: usize = 4096;

/// Quelle der signierten Listen-Nachrichten.
#[async_trait]
pub trait Source: Send + Sync {
    /// Holt den letzten signierten Snapshot.
    async fn snapshot(&self) -> Result<Signed>;
    /// Holt die signierten Deltas mit `from_version >= from`.
    async fn deltas(&self, from: u64) -> Result<Vec<Signed>>;
    /// Wartung vor einem Abruf (Zertifikatserneuerung). Fehler werden
    /// protokolliert, nie propagiert.
    async fn maintain(&self) {}
}

fn net_err(what: &str, e: impl std::fmt::Display) -> AgentError {
    AgentError::Network(format!("{what}: {e}"))
}

#[derive(Default)]
struct RenewState {
    attempts: u32,
    next_try: Option<Instant>,
}

/// Client für den Pull-Endpunkt (mTLS plus Kanalbindung).
pub struct Fetcher {
    state_dir: PathBuf,
    identity: RwLock<Arc<AgentIdentity>>,
    host: String,
    endpoint: String,
    max_response_bytes: usize,
    request_timeout: Duration,
    connect_timeout: Duration,
    renew_fraction: f64,
    renew_state: Mutex<RenewState>,
}

impl Fetcher {
    /// Baut den Client aus der Konfiguration und der gespeicherten Identität.
    pub fn new(cfg: &AgentConfig) -> Result<Self> {
        let identity = AgentIdentity::load(&cfg.state_dir)?;
        Self::with_identity(cfg, identity)
    }

    /// Wie [`Fetcher::new`], mit vorhandener Identität.
    pub fn with_identity(cfg: &AgentConfig, identity: AgentIdentity) -> Result<Self> {
        if identity.zone_id != cfg.zone_id {
            return Err(AgentError::Config(format!(
                "the enrolled identity belongs to zone {:?}, the configuration to zone {:?}",
                identity.zone_id, cfg.zone_id
            )));
        }
        let (host, port) = cfg.pull_endpoint()?;
        Ok(Self {
            state_dir: cfg.state_dir.clone(),
            identity: RwLock::new(Arc::new(identity)),
            endpoint: if host.contains(':') {
                format!("[{host}]:{port}")
            } else {
                format!("{host}:{port}")
            },
            host,
            max_response_bytes: cfg.pull.max_response_bytes,
            request_timeout: Duration::from_secs(cfg.pull.request_timeout_secs),
            connect_timeout: Duration::from_secs(cfg.pull.connect_timeout_secs),
            renew_fraction: cfg.pull.renew_remaining_fraction,
            renew_state: Mutex::new(RenewState::default()),
        })
    }

    fn identity(&self) -> Arc<AgentIdentity> {
        self.identity
            .read()
            .map_or_else(|e| e.into_inner().clone(), |g| g.clone())
    }

    /// Aktuelle Identität (für Tests und Status).
    #[must_use]
    pub fn current_identity(&self) -> Arc<AgentIdentity> {
        self.identity()
    }

    async fn connect(&self) -> Result<swarmblock_core::pull_transport::PullConnection> {
        let id = self.identity();
        let cfg = id.tls_config()?;
        let mut last = None;
        for addr in resolve(&self.endpoint).await? {
            match tokio::time::timeout(
                self.connect_timeout,
                connect_pull(
                    addr,
                    &self.host,
                    cfg.clone(),
                    &id.hybrid,
                    Some(&id.tls_cert),
                    PullExpected::Key(Box::new(id.server_key.clone())),
                ),
            )
            .await
            {
                Ok(Ok(c)) => return Ok(c),
                Ok(Err(e)) => last = Some(e.to_string()),
                Err(_) => last = Some("connect timed out".into()),
            }
        }
        Err(AgentError::Network(format!(
            "cannot connect to {}: {}",
            self.endpoint,
            last.unwrap_or_else(|| "no address".into())
        )))
    }

    async fn get(&self, path_and_query: &str, max: usize) -> Result<Vec<u8>> {
        let conn = self.connect().await?;
        let (status, body) = exchange(
            conn.tls,
            &self.host,
            "GET",
            path_and_query,
            None,
            max,
            self.request_timeout,
        )
        .await?;
        if status != StatusCode::OK {
            return Err(AgentError::Network(format!(
                "{path_and_query}: unexpected status {status}"
            )));
        }
        Ok(body)
    }

    async fn renew_now(&self) -> Result<()> {
        let current = self.identity();
        let (host, _) = split_endpoint(&self.endpoint)?;
        let mut last = None;
        for addr in resolve(&self.endpoint).await? {
            match renew(&self.state_dir, &current, addr, &host).await {
                Ok(renewed) => {
                    if let Ok(mut g) = self.identity.write() {
                        *g = Arc::new(renewed);
                    }
                    return Ok(());
                }
                Err(e) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| AgentError::Network("no address".into())))
    }

    /// Erneuert das Zertifikat sofort (Tests).
    pub async fn renew_for_test(&self) -> Result<()> {
        self.renew_now().await
    }
}

#[async_trait]
impl Source for Fetcher {
    async fn snapshot(&self) -> Result<Signed> {
        let body = self.get("/v1/snapshot", self.max_response_bytes).await?;
        Signed::decode(body.as_slice()).map_err(|e| net_err("invalid snapshot message", e))
    }

    async fn deltas(&self, from: u64) -> Result<Vec<Signed>> {
        let body = self
            .get(&format!("/v1/deltas?from={from}"), self.max_response_bytes)
            .await?;
        decode_deltas(&body)
    }

    async fn maintain(&self) {
        let id = self.identity();
        let Ok(v) = id.validity() else { return };
        let now = now_ms();
        if v.is_expired(now) {
            error!(
                "the agent certificate expired; renewal needs a valid certificate, \
                 re-enroll with a new token (swarmblock-bouncer-agent enroll)"
            );
            return;
        }
        if renewal_delay(&v, now, self.renew_fraction, random_unit()) > Duration::ZERO {
            if let Ok(mut s) = self.renew_state.lock() {
                *s = RenewState::default();
            }
            return;
        }
        if let Ok(s) = self.renew_state.lock() {
            if s.next_try.is_some_and(|t| Instant::now() < t) {
                return;
            }
        }
        match self.renew_now().await {
            Ok(()) => {
                info!("agent certificate renewed");
                if let Ok(mut s) = self.renew_state.lock() {
                    *s = RenewState::default();
                }
            }
            Err(e) => {
                warn!("certificate renewal failed: {e}");
                if let Ok(mut s) = self.renew_state.lock() {
                    let wait = retry_delay(s.attempts);
                    s.attempts = s.attempts.saturating_add(1);
                    s.next_try = Some(Instant::now() + wait);
                }
            }
        }
    }
}

/// Adresse des Pull-Endpunkts (für Never-Block-Hinweise des unprivilegierten
/// Prozesses).
pub async fn endpoint_addrs(cfg: &AgentConfig) -> Result<Vec<SocketAddr>> {
    let (host, port) = cfg.pull_endpoint()?;
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    resolve(&target).await
}

/// Dekodiert aneinandergereihte, längenpräfixierte `Signed`-Nachrichten.
pub fn decode_deltas(body: &[u8]) -> Result<Vec<Signed>> {
    let mut buf = body;
    let mut out = Vec::new();
    while !buf.is_empty() {
        if out.len() >= MAX_DELTAS_PER_RESPONSE {
            return Err(AgentError::Network(format!(
                "more than {MAX_DELTAS_PER_RESPONSE} deltas in one response"
            )));
        }
        out.push(
            Signed::decode_length_delimited(&mut buf)
                .map_err(|e| net_err("invalid delta stream", e))?,
        );
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn delta_stream_roundtrip_and_garbage() {
        let a = Signed {
            payload: vec![1, 2, 3],
            key_id: vec![4],
            signature: vec![5],
        };
        let b = Signed {
            payload: vec![9; 300],
            ..Default::default()
        };
        let mut body = Vec::new();
        a.encode_length_delimited(&mut body).unwrap();
        b.encode_length_delimited(&mut body).unwrap();
        assert_eq!(decode_deltas(&body).unwrap(), vec![a, b]);
        assert!(decode_deltas(&[]).unwrap().is_empty());
        assert!(decode_deltas(&[0xff, 0xff, 0xff]).is_err());
        assert!(decode_deltas(&[10, 1, 2]).is_err());
    }
}
