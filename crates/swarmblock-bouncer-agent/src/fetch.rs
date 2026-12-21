//! Retrieval from the pull endpoint of the remote bouncer (TECH_STACK 2.10, 3, 5.11).
//!
//! * TLS 1.3, exclusively `X25519MLKEM768`
//!   (`swarmblock_core::tls::crypto_provider`), no fallback, no session
//!   resumption.
//! * Authentication: mTLS with the agent certificate of the own CA of the
//!   remote bouncer **and** hybrid channel binding against the hybrid key of the
//!   endpoint pinned at enrollment (before HTTP, see
//!   `swarmblock_core::pull_transport`). The only trust anchor is the pinned
//!   CA; no system roots, no proxies, no redirects.
//! * A fresh, bound connection per request; responses are read as a stream
//!   with a hard size limit; time limits for setup and request.
//! * The certificate is short-lived and is renewed before expiry
//!   ([`Source::maintain`], `identity::renew`).
//!
//! The responses are unchanged and signed by the master; this module checks
//! nothing of this (the privileged process does that), it only delivers the
//! decoded `Signed` messages.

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

/// Maximum number of deltas per response.
const MAX_DELTAS_PER_RESPONSE: usize = 4096;

/// Source of the signed list messages.
#[async_trait]
pub trait Source: Send + Sync {
    /// Fetches the latest signed snapshot.
    async fn snapshot(&self) -> Result<Signed>;
    /// Fetches the signed deltas with `from_version >= from`.
    async fn deltas(&self, from: u64) -> Result<Vec<Signed>>;
    /// Maintenance before a retrieval (certificate renewal). Errors are
    /// logged, never propagated.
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

/// Client for the pull endpoint (mTLS plus channel binding).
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
    /// Builds the client from the configuration and the stored identity.
    pub fn new(cfg: &AgentConfig) -> Result<Self> {
        let identity = AgentIdentity::load(&cfg.state_dir)?;
        Self::with_identity(cfg, identity)
    }

    /// Like [`Fetcher::new`], with an existing identity.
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

    /// Current identity (for tests and status).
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

    /// Renews the certificate immediately (tests).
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

/// Address of the pull endpoint (for never-block notes of the unprivileged
/// process).
pub async fn endpoint_addrs(cfg: &AgentConfig) -> Result<Vec<SocketAddr>> {
    let (host, port) = cfg.pull_endpoint()?;
    let target = if host.contains(':') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    };
    resolve(&target).await
}

/// Decodes concatenated, length-prefixed `Signed` messages.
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
