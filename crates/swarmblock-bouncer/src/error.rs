//! Error types of the bouncer.

use thiserror::Error;

/// Errors of the bouncer (configuration, enrollment, runtime).
#[derive(Debug, Error)]
pub enum BouncerError {
    /// Invalid configuration or missing credentials.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS configuration invalid.
    #[error("tls error: {0}")]
    Tls(String),
    /// Network or RPC error when communicating with the master.
    #[error("network error: {0}")]
    Network(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, BouncerError>;

/// Error of a target backend. Never contains credentials.
#[derive(Debug, Error)]
pub enum TargetError {
    /// Credentials missing or unusable.
    #[error("credentials: {0}")]
    Credentials(String),
    /// Transport error (after retries).
    #[error("transport: {0}")]
    Transport(String),
    /// The target answered with an error.
    #[error("api error: {0}")]
    Api(String),
    /// Response cannot be evaluated.
    #[error("unexpected response: {0}")]
    Response(String),
    /// The limit of the target would be exceeded.
    #[error("target limit exceeded: {0}")]
    Limit(String),
    /// Time limit.
    #[error("timeout: {0}")]
    Timeout(String),
}

impl From<swarmblock_core::fsutil::FsError> for BouncerError {
    fn from(e: swarmblock_core::fsutil::FsError) -> Self {
        match e {
            swarmblock_core::fsutil::FsError::Config(m) => Self::Config(m),
            swarmblock_core::fsutil::FsError::Io(e) => Self::Io(e),
        }
    }
}
