//! Error type of the client crate.

use thiserror::Error;

/// Error of the detection pipeline.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Scenario format, signature or rollback protection violated.
    #[error("{0}")]
    Scenario(#[from] swarmblock_scenario::ScenarioError),
    /// Undecodable data.
    #[error("malformed data: {0}")]
    Malformed(String),
    /// Invalid configuration.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Datenbankfehler.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Migrationsfehler.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// Invalid TLS configuration.
    #[error("tls error: {0}")]
    Tls(String),
    /// Error of an enforcement backend (nftables, ipset, ufw).
    #[error("enforcer backend error: {0}")]
    Backend(String),
    /// IPC error (frame, peer, timeout).
    #[error("ipc error: {0}")]
    Ipc(String),
    /// Network/RPC error when communicating with the master.
    #[error("network error: {0}")]
    Network(String),
    /// Missing permissions of the process.
    #[error("insufficient privileges: {0}")]
    Privilege(String),
    /// Value outside the permitted range.
    #[error("invalid value: {0}")]
    Invalid(&'static str),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, ClientError>;

impl From<swarmblock_core::fsutil::FsError> for ClientError {
    fn from(e: swarmblock_core::fsutil::FsError) -> Self {
        match e {
            swarmblock_core::fsutil::FsError::Config(m) => Self::Config(m),
            swarmblock_core::fsutil::FsError::Io(e) => Self::Io(e),
        }
    }
}
