//! Error type for setup, CLI commands and listeners of the master.

use crate::config::ConfigError;
use crate::keystore::KeyStoreError;
use crate::store::StoreError;

/// Error of the master (outside the gRPC handlers).
#[derive(Debug, thiserror::Error)]
pub enum MasterError {
    /// Configuration.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Persistence layer.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Key store.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    /// Certificates.
    #[error(transparent)]
    Pki(#[from] swarmblock_core::pki::PkiError),
    /// Crypto.
    #[error(transparent)]
    Crypto(#[from] swarmblock_core::crypto::CryptoError),
    /// TLS configuration.
    #[error(transparent)]
    Tls(#[from] swarmblock_core::tls::TlsError),
    /// Enrollment token.
    #[error(transparent)]
    Token(#[from] swarmblock_core::enroll_token::EnrollTokenError),
    /// File system.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// gRPC server.
    #[error("server error: {0}")]
    Server(#[from] tonic::transport::Error),
    /// Master is already initialized.
    #[error("master is already initialized (database or key material exists)")]
    AlreadyInitialized,
    /// Master is not yet initialized.
    #[error("master is not initialized (run `init` first)")]
    NotInitialized,
    /// Invalid input or inconsistent state.
    #[error("{0}")]
    Invalid(String),
}
