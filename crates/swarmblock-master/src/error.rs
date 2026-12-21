//! Fehlertyp fuer Einrichtung, CLI-Befehle und Listener des Masters.

use crate::config::ConfigError;
use crate::keystore::KeyStoreError;
use crate::store::StoreError;

/// Fehler des Masters (ausserhalb der gRPC-Handler).
#[derive(Debug, thiserror::Error)]
pub enum MasterError {
    /// Konfiguration.
    #[error(transparent)]
    Config(#[from] ConfigError),
    /// Persistenzschicht.
    #[error(transparent)]
    Store(#[from] StoreError),
    /// Schluesselspeicher.
    #[error(transparent)]
    KeyStore(#[from] KeyStoreError),
    /// Zertifikate.
    #[error(transparent)]
    Pki(#[from] swarmblock_core::pki::PkiError),
    /// Krypto.
    #[error(transparent)]
    Crypto(#[from] swarmblock_core::crypto::CryptoError),
    /// TLS-Konfiguration.
    #[error(transparent)]
    Tls(#[from] swarmblock_core::tls::TlsError),
    /// Enrollment-Token.
    #[error(transparent)]
    Token(#[from] swarmblock_core::enroll_token::EnrollTokenError),
    /// Dateisystem.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// gRPC-Server.
    #[error("server error: {0}")]
    Server(#[from] tonic::transport::Error),
    /// Master ist bereits initialisiert.
    #[error("master is already initialized (database or key material exists)")]
    AlreadyInitialized,
    /// Master ist noch nicht initialisiert.
    #[error("master is not initialized (run `init` first)")]
    NotInitialized,
    /// Ungueltige Eingabe oder inkonsistenter Zustand.
    #[error("{0}")]
    Invalid(String),
}
