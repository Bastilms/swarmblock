//! Fehlertyp des Client-Crates.

use thiserror::Error;

/// Fehler der Erkennungspipeline.
#[derive(Debug, Error)]
pub enum ClientError {
    /// Szenario-Format, Signatur oder Rollback-Schutz verletzt.
    #[error("{0}")]
    Scenario(#[from] swarmblock_scenario::ScenarioError),
    /// Nicht dekodierbare Daten.
    #[error("malformed data: {0}")]
    Malformed(String),
    /// Ungültige Konfiguration.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// E/A-Fehler.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// Datenbankfehler.
    #[error("database error: {0}")]
    Db(#[from] sqlx::Error),
    /// Migrationsfehler.
    #[error("migration error: {0}")]
    Migrate(#[from] sqlx::migrate::MigrateError),
    /// TLS-Konfiguration ungültig.
    #[error("tls error: {0}")]
    Tls(String),
    /// Fehler eines Durchsetzungs-Backends (nftables, ipset, ufw).
    #[error("enforcer backend error: {0}")]
    Backend(String),
    /// IPC-Fehler (Rahmen, Peer, Timeout).
    #[error("ipc error: {0}")]
    Ipc(String),
    /// Netzwerk-/RPC-Fehler bei der Kommunikation mit dem Master.
    #[error("network error: {0}")]
    Network(String),
    /// Fehlende Rechte des Prozesses.
    #[error("insufficient privileges: {0}")]
    Privilege(String),
    /// Wert außerhalb des zulässigen Bereichs.
    #[error("invalid value: {0}")]
    Invalid(&'static str),
}

/// Ergebnis-Alias.
pub type Result<T> = std::result::Result<T, ClientError>;
