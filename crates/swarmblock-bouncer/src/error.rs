//! Fehlertypen des Bouncers.

use thiserror::Error;

/// Fehler des Bouncers (Konfiguration, Enrollment, Laufzeit).
#[derive(Debug, Error)]
pub enum BouncerError {
    /// Ungültige Konfiguration oder fehlende Zugangsdaten.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// E/A-Fehler.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS-Konfiguration ungültig.
    #[error("tls error: {0}")]
    Tls(String),
    /// Netzwerk-/RPC-Fehler bei der Kommunikation mit dem Master.
    #[error("network error: {0}")]
    Network(String),
}

/// Ergebnis-Alias.
pub type Result<T> = std::result::Result<T, BouncerError>;

/// Fehler eines Ziel-Backends. Enthält nie Zugangsdaten.
#[derive(Debug, Error)]
pub enum TargetError {
    /// Zugangsdaten fehlen oder sind unbrauchbar.
    #[error("credentials: {0}")]
    Credentials(String),
    /// Transportfehler (nach Wiederholungen).
    #[error("transport: {0}")]
    Transport(String),
    /// Das Ziel antwortete mit einem Fehler.
    #[error("api error: {0}")]
    Api(String),
    /// Antwort nicht auswertbar.
    #[error("unexpected response: {0}")]
    Response(String),
    /// Limit des Ziels würde überschritten.
    #[error("target limit exceeded: {0}")]
    Limit(String),
    /// Zeitlimit.
    #[error("timeout: {0}")]
    Timeout(String),
}
