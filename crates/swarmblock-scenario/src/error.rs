//! Fehlertyp des Szenario-Crates.

use thiserror::Error;

/// Fehler beim Parsen, Prüfen und Laden von Szenarien.
#[derive(Debug, Error)]
pub enum ScenarioError {
    /// Szenario-Definition ungültig.
    #[error("invalid scenario: {0}")]
    Invalid(String),
    /// Szenario-Paket zu groß.
    #[error("scenario package too large ({size} > {max} bytes)")]
    TooLarge {
        /// Tatsächliche Größe.
        size: usize,
        /// Erlaubte Höchstgröße.
        max: usize,
    },
    /// Paket nicht dekodierbar oder Payload kein UTF-8/TOML.
    #[error("malformed scenario package: {0}")]
    Malformed(String),
    /// `key_id` des Pakets passt nicht zum gepinnten Schlüssel.
    #[error("scenario package signed by unknown key")]
    UnknownKey,
    /// Signaturprüfung fehlgeschlagen.
    #[error("scenario package signature invalid")]
    BadSignature,
    /// Paketversion älter als die zuletzt akzeptierte.
    #[error("scenario package version {got} is older than {min}")]
    Rollback {
        /// Version des Pakets.
        got: u64,
        /// Mindestens akzeptierte Version.
        min: u64,
    },
    /// Unsignierte lokale Szenarien sind nicht freigeschaltet.
    #[error("unsigned local scenarios are disabled (allow_unsigned_local_scenarios = false)")]
    UnsignedNotAllowed,
}
