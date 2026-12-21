//! Fehlertypen des Bouncer-Agents.

use thiserror::Error;

/// Fehler des Agents (Konfiguration, Abruf, Zustand).
#[derive(Debug, Error)]
pub enum AgentError {
    /// Ungültige Konfiguration, Dateien oder Zustand.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// E/A-Fehler.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS-Konfiguration ungültig.
    #[error("tls error: {0}")]
    Tls(String),
    /// Netzwerkfehler beim Abruf.
    #[error("network error: {0}")]
    Network(String),
    /// Fehler der lokalen IPC zwischen den beiden Prozessen.
    #[error("ipc error: {0}")]
    Ipc(String),
}

/// Ergebnis-Alias.
pub type Result<T> = std::result::Result<T, AgentError>;

/// Fehler eines Backends (Ziel-Firewall).
#[derive(Debug, Error)]
pub enum BackendError {
    /// Ein Systemwerkzeug ließ sich nicht starten oder lief ins Zeitlimit.
    #[error("cannot run {program}: {detail}")]
    Exec {
        /// Aufgerufenes Programm.
        program: String,
        /// Grund.
        detail: String,
    },
    /// Ein Systemwerkzeug endete mit einem Fehler.
    #[error("{program} {action} failed (code {code:?}): {stderr}")]
    Failed {
        /// Aufgerufenes Programm.
        program: String,
        /// Kurzbeschreibung der Aktion.
        action: String,
        /// Exit-Code.
        code: Option<i32>,
        /// Fehlerausgabe (gekürzt).
        stderr: String,
    },
    /// Ausgabe des Werkzeugs nicht auswertbar.
    #[error("unexpected output of {program}: {detail}")]
    Output {
        /// Aufgerufenes Programm.
        program: String,
        /// Grund.
        detail: String,
    },
    /// Limit des Ziels würde überschritten.
    #[error("target limit exceeded: {0}")]
    Limit(String),
}
