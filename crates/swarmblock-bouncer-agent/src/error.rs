//! Error types of the agent.

use thiserror::Error;

/// Errors of the agent (configuration, retrieval, state).
#[derive(Debug, Error)]
pub enum AgentError {
    /// Invalid configuration, files or state.
    #[error("invalid configuration: {0}")]
    Config(String),
    /// I/O error.
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    /// TLS configuration invalid.
    #[error("tls error: {0}")]
    Tls(String),
    /// Network error during retrieval.
    #[error("network error: {0}")]
    Network(String),
    /// Error of the local IPC between the two processes.
    #[error("ipc error: {0}")]
    Ipc(String),
}

/// Result alias.
pub type Result<T> = std::result::Result<T, AgentError>;

/// Error of a backend (target firewall).
#[derive(Debug, Error)]
pub enum BackendError {
    /// A system tool could not be started or ran into the time limit.
    #[error("cannot run {program}: {detail}")]
    Exec {
        /// Called program.
        program: String,
        /// Reason.
        detail: String,
    },
    /// A system tool ended with an error.
    #[error("{program} {action} failed (code {code:?}): {stderr}")]
    Failed {
        /// Called program.
        program: String,
        /// Short description of the action.
        action: String,
        /// Exit code.
        code: Option<i32>,
        /// Error output (truncated).
        stderr: String,
    },
    /// Output of the tool cannot be evaluated.
    #[error("unexpected output of {program}: {detail}")]
    Output {
        /// Called program.
        program: String,
        /// Reason.
        detail: String,
    },
    /// Limit of the target would be exceeded.
    #[error("target limit exceeded: {0}")]
    Limit(String),
}

impl From<swarmblock_core::fsutil::FsError> for AgentError {
    fn from(e: swarmblock_core::fsutil::FsError) -> Self {
        match e {
            swarmblock_core::fsutil::FsError::Config(m) => Self::Config(m),
            swarmblock_core::fsutil::FsError::Io(e) => Self::Io(e),
        }
    }
}
