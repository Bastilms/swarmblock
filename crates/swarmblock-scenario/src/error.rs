//! Error type of the scenario crate.

use thiserror::Error;

/// Errors when parsing, checking and loading scenarios.
#[derive(Debug, Error)]
pub enum ScenarioError {
    /// Scenario definition invalid.
    #[error("invalid scenario: {0}")]
    Invalid(String),
    /// Scenario package too large.
    #[error("scenario package too large ({size} > {max} bytes)")]
    TooLarge {
        /// Actual size.
        size: usize,
        /// Maximum permitted size.
        max: usize,
    },
    /// Package not decodable, or payload is not UTF-8/TOML.
    #[error("malformed scenario package: {0}")]
    Malformed(String),
    /// `key_id` of the package does not match the pinned key.
    #[error("scenario package signed by unknown key")]
    UnknownKey,
    /// Signature check failed.
    #[error("scenario package signature invalid")]
    BadSignature,
    /// Package version older than the last accepted one.
    #[error("scenario package version {got} is older than {min}")]
    Rollback {
        /// Version of the package.
        got: u64,
        /// Minimum accepted version.
        min: u64,
    },
    /// Unsigned local scenarios are not enabled.
    #[error("unsigned local scenarios are disabled (allow_unsigned_local_scenarios = false)")]
    UnsignedNotAllowed,
}
