//! swarmblock remote bouncer: obtains the signed blocklist from the master,
//! checks every message itself and reconciles target backends (Cloudflare, AWS WAF,
//! OPNsense) as well as an optional pull endpoint with it.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod admin;
pub mod agent_pull;
pub mod agents;
pub mod config;
pub mod daemon;
pub mod engine;
pub mod enroll;
pub mod error;
pub mod fsutil;
pub mod metrics;
pub mod pull;
pub mod pull_tokens;
pub mod target;

pub use error::{BouncerError, Result};
