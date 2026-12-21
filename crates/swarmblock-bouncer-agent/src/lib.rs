//! swarmblock bouncer agent: a small, read-only helper service for target hosts
//! without a remote API (BSD pf, Windows firewall). It fetches the signed blocklist
//! via pull (mTLS plus hybrid channel binding) from the remote bouncer; an
//! unprivileged process (`run`) is only transport, a small
//! privileged process (`apply-daemon`) checks the lists itself (hybrid
//! master signature, zone, version, `valid_until`) and reconciles the local
//! backend.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod agent;
pub mod applier;
pub mod apply;
pub mod backend;
pub mod config;
pub mod engine;
pub mod error;
pub mod fetch;
pub mod fsutil;
pub mod http;
pub mod identity;
pub mod ipc;
pub mod protect;

pub use error::{AgentError, BackendError, Result};
