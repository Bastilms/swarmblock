//! Client-Daemon (Meilenstein 5a): Erkennungspipeline.
//!
//! Log sources (`source`) deliver `LogLine`s; the `detect::Detector` assigns them
//! to signed or locally approved scenarios (`scenario`) and produces
//! `detect::Detection`s; `state` holds offsets, outbox and local blocks in
//! SQLite. Milestone 5b: privileged enforcer process (`enforcer`
//! backends, `enforce` core logic, `ipc` Unix-socket protocol). Milestone
//! 5c: `config`, `enroll` (enrollment) and `daemon` (network daemon for the
//! master). Container logs: `docker_reader` (own process with the Docker socket)
//! and `source::{docker, kubernetes}`.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod config;
pub mod daemon;
pub mod detect;
pub mod docker_reader;
pub mod enforce;
pub mod enforcer;
pub mod enroll;
pub mod error;
pub(crate) mod fsutil;
pub mod ipc;
pub mod report;
pub mod scenario;
pub mod scenario_reload;
pub mod source;
pub mod state;
pub mod status;

pub use error::{ClientError, Result};

#[cfg(test)]
pub(crate) mod testutil;
