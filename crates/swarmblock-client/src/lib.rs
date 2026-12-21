//! Client-Daemon (Meilenstein 5a): Erkennungspipeline.
//!
//! Log-Quellen (`source`) liefern `LogLine`s, der `detect::Detector` ordnet sie
//! signierten bzw. lokal freigegebenen Szenarien (`scenario`) zu und erzeugt
//! `detect::Detection`s; `state` hält Offsets, Outbox und lokale Sperren in
//! SQLite. Meilenstein 5b: privilegierter Enforcer-Prozess (`enforcer`
//! Backends, `enforce` Kernlogik, `ipc` Unix-Socket-Protokoll). Meilenstein
//! 5c: `config`, `enroll` (Enrollment) und `daemon` (Netzwerk-Daemon zum
//! Master). Container-Logs: `docker_reader` (eigener Prozess mit Docker-Socket)
//! und `source::{docker, kubernetes}`.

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
pub mod scenario;
pub mod scenario_reload;
pub mod source;
pub mod state;

pub use error::{ClientError, Result};

#[cfg(test)]
pub(crate) mod testutil;
