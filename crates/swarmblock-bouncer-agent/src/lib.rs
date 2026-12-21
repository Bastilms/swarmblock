//! swarmblock Bouncer-Agent: kleiner, nur lesender Hilfsdienst für Zielhosts
//! ohne Remote-API (BSD pf, Windows-Firewall). Holt die signierte Blockliste
//! per Pull (mTLS plus hybride Kanalbindung) vom Remote-Bouncer; ein
//! unprivilegierter Prozess (`run`) ist nur Transport, ein kleiner
//! privilegierter Prozess (`apply-daemon`) prüft die Listen selbst (hybride
//! Master-Signatur, Zone, Version, `valid_until`) und gleicht das lokale
//! Backend ab.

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
