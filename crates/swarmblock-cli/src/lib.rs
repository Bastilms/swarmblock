//! Bibliothek von `swarmblockctl`: Argumente, Verbindung (gepinnte CA, TLS 1.3 mit
//! X25519MLKEM768), Befehle und Ausgabe.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cli;
pub mod commands;
pub mod conn;
pub mod output;

pub use commands::run;
