//! Library of `swarmblockctl`: arguments, connection (pinned CA, TLS 1.3 with
//! X25519MLKEM768), commands and output.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod cli;
pub mod commands;
pub mod conn;
pub mod output;

pub use commands::run;
