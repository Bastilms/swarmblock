//! Master library: configuration, setup, enrollment, key store,
//! persistence layer, decision bus, client service, evaluation, distribution,
//! management API and background jobs.

#![forbid(unsafe_code)]
#![deny(clippy::unwrap_used, clippy::expect_used)]
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod access;
pub mod admin;
pub mod allowlist;
pub mod allowlist_apply;
pub mod api;
pub mod bus;
pub mod clock;
pub mod config;
pub mod enforcer_report;
pub mod enroll;
pub mod error;
pub mod heartbeat_limit;
pub mod identity;
pub mod init;
pub mod jobs;
pub mod keystore;
pub mod known_services;
pub mod metrics;
pub mod own_addresses;
pub mod peer;
pub mod resolver;
pub mod run;
pub mod scenario_pkg;
pub mod serve;
pub mod service;
pub mod sessions;
pub mod signals;
pub mod state;
pub mod store;
pub mod token;
pub mod totp;
pub mod users;
pub mod util;
