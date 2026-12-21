//! Master-Bibliothek: Konfiguration, Einrichtung, Enrollment, Schluesselspeicher,
//! Persistenzschicht, Decision-Bus, Client-Dienst, Bewertung, Verteilung,
//! Verwaltungs-API und Hintergrundjobs.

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
pub mod enroll;
pub mod error;
pub mod identity;
pub mod init;
pub mod jobs;
pub mod keystore;
pub mod metrics;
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
