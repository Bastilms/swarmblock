//! REST admin API (TECH_STACK 2.3 "Master", 5.9 "Admin access, roles and sessions"): own TLS
//! listener, API tokens, roles and scopes, rate limits, audit, OpenAPI.

pub mod access;
mod auth;
mod error;
mod guard;
mod handlers;
mod openapi;
mod panel;
mod server;
mod session;
pub mod source;
pub mod tokens;
mod types;
mod user_admin;

pub use auth::{
    ApiState, AuthKind, ClientAddr, Principal, CSRF_HEADER, SESSION_ABSOLUTE_MS, SESSION_COOKIE,
    SESSION_IDLE_MS,
};
pub use error::{ApiError, ErrorBody};
pub use openapi::ApiDoc;
pub use server::{
    admin_tls_config, bind_admin, check_bind_allowed, router, serve_admin, serve_admin_with,
    AdminListenerOptions,
};
pub(crate) use server::{serve_tls_http, ListenerHooks, ListenerLimits};
pub use types::*;
