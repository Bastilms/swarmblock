//! Real client IP of the admin API and source IP filter (TECH_STACK 5.1 "What counts as a
//! signal at all (spoofing exclusion)", 5.9 "Admin access, roles and sessions").
//! The client IP is the address of the TCP peer. Only if the peer is listed in
//! `admin_trusted_proxies` is `X-Forwarded-For` evaluated from right to left:
//! trusted hops are skipped, and the first untrusted address applies. An invalid entry discards
//! the header (the peer IP applies) and is counted. After that, the filter checks the IP against
//! `admin_allowed_sources` (403, before a token is checked).

use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::{Request, State};
use axum::http::HeaderMap;
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use ipnet::IpNet;
use swarmblock_core::net::normalize_ip;

use super::auth::{ApiState, ClientAddr};
use super::error::ApiError;

/// Real client IP of a request (after trusted-proxy evaluation).
#[derive(Debug, Clone, Copy)]
pub struct RealIp(pub IpAddr);

/// Result of the evaluation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    /// Real client IP (normalized).
    pub ip: IpAddr,
    /// `X-Forwarded-For` of a trusted proxy was invalid (peer IP used).
    pub invalid_header: bool,
}

fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&ip))
}

/// Determines the real client IP from the peer address and `X-Forwarded-For`.
#[must_use]
pub fn resolve_client_ip(peer: IpAddr, headers: &HeaderMap, trusted: &[IpNet]) -> Resolved {
    let peer = normalize_ip(peer);
    let direct = Resolved {
        ip: peer,
        invalid_header: false,
    };
    if trusted.is_empty() || !contains(trusted, peer) {
        return direct;
    }
    // Combine all header lines in order into one list.
    let mut entries: Vec<&str> = Vec::new();
    for value in headers.get_all("x-forwarded-for") {
        let Ok(text) = value.to_str() else {
            return Resolved {
                invalid_header: true,
                ..direct
            };
        };
        entries.extend(text.split(','));
    }
    for entry in entries.into_iter().rev() {
        let Ok(ip) = entry.trim().parse::<IpAddr>() else {
            return Resolved {
                invalid_header: true,
                ..direct
            };
        };
        let ip = normalize_ip(ip);
        if !contains(trusted, ip) {
            return Resolved {
                ip,
                invalid_header: false,
            };
        }
    }
    // No header or only trusted hops: peer IP.
    direct
}

/// Middleware: sets [`RealIp`] and rejects source IPs outside
/// `admin_allowed_sources` with 403.
pub async fn source_filter(
    State(st): State<Arc<ApiState>>,
    mut req: Request,
    next: Next,
) -> Response {
    let peer = req
        .extensions()
        .get::<ClientAddr>()
        .map_or(IpAddr::from([0, 0, 0, 0]), |a| a.0.ip());
    let resolved = resolve_client_ip(peer, req.headers(), &st.trusted_proxies);
    if resolved.invalid_header {
        // Continuing with the proxy address would let an attacker trigger the auth block of the
        // proxy IP (all users behind it would be locked out): reject without counting.
        crate::metrics::api_xff_invalid();
        tracing::warn!("admin api: invalid X-Forwarded-For from trusted proxy; request rejected");
        return ApiError::bad_request("invalid X-Forwarded-For header").into_response();
    }
    if !contains(&st.allowed_sources, resolved.ip) {
        crate::metrics::api_source_denied();
        tracing::warn!(ip = %resolved.ip, "admin api: source address not allowed");
        return ApiError::forbidden().into_response();
    }
    req.extensions_mut().insert(RealIp(resolved.ip));
    next.run(req).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::http::HeaderValue;

    fn nets(list: &[&str]) -> Vec<IpNet> {
        list.iter().map(|n| n.parse().unwrap()).collect()
    }

    fn headers(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn header_ignored_without_trusted_proxy() {
        let h = headers(&["198.51.100.9"]);
        let r = resolve_client_ip(ip("192.0.2.1"), &h, &[]);
        assert_eq!(r.ip, ip("192.0.2.1"));
        // Peer is not a trusted proxy
        let r = resolve_client_ip(ip("192.0.2.1"), &h, &nets(&["10.0.0.0/8"]));
        assert_eq!(r.ip, ip("192.0.2.1"));
        assert!(!r.invalid_header);
    }

    #[test]
    fn trusted_proxy_uses_forwarded_address() {
        let trusted = nets(&["10.0.0.0/8"]);
        let r = resolve_client_ip(ip("10.0.0.5"), &headers(&["198.51.100.9"]), &trusted);
        assert_eq!(r.ip, ip("198.51.100.9"));
        // No header: peer.
        let r = resolve_client_ip(ip("10.0.0.5"), &HeaderMap::new(), &trusted);
        assert_eq!(r.ip, ip("10.0.0.5"));
    }

    #[test]
    fn spoofed_left_entries_are_ignored_and_trusted_hops_skipped() {
        let trusted = nets(&["10.0.0.0/8"]);
        // Attacker sends "1.1.1.1"; the trusted proxy appends the real address,
        // a second trusted hop appends itself.
        let h = headers(&["1.1.1.1, 2.2.2.2", "198.51.100.9, 10.0.0.7"]);
        let r = resolve_client_ip(ip("10.0.0.5"), &h, &trusted);
        assert_eq!(r.ip, ip("198.51.100.9"));
        let r = resolve_client_ip(
            ip("10.0.0.5"),
            &headers(&["1.1.1.1, 203.0.113.4, 10.0.0.9, 10.0.0.7"]),
            &trusted,
        );
        assert_eq!(r.ip, ip("203.0.113.4"));
    }

    #[test]
    fn invalid_entries_fall_back_to_peer_and_are_flagged() {
        let trusted = nets(&["10.0.0.0/8"]);
        for bad in [
            "not-an-ip",
            "198.51.100.9, ",
            "198.51.100.9:80",
            "198.51.100.9, junk",
        ] {
            let r = resolve_client_ip(ip("10.0.0.5"), &headers(&[bad]), &trusted);
            assert_eq!(r.ip, ip("10.0.0.5"), "{bad}");
            assert!(r.invalid_header, "{bad}");
        }
        // An invalid entry to the left of the first untrusted address is not
        // evaluated.
        let r = resolve_client_ip(ip("10.0.0.5"), &headers(&["junk, 198.51.100.9"]), &trusted);
        assert_eq!(r.ip, ip("198.51.100.9"));
    }

    #[test]
    fn mapped_addresses_are_normalized() {
        let trusted = nets(&["10.0.0.0/8"]);
        let r = resolve_client_ip(
            ip("::ffff:10.0.0.5"),
            &headers(&["::ffff:198.51.100.9"]),
            &trusted,
        );
        assert_eq!(r.ip, ip("198.51.100.9"));
    }
}
