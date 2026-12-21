//! Echte Client-IP der Admin-API (TECH_STACK 5.1, 5.9) und Quell-IP-Filter.
//!
//! Die Client-IP ist die Adresse des TCP-Peers. Nur wenn der Peer in
//! `admin_trusted_proxies` steht, wird `X-Forwarded-For` von rechts nach links
//! ausgewertet: vertrauenswuerdige Hops werden uebersprungen, die erste nicht
//! vertrauenswuerdige Adresse gilt. Ein ungueltiger Eintrag verwirft den Header
//! (es gilt die Peer-IP) und wird gezaehlt. Danach prueft der Filter die IP gegen
//! `admin_allowed_sources` (403, bevor ein Token geprueft wird).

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

/// Echte Client-IP einer Anfrage (nach der Trusted-Proxy-Auswertung).
#[derive(Debug, Clone, Copy)]
pub struct RealIp(pub IpAddr);

/// Ergebnis der Auswertung.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Resolved {
    /// Echte Client-IP (normalisiert).
    pub ip: IpAddr,
    /// `X-Forwarded-For` eines vertrauten Proxys war ungueltig (Peer-IP verwendet).
    pub invalid_header: bool,
}

fn contains(nets: &[IpNet], ip: IpAddr) -> bool {
    nets.iter().any(|n| n.contains(&ip))
}

/// Bestimmt die echte Client-IP aus Peer-Adresse und `X-Forwarded-For`.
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
    // Alle Header-Zeilen in Reihenfolge zu einer Liste zusammenfassen.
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
    // Kein Header oder nur vertrauenswuerdige Hops: Peer-IP.
    direct
}

/// Middleware: setzt [`RealIp`] und lehnt Quell-IPs ausserhalb von
/// `admin_allowed_sources` mit 403 ab.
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
        // Mit der Proxy-Adresse weiterzumachen liesse einen Angreifer die Auth-Sperre der
        // Proxy-IP ausloesen (alle Nutzer dahinter waeren ausgesperrt): ablehnen, ohne zu zaehlen.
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
        // Peer ist kein vertrauter Proxy
        let r = resolve_client_ip(ip("192.0.2.1"), &h, &nets(&["10.0.0.0/8"]));
        assert_eq!(r.ip, ip("192.0.2.1"));
        assert!(!r.invalid_header);
    }

    #[test]
    fn trusted_proxy_uses_forwarded_address() {
        let trusted = nets(&["10.0.0.0/8"]);
        let r = resolve_client_ip(ip("10.0.0.5"), &headers(&["198.51.100.9"]), &trusted);
        assert_eq!(r.ip, ip("198.51.100.9"));
        // Kein Header: Peer.
        let r = resolve_client_ip(ip("10.0.0.5"), &HeaderMap::new(), &trusted);
        assert_eq!(r.ip, ip("10.0.0.5"));
    }

    #[test]
    fn spoofed_left_entries_are_ignored_and_trusted_hops_skipped() {
        let trusted = nets(&["10.0.0.0/8"]);
        // Angreifer sendet "1.1.1.1"; der vertraute Proxy haengt die echte Adresse an,
        // ein zweiter vertrauter Hop haengt sich selbst an.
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
        // Ein ungueltiger Eintrag links der ersten nicht vertrauten Adresse wird nicht
        // ausgewertet.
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
