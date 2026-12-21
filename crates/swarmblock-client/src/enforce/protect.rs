//! Selbstschutz: Ableitung der Never-Block-Menge aus dem System
//! (TECH_STACK.md 2.2, "Selbstschutz").
//!
//! Eigene Interface-Adressen (`if-addrs`), Default-Gateway
//! (`/proc/net/route`, `/proc/net/ipv6_route`), DNS-Resolver
//! (`/etc/resolv.conf`) und die konfigurierten Master-Endpunkte (IP-Literale).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;

use ipnet::IpNet;

use crate::error::{ClientError, Result};

/// Quellen der Ableitung (Pfade sind für Tests austauschbar).
#[derive(Debug, Clone)]
pub struct ProtectSources {
    /// `/proc/net/route`.
    pub route_v4: PathBuf,
    /// `/proc/net/ipv6_route`.
    pub route_v6: PathBuf,
    /// `/etc/resolv.conf`.
    pub resolv_conf: PathBuf,
    /// Master-Endpunkte als IP-Literale (optional mit Port).
    pub master_endpoints: Vec<IpAddr>,
    /// Interface-Adressen berücksichtigen.
    pub interfaces: bool,
}

impl ProtectSources {
    /// Standardpfade des Systems.
    #[must_use]
    pub fn system(master_endpoints: Vec<IpAddr>) -> Self {
        Self {
            route_v4: "/proc/net/route".into(),
            route_v6: "/proc/net/ipv6_route".into(),
            resolv_conf: "/etc/resolv.conf".into(),
            master_endpoints,
            interfaces: true,
        }
    }
}

/// Parst Master-Endpunkte: nur IP-Literale (`1.2.3.4`, `[::1]:8443`,
/// `1.2.3.4:8443`). Hostnamen werden abgelehnt, weil der Enforcer-Prozess
/// keinen Netzwerkzugriff (DNS) hat. Den Master-Hostnamen aus `client.toml`
/// löst der Client-Daemon auf und schützt ihn automatisch.
pub fn parse_endpoints(entries: &[String]) -> Result<Vec<IpAddr>> {
    entries
        .iter()
        .map(|e| {
            e.parse::<IpAddr>()
                .or_else(|_| e.parse::<SocketAddr>().map(|s| s.ip()))
                .map_err(|_| {
                    ClientError::Config(format!(
                        "master endpoint {e:?} is not an IP literal: the enforcer has no DNS, \
                         so use an IP address here. The client daemon protects the master \
                         hostname from client.toml (master.addr) automatically"
                    ))
                })
        })
        .collect()
}

/// Default-Gateway aus `/proc/net/route`.
#[must_use]
pub fn parse_proc_net_route(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 8 || f[1] != "00000000" || f[7] != "00000000" {
            continue;
        }
        let Ok(gw) = u32::from_str_radix(f[2], 16) else {
            continue;
        };
        if gw != 0 {
            out.push(IpAddr::V4(Ipv4Addr::from(gw.to_le_bytes())));
        }
    }
    out
}

/// Default-Gateway aus `/proc/net/ipv6_route`.
#[must_use]
pub fn parse_proc_net_ipv6_route(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for line in text.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 6 || f[0].len() != 32 || f[4].len() != 32 {
            continue;
        }
        if f[0].chars().any(|c| c != '0') || f[1] != "00" {
            continue;
        }
        if let Ok(nh) = u128::from_str_radix(f[4], 16) {
            if nh != 0 {
                out.push(IpAddr::V6(Ipv6Addr::from(nh)));
            }
        }
    }
    out
}

/// `nameserver`-Zeilen aus `resolv.conf`.
#[must_use]
pub fn parse_resolv_conf(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let l = l.split('#').next().unwrap_or("").trim();
            let rest = l.strip_prefix("nameserver")?;
            let addr = rest.trim().split('%').next()?;
            addr.parse().ok()
        })
        .collect()
}

fn read(path: &std::path::Path) -> String {
    std::fs::read_to_string(path).unwrap_or_default()
}

/// Leitet die abgeleitete Never-Block-Menge ab (Einzeladressen).
#[must_use]
pub fn derive(src: &ProtectSources) -> Vec<IpNet> {
    let mut ips: Vec<IpAddr> = Vec::new();
    if src.interfaces {
        match if_addrs::get_if_addrs() {
            Ok(v) => ips.extend(v.into_iter().map(|i| i.ip())),
            Err(e) => tracing::warn!("cannot list interface addresses: {e}"),
        }
    }
    ips.extend(parse_proc_net_route(&read(&src.route_v4)));
    ips.extend(parse_proc_net_ipv6_route(&read(&src.route_v6)));
    ips.extend(parse_resolv_conf(&read(&src.resolv_conf)));
    ips.extend(src.master_endpoints.iter().copied());
    let mut nets: Vec<IpNet> = ips
        .into_iter()
        .map(|ip| IpNet::from(swarmblock_core::net::normalize_ip(ip)))
        .collect();
    nets.sort();
    nets.dedup();
    nets
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_v4_default_gateway() {
        let t =
            "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
                 eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
                 eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n\
                 eth1\t0000000A\t0100000A\t0003\t0\t0\t100\t000000FF\t0\t0\t0\n";
        assert_eq!(
            parse_proc_net_route(t),
            vec!["192.168.2.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn route_v6_default_gateway() {
        let t = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n\
                 20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n\
                 00000000000000000000000000000000 00 00000000000000000000000000000000 00 00000000000000000000000000000000 ffffffff 00000001 00000000 00200200 lo\n";
        assert_eq!(
            parse_proc_net_ipv6_route(t),
            vec!["fe80::1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn resolv_conf_nameservers() {
        let t = "# comment\nsearch example.org\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver bogus\n  nameserver 2001:db8::53 # c\n";
        let v = parse_resolv_conf(t);
        assert_eq!(
            v,
            vec![
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
    }

    #[test]
    fn endpoints_must_be_ip_literals() {
        let ok = parse_endpoints(&[
            "203.0.113.5".into(),
            "203.0.113.6:8443".into(),
            "[2001:db8::1]:443".into(),
        ])
        .unwrap();
        assert_eq!(ok.len(), 3);
    }

    #[test]
    fn endpoints_reject_hostnames_with_hint() {
        for entry in [
            "master.example.org:8443",
            "master.example.org",
            "-bad.example.org",
            "bad_name.example.org:8443",
            "",
        ] {
            let err = parse_endpoints(&[entry.into()]).unwrap_err().to_string();
            assert!(err.contains("has no DNS"), "{err}");
            assert!(err.contains("use an IP address"), "{err}");
            assert!(err.contains("master.addr"), "{err}");
            assert!(err.contains("client.toml"), "{err}");
        }
    }

    #[test]
    fn derive_combines_all_sources() {
        let dir = crate::testutil::TempDir::new();
        let route = dir.path().join("route");
        std::fs::write(
            &route,
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n",
        )
        .unwrap();
        let resolv = dir.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 198.51.100.53\n").unwrap();
        let nets = derive(&ProtectSources {
            route_v4: route,
            route_v6: dir.path().join("missing"),
            resolv_conf: resolv,
            master_endpoints: vec!["203.0.113.5".parse().unwrap()],
            interfaces: false,
        });
        let s: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(
            s,
            vec!["192.168.0.1/32", "198.51.100.53/32", "203.0.113.5/32"]
        );
        // mit Interfaces: mindestens eine Adresse (Loopback)
        let with_if = derive(&ProtectSources {
            interfaces: true,
            route_v4: "/nonexistent".into(),
            route_v6: "/nonexistent".into(),
            resolv_conf: "/nonexistent".into(),
            master_endpoints: vec![],
        });
        assert!(!with_if.is_empty());
    }
}
