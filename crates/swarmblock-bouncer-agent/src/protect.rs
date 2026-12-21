//! Selbstschutz: Ableitung der Never-Block-Menge aus dem System
//! (TECH_STACK 2.10 "Never-Block-Menge und Allowlist", 2.2 "Selbstschutz").
//!
//! Eigene Interface-Adressen, Default-Gateway, DNS-Resolver und der Endpunkt
//! des Remote-Bouncers. Die Ableitung läuft im privilegierten Prozess und
//! wird bei jedem Durchlauf neu gebildet; je Quelle bleibt der letzte
//! erfolgreiche Stand erhalten ([`Deriver`]); der Endpunkt kommt als IP-Literal aus
//! der Konfiguration, aufgelöste Adressen meldet der unprivilegierte Prozess
//! (nur als Host-Adressen, begrenzt; sie können nur schützen).
//!
//! * Interfaces: `if-addrs` (Linux, BSD, Windows).
//! * Default-Gateway: Linux `/proc/net/route` und `/proc/net/ipv6_route`;
//!   FreeBSD/OpenBSD `netstat -rn`; Windows `route print` (nur Parser und
//!   Aufruf skizziert, nicht auf Windows ausgeführt).
//! * DNS-Resolver: `/etc/resolv.conf` (Unix). Windows: noch nicht abgeleitet
//!   (die Resolver stehen dort in `never_block` einzutragen).

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

use ipnet::IpNet;

use crate::backend::exec::Exec;

/// Wie der Default-Gateway ermittelt wird.
#[derive(Debug, Clone)]
pub enum GatewaySource {
    /// Linux: `/proc/net/route` und `/proc/net/ipv6_route` (Pfade
    /// austauschbar für Tests).
    Proc {
        /// IPv4-Routen.
        route_v4: PathBuf,
        /// IPv6-Routen.
        route_v6: PathBuf,
    },
    /// BSD: Ausgabe von `netstat -rn`.
    Netstat {
        /// Absoluter Pfad von `netstat`.
        program: String,
    },
    /// Windows: Ausgabe von `route print`.
    RoutePrint {
        /// Absoluter Pfad von `route.exe`.
        program: String,
    },
    /// Nicht ableiten.
    None,
}

/// Quellen der Ableitung.
#[derive(Debug, Clone)]
pub struct ProtectSources {
    /// Gateway-Quelle.
    pub gateway: GatewaySource,
    /// `/etc/resolv.conf` (leer: nicht auswerten).
    pub resolv_conf: Option<PathBuf>,
    /// Interface-Adressen berücksichtigen.
    pub interfaces: bool,
    /// Zusätzliche feste Adressen (z. B. IP-Literal des Remote-Bouncers).
    pub extra: Vec<IpAddr>,
}

impl ProtectSources {
    /// Standardquellen des Systems.
    #[must_use]
    pub fn system(extra: Vec<IpAddr>) -> Self {
        #[cfg(target_os = "linux")]
        let gateway = GatewaySource::Proc {
            route_v4: "/proc/net/route".into(),
            route_v6: "/proc/net/ipv6_route".into(),
        };
        #[cfg(all(unix, not(target_os = "linux")))]
        let gateway = GatewaySource::Netstat {
            program: "/usr/bin/netstat".into(),
        };
        #[cfg(windows)]
        let gateway = GatewaySource::RoutePrint {
            program: r"C:\Windows\System32\route.exe".into(),
        };
        Self {
            gateway,
            resolv_conf: if cfg!(unix) {
                Some("/etc/resolv.conf".into())
            } else {
                None
            },
            interfaces: true,
            extra,
        }
    }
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

/// Default-Gateways aus `netstat -rn` (FreeBSD/OpenBSD): Zeilen
/// `default <gateway> <flags> ...`; ein Zonenanhang (`fe80::1%em0`) entfällt.
#[must_use]
pub fn parse_netstat_default(text: &str) -> Vec<IpAddr> {
    text.lines()
        .filter_map(|l| {
            let mut f = l.split_whitespace();
            if f.next()? != "default" {
                return None;
            }
            f.next()?.split('%').next()?.parse::<IpAddr>().ok()
        })
        .collect()
}

/// Default-Gateways aus `route print` (Windows): Zeilen
/// `0.0.0.0 0.0.0.0 <gateway> <interface> <metric>` bzw. IPv6
/// `<if> <metric> ::/0 <gateway>`.
#[must_use]
pub fn parse_route_print(text: &str) -> Vec<IpAddr> {
    let mut out = Vec::new();
    for l in text.lines() {
        let f: Vec<&str> = l.split_whitespace().collect();
        if f.len() >= 5 && f[0] == "0.0.0.0" && f[1] == "0.0.0.0" {
            if let Ok(ip) = f[2].parse::<IpAddr>() {
                out.push(ip);
            }
        } else if f.len() >= 4 && f[2] == "::/0" {
            if let Ok(ip) = f[3].split('%').next().unwrap_or("").parse::<IpAddr>() {
                out.push(ip);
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

type SourceResult = std::result::Result<Vec<IpAddr>, String>;

fn read(path: &std::path::Path) -> std::io::Result<String> {
    std::fs::read_to_string(path)
}

async fn gateways(src: &GatewaySource, exec: &dyn Exec) -> SourceResult {
    let run = |program: &str, args: &[&str]| {
        let args: Vec<String> = args.iter().map(|s| (*s).to_owned()).collect();
        let program = program.to_owned();
        async move { exec.run(&program, &args, None).await }
    };
    match src {
        GatewaySource::Proc { route_v4, route_v6 } => {
            let mut v = parse_proc_net_route(
                &read(route_v4).map_err(|e| format!("{}: {e}", route_v4.display()))?,
            );
            // Ohne IPv6 fehlt die Datei legitim.
            match read(route_v6) {
                Ok(t) => v.extend(parse_proc_net_ipv6_route(&t)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{}: {e}", route_v6.display())),
            }
            Ok(v)
        }
        GatewaySource::Netstat { program } => match run(program, &["-rn"]).await {
            Ok(o) if o.success() => Ok(parse_netstat_default(&o.stdout)),
            Ok(o) => Err(format!("{program} -rn failed (code {:?})", o.code)),
            Err(e) => Err(format!("cannot run {program}: {e}")),
        },
        GatewaySource::RoutePrint { program } => match run(program, &["print"]).await {
            Ok(o) if o.success() => Ok(parse_route_print(&o.stdout)),
            Ok(o) => Err(format!("{program} print failed (code {:?})", o.code)),
            Err(e) => Err(format!("cannot run {program}: {e}")),
        },
        GatewaySource::None => Ok(Vec::new()),
    }
}

/// Aufeinanderfolgende erfolgreiche, aber leere Ergebnisse, bevor eine
/// zuvor nicht leere Quelle als wirklich leer gilt.
pub const EMPTY_CONFIRMATIONS: u32 = 3;
/// Fehlerwarnungen einer Quelle höchstens bei jedem n-ten aufeinanderfolgenden
/// Fehler (der erste wird immer gemeldet).
const WARN_EVERY: u64 = 20;

/// Letzter erfolgreicher Stand einer Quelle.
///
/// Die Menge schrumpft nur durch eine erfolgreiche, nicht leere Ableitung oder
/// nach [`EMPTY_CONFIRMATIONS`] aufeinanderfolgenden erfolgreichen leeren
/// Ergebnissen. Fehler und einzelne leere Ergebnisse (Netzflap, Timeout)
/// behalten den letzten Stand: sonst könnte Gateway oder Resolver gesperrt
/// werden (Never-Block fiele weg).
#[derive(Debug, Default)]
struct SourceState {
    last: Vec<IpAddr>,
    empty_streak: u32,
    consecutive_failures: u64,
}

impl SourceState {
    /// Übernimmt ein Ergebnis; liefert `true` bei einem Fehler.
    fn update(&mut self, name: &str, res: SourceResult) -> bool {
        match res {
            Err(e) => {
                self.consecutive_failures += 1;
                if self.consecutive_failures % WARN_EVERY == 1 {
                    tracing::warn!(
                        "cannot derive the protected {name} ({} in a row): {e}; keeping the last known state ({} addresses)",
                        self.consecutive_failures,
                        self.last.len()
                    );
                }
                true
            }
            Ok(v) => {
                self.consecutive_failures = 0;
                if v.is_empty() && !self.last.is_empty() {
                    self.empty_streak += 1;
                    if self.empty_streak >= EMPTY_CONFIRMATIONS {
                        tracing::warn!(
                            "the {name} source stayed empty for {} runs; dropping its protected addresses",
                            self.empty_streak
                        );
                        self.last.clear();
                        self.empty_streak = 0;
                    }
                } else {
                    self.empty_streak = 0;
                    self.last = v;
                }
                false
            }
        }
    }
}

/// Zustandsbehaftete Ableitung der Never-Block-Menge (je Quelle der letzte
/// erfolgreiche Stand).
#[derive(Debug, Default)]
pub struct Deriver {
    interfaces: SourceState,
    gateways: SourceState,
    resolvers: SourceState,
    failures: u64,
}

impl Deriver {
    /// Neuer Zustand (noch nichts abgeleitet).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Anzahl fehlgeschlagener Quellenabfragen seit dem Start.
    #[must_use]
    pub fn failures(&self) -> u64 {
        self.failures
    }

    /// Leitet die Never-Block-Menge ab (Einzeladressen, sortiert, ohne
    /// Doppelte).
    pub async fn derive(&mut self, src: &ProtectSources, exec: &dyn Exec) -> Vec<IpNet> {
        let mut ips: Vec<IpAddr> = Vec::new();
        if src.interfaces {
            let res = if_addrs::get_if_addrs()
                .map(|v| v.into_iter().map(|i| i.ip()).collect())
                .map_err(|e| e.to_string());
            self.failures += u64::from(self.interfaces.update("interface addresses", res));
            ips.extend(&self.interfaces.last);
        }
        let res = gateways(&src.gateway, exec).await;
        self.failures += u64::from(self.gateways.update("gateways", res));
        ips.extend(&self.gateways.last);
        if let Some(p) = &src.resolv_conf {
            let res = read(p)
                .map(|t| parse_resolv_conf(&t))
                .map_err(|e| format!("{}: {e}", p.display()));
            self.failures += u64::from(self.resolvers.update("resolvers", res));
            ips.extend(&self.resolvers.last);
        }
        ips.extend(src.extra.iter().copied());
        let mut nets: Vec<IpNet> = ips
            .into_iter()
            .map(|ip| IpNet::from(swarmblock_core::net::normalize_ip(ip)))
            .collect();
        nets.sort();
        nets.dedup();
        nets
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::exec::{ExecOutput, SystemExec};
    use crate::fsutil::TempDir;
    use async_trait::async_trait;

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
    fn netstat_default_gateways() {
        let t = "Routing tables\n\nInternet:\nDestination        Gateway            Flags     Netif Expire\n\
                 default            192.0.2.1          UGS         em0\n\
                 10.0.0.0/8         link#1             U           em0\n\
                 \nInternet6:\nDestination                       Gateway                       Flags     Netif Expire\n\
                 default                           fe80::1%em0                   UGS         em0\n\
                 ::1                               link#2                        UHS         lo0\n";
        assert_eq!(
            parse_netstat_default(t),
            vec![
                "192.0.2.1".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
    }

    #[test]
    fn windows_route_print_gateways() {
        let t = "IPv4 Route Table\n          0.0.0.0          0.0.0.0     192.0.2.254     192.0.2.10     25\n\
                 \x20         10.0.0.0      255.0.0.0         On-link      10.0.0.5    281\n\
                 IPv6 Route Table\n  12    281 ::/0                     fe80::1\n";
        assert_eq!(
            parse_route_print(t),
            vec![
                "192.0.2.254".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap()
            ]
        );
    }

    #[test]
    fn resolv_conf_nameservers() {
        let t = "# comment\nsearch example.org\nnameserver 192.0.2.53\nnameserver fe80::1%eth0\nnameserver bogus\n  nameserver 2001:db8::53 # c\n";
        assert_eq!(
            parse_resolv_conf(t),
            vec![
                "192.0.2.53".parse::<IpAddr>().unwrap(),
                "fe80::1".parse().unwrap(),
                "2001:db8::53".parse().unwrap()
            ]
        );
    }

    struct FakeExec(String);
    #[async_trait]
    impl Exec for FakeExec {
        async fn run(
            &self,
            _program: &str,
            _args: &[String],
            _stdin: Option<&str>,
        ) -> std::io::Result<ExecOutput> {
            Ok(ExecOutput {
                code: Some(0),
                stdout: self.0.clone(),
                stderr: String::new(),
            })
        }
    }

    #[tokio::test]
    async fn derive_combines_all_sources_from_test_files() {
        let dir = TempDir::new();
        let route = dir.path().join("route");
        std::fs::write(
            &route,
            "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n",
        )
        .unwrap();
        let resolv = dir.path().join("resolv.conf");
        std::fs::write(&resolv, "nameserver 198.51.100.53\n").unwrap();
        let nets = Deriver::new()
            .derive(
                &ProtectSources {
                    gateway: GatewaySource::Proc {
                        route_v4: route,
                        route_v6: dir.path().join("missing"),
                    },
                    resolv_conf: Some(resolv),
                    interfaces: false,
                    extra: vec!["203.0.113.5".parse().unwrap()],
                },
                &SystemExec::default(),
            )
            .await;
        let s: Vec<String> = nets.iter().map(ToString::to_string).collect();
        assert_eq!(
            s,
            vec!["192.168.0.1/32", "198.51.100.53/32", "203.0.113.5/32"]
        );
        // Interfaces: mindestens eine Adresse (Loopback)
        let with_if = Deriver::new()
            .derive(
                &ProtectSources {
                    gateway: GatewaySource::None,
                    resolv_conf: None,
                    interfaces: true,
                    extra: vec![],
                },
                &SystemExec::default(),
            )
            .await;
        assert!(!with_if.is_empty());
        // BSD-Weg über die Exec-Attrappe
        let bsd = Deriver::new()
            .derive(
                &ProtectSources {
                    gateway: GatewaySource::Netstat {
                        program: "/usr/bin/netstat".into(),
                    },
                    resolv_conf: None,
                    interfaces: false,
                    extra: vec![],
                },
                &FakeExec("default 192.0.2.1 UGS em0\n".into()),
            )
            .await;
        assert_eq!(bsd, vec!["192.0.2.1/32".parse::<IpNet>().unwrap()]);
    }

    struct FailExec;
    #[async_trait]
    impl Exec for FailExec {
        async fn run(
            &self,
            _program: &str,
            _args: &[String],
            _stdin: Option<&str>,
        ) -> std::io::Result<ExecOutput> {
            Err(std::io::Error::other("boom"))
        }
    }

    fn proc_sources(dir: &std::path::Path) -> ProtectSources {
        ProtectSources {
            gateway: GatewaySource::Proc {
                route_v4: dir.join("route"),
                route_v6: dir.join("route6"),
            },
            resolv_conf: Some(dir.join("resolv.conf")),
            interfaces: false,
            extra: vec![],
        }
    }

    const ROUTE: &str = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n eth0\t00000000\t0100A8C0\t0003\t0\t0\t0\t00000000\n";
    const ROUTE_EMPTY: &str = "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\n";

    #[tokio::test]
    async fn failing_sources_keep_the_last_known_state() {
        let dir = TempDir::new();
        let src = proc_sources(dir.path());
        std::fs::write(dir.path().join("route"), ROUTE).unwrap();
        std::fs::write(dir.path().join("resolv.conf"), "nameserver 198.51.100.53\n").unwrap();
        let mut d = Deriver::new();
        let want = vec![
            "192.168.0.1/32".parse::<IpNet>().unwrap(),
            "198.51.100.53/32".parse().unwrap(),
        ];
        assert_eq!(d.derive(&src, &SystemExec::default()).await, want);
        assert_eq!(d.failures(), 0);
        // Quellen nicht lesbar: letzter Stand bleibt, Fehler werden gezählt
        std::fs::remove_file(dir.path().join("route")).unwrap();
        std::fs::remove_file(dir.path().join("resolv.conf")).unwrap();
        for _ in 0..10 {
            assert_eq!(d.derive(&src, &SystemExec::default()).await, want);
        }
        assert_eq!(d.failures(), 20);
        // Quelle wieder da: neuer Stand ersetzt den alten
        std::fs::write(dir.path().join("resolv.conf"), "nameserver 198.51.100.54\n").unwrap();
        std::fs::write(dir.path().join("route"), ROUTE).unwrap();
        let got = d.derive(&src, &SystemExec::default()).await;
        assert!(got.contains(&"198.51.100.54/32".parse().unwrap()));
        assert!(!got.contains(&"198.51.100.53/32".parse().unwrap()));
    }

    #[tokio::test]
    async fn command_failure_keeps_the_gateway() {
        let src = ProtectSources {
            gateway: GatewaySource::Netstat {
                program: "/usr/bin/netstat".into(),
            },
            resolv_conf: None,
            interfaces: false,
            extra: vec![],
        };
        let mut d = Deriver::new();
        let gw = vec!["192.0.2.1/32".parse::<IpNet>().unwrap()];
        assert_eq!(
            d.derive(&src, &FakeExec("default 192.0.2.1 UGS em0\n".into()))
                .await,
            gw
        );
        assert_eq!(d.derive(&src, &FailExec).await, gw);
        assert_eq!(d.failures(), 1);
    }

    #[tokio::test]
    async fn shrinking_to_empty_needs_repeated_successful_empty_results() {
        let dir = TempDir::new();
        let src = proc_sources(dir.path());
        std::fs::write(dir.path().join("route"), ROUTE).unwrap();
        std::fs::write(dir.path().join("resolv.conf"), "").unwrap();
        let mut d = Deriver::new();
        let gw = vec!["192.168.0.1/32".parse::<IpNet>().unwrap()];
        assert_eq!(d.derive(&src, &SystemExec::default()).await, gw);
        std::fs::write(dir.path().join("route"), ROUTE_EMPTY).unwrap();
        for _ in 0..(EMPTY_CONFIRMATIONS - 1) {
            assert_eq!(d.derive(&src, &SystemExec::default()).await, gw);
        }
        // eine nicht leere Ableitung setzt den Zähler zurück
        std::fs::write(dir.path().join("route"), ROUTE).unwrap();
        assert_eq!(d.derive(&src, &SystemExec::default()).await, gw);
        std::fs::write(dir.path().join("route"), ROUTE_EMPTY).unwrap();
        for _ in 0..(EMPTY_CONFIRMATIONS - 1) {
            assert_eq!(d.derive(&src, &SystemExec::default()).await, gw);
        }
        assert!(d.derive(&src, &SystemExec::default()).await.is_empty());
        assert_eq!(d.failures(), 0);
    }
}
