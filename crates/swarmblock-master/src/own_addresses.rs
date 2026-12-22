//! Own addresses of the master host: interface addresses and default gateways (IPv4 and IPv6).
//!
//! The master never blocks these addresses, in all zones (ADR-0016, user decision). They form
//! their own infrastructure kind ([`crate::state::InfraKind::Own`], rejection reason
//! `own_address`), so that rejections, audit entries and metrics do not show them as peer or
//! admin network.
//!
//! The set is read at startup (before the startup adjustment, see `restore_runtime`) and in the
//! 10-minute job (see `jobs.rs`). Rules:
//!
//! - Only host addresses are taken (`/32`, `/128`), never a whole subnet. Loopback, link-local,
//!   multicast and unspecified addresses are left out, because the built-in never-block set
//!   covers them.
//! - A new interface address protects new blocks from the read that finds it, and existing
//!   blocks are adjusted at once (trigger `own_address_changed`). Interface addresses are local
//!   system data (ADR-0022). A removed address leaves the set; nothing is blocked again.
//! - A default gateway protects new blocks from the read that finds it. Existing blocks are
//!   adjusted only for a gateway that was seen in two consecutive successful reads. A gateway
//!   can be influenced from the local network: IPv6 default routes come from router
//!   advertisements, which any host on the link can send without RA guard, and an IPv4 default
//!   route may come from a rogue DHCP server.
//! - A failed read keeps the last known set and logs a warning. A failed read is not counted as
//!   one of the two reads for a gateway. The start never fails because of a read.
//! - Inside a container the interfaces are those of the container, not of the host. The public
//!   address of the host is then unknown to the master; the operator lists it in
//!   `[allowlist] global` (or in `zones`).

use std::io;
use std::net::IpAddr;
use std::sync::Arc;

use ipnet::IpNet;
use swarmblock_core::net::normalize_ip;

use crate::error::MasterError;
use crate::state::{MasterState, MasterStore};

/// Raw data the own-address set is derived from. Injectable, so that tests do not depend on the
/// interfaces of the machine they run on.
pub trait OwnAddressSource: Send + Sync {
    /// Addresses of all network interfaces (unfiltered).
    ///
    /// # Errors
    /// The interface table cannot be read.
    fn interface_addrs(&self) -> io::Result<Vec<IpAddr>>;

    /// IPv4 routing table in the format of `/proc/net/route`.
    ///
    /// # Errors
    /// The table exists but cannot be read.
    fn route_table_v4(&self) -> io::Result<String>;

    /// IPv6 routing table in the format of `/proc/net/ipv6_route`.
    ///
    /// # Errors
    /// The table exists but cannot be read.
    fn route_table_v6(&self) -> io::Result<String>;
}

/// The real system: interfaces via `if-addrs`, routes from `/proc` (Linux).
#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct SystemOwnAddresses;

impl OwnAddressSource for SystemOwnAddresses {
    fn interface_addrs(&self) -> io::Result<Vec<IpAddr>> {
        Ok(if_addrs::get_if_addrs()?
            .into_iter()
            .map(|i| i.ip())
            .collect())
    }

    fn route_table_v4(&self) -> io::Result<String> {
        read_optional("/proc/net/route")
    }

    fn route_table_v6(&self) -> io::Result<String> {
        read_optional("/proc/net/ipv6_route")
    }
}

/// A missing table (no `/proc`, or a kernel without that address family) lists no gateways.
fn read_optional(path: &str) -> io::Result<String> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(String::new()),
        Err(e) => Err(e),
    }
}

/// Is the address a candidate for the own set? Loopback, link-local, multicast and unspecified
/// addresses are not: the built-in never-block set covers them.
#[must_use]
pub(crate) fn is_candidate(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !(v4.is_loopback() || v4.is_unspecified() || v4.is_multicast() || v4.is_link_local())
        }
        IpAddr::V6(v6) => {
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // Link-local fe80::/10 (no stable std method for it).
                || (v6.segments()[0] & 0xffc0) == 0xfe80)
        }
    }
}

/// Host networks (`/32`, `/128`) of the candidate addresses: IPv4-mapped addresses are
/// normalized, duplicates removed, the result sorted.
#[must_use]
pub(crate) fn host_nets(ips: impl IntoIterator<Item = IpAddr>) -> Vec<IpNet> {
    let mut out: Vec<IpNet> = ips
        .into_iter()
        .map(normalize_ip)
        .filter(|ip| is_candidate(*ip))
        .map(IpNet::from)
        .collect();
    out.sort();
    out.dedup();
    out
}

/// Default gateways from `/proc/net/route` (IPv4): rows with destination and mask `00000000`
/// and a non-zero gateway.
#[must_use]
pub(crate) fn parse_route_v4(text: &str) -> Vec<IpAddr> {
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
            out.push(IpAddr::V4(std::net::Ipv4Addr::from(gw.to_le_bytes())));
        }
    }
    out
}

/// Default gateways from `/proc/net/ipv6_route` (IPv6): rows with destination `::/0` and a
/// non-zero next hop.
#[must_use]
pub(crate) fn parse_route_v6(text: &str) -> Vec<IpAddr> {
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
                out.push(IpAddr::V6(std::net::Ipv6Addr::from(nh)));
            }
        }
    }
    out
}

/// Host networks of the default gateways from both routing tables (filters as in
/// [`host_nets`]). Pure: no system access.
pub(crate) fn gateway_nets(route_v4: &str, route_v6: &str) -> Vec<IpNet> {
    host_nets(
        parse_route_v4(route_v4)
            .into_iter()
            .chain(parse_route_v6(route_v6)),
    )
}

/// Last known own addresses and the sources they are read from (in memory; the state is
/// rebuilt at each start).
pub(crate) struct OwnAddressState {
    source: Arc<dyn OwnAddressSource>,
    interfaces: Vec<IpNet>,
    gateways: Vec<IpNet>,
    /// Gateways that were seen in the previous and in the current successful read. Only these
    /// adjust existing blocks (subset of `gateways`).
    gateways_confirmed: Vec<IpNet>,
}

impl OwnAddressState {
    pub(crate) fn new(source: Arc<dyn OwnAddressSource>) -> Self {
        Self {
            source,
            interfaces: Vec::new(),
            gateways: Vec::new(),
            gateways_confirmed: Vec::new(),
        }
    }

    /// Networks that protect NEW blocks in all zones: interface addresses and gateways.
    pub(crate) fn protected_nets(&self) -> Vec<IpNet> {
        self.interfaces
            .iter()
            .chain(self.gateways.iter())
            .copied()
            .collect()
    }

    /// Networks that protect EXISTING blocks: interface addresses and confirmed gateways.
    pub(crate) fn adjust_nets(&self) -> Vec<IpNet> {
        self.interfaces
            .iter()
            .chain(self.gateways_confirmed.iter())
            .copied()
            .collect()
    }

    /// Reads the sources and applies the result. A failed part keeps its last known set (and
    /// the warning is logged); it does not count as a read for the gateway rule.
    ///
    /// Returns the networks that newly protect existing blocks, to be adjusted (empty if none).
    pub(crate) fn read(&mut self) -> Vec<IpNet> {
        let before = self.adjust_nets();
        let interfaces = match self.source.interface_addrs() {
            Ok(ips) => Some(ips),
            Err(e) => {
                tracing::warn!(error = %e, "cannot read interface addresses; keeping the last known own addresses");
                None
            }
        };
        let routes = match (self.source.route_table_v4(), self.source.route_table_v6()) {
            (Ok(v4), Ok(v6)) => Some((v4, v6)),
            (Err(e), _) | (_, Err(e)) => {
                tracing::warn!(error = %e, "cannot read the routing tables; keeping the last known default gateways");
                None
            }
        };
        if let Some(ips) = interfaces {
            self.interfaces = host_nets(ips);
        }
        if let Some((v4, v6)) = routes {
            let gateways = gateway_nets(&v4, &v6);
            let confirmed: Vec<IpNet> = gateways
                .iter()
                .filter(|g| self.gateways.contains(g))
                .copied()
                .collect();
            self.gateways = gateways;
            self.gateways_confirmed = confirmed;
        }
        self.adjust_nets()
            .into_iter()
            .filter(|n| !before.contains(n))
            .collect()
    }
}

impl<S: MasterStore> MasterState<S> {
    /// Replaces the source of the own addresses (tests inject fixed data here).
    pub fn set_own_address_source(&self, source: Arc<dyn OwnAddressSource>) {
        self.own_addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .source = source;
    }

    /// Reads the own addresses and updates the set; does not adjust existing blocks. Returns
    /// the networks that newly protect existing blocks (see [`OwnAddressState::read`]).
    pub(crate) fn read_own_addresses(&self) -> Vec<IpNet> {
        self.own_addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .read()
    }

    /// Own networks that protect new blocks in all zones (interface addresses and gateways).
    pub(crate) fn own_protected_nets(&self) -> Vec<IpNet> {
        self.own_addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .protected_nets()
    }

    /// Own networks that protect EXISTING blocks (see [`OwnAddressState::adjust_nets`]).
    pub(crate) fn own_adjust_nets(&self) -> Vec<IpNet> {
        self.own_addresses
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .adjust_nets()
    }

    /// Does the network overlap an own address or default gateway?
    pub(crate) fn own_overlaps(&self, net: &IpNet) -> bool {
        self.own_protected_nets()
            .iter()
            .any(|n| n.contains(net) || net.contains(n))
    }

    /// Job and startup-independent refresh of the own addresses (10-minute job). Newly
    /// admitted networks adjust the existing block decisions of all zones with trigger
    /// `own_address_changed`. A failed adjustment is reported and the scope is retried.
    ///
    /// # Errors
    /// Never: failures are logged, audited and retried (the signature keeps it a job).
    pub async fn refresh_own_addresses(&self) -> Result<(), MasterError> {
        let admitted = self.read_own_addresses();
        if admitted.is_empty() {
            return Ok(());
        }
        let cause = serde_json::json!({
            "added_networks": admitted.iter().map(ToString::to_string).collect::<Vec<_>>(),
        });
        if let Err(e) = self
            .apply_never_block_added(None, &admitted, "own_address_changed", &cause, "system")
            .await
        {
            self.report_never_block_failure("system", "own_address_changed", &e.to_string())
                .await;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn net(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    const ROUTE_V4: &str =
        "Iface\tDestination\tGateway \tFlags\tRefCnt\tUse\tMetric\tMask\t\tMTU\tWindow\tIRTT\n\
         eth0\t00000000\t0102A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
         eth0\t0002A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n";

    const ROUTE_V6: &str = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000064 00000001 00000000 00000003 eth0\n\
         20010db8000000000000000000000000 40 00000000000000000000000000000000 00 00000000000000000000000000000000 00000100 00000001 00000000 00000001 eth0\n";

    /// Source with fixed data; a `None` part makes that read fail.
    #[derive(Default)]
    struct Fixed {
        ifaces: std::sync::Mutex<Option<Vec<IpAddr>>>,
        v4: std::sync::Mutex<Option<String>>,
        v6: std::sync::Mutex<Option<String>>,
    }

    impl Fixed {
        fn set(&self, ifaces: Option<Vec<IpAddr>>, v4: Option<&str>, v6: Option<&str>) {
            *self.ifaces.lock().unwrap() = ifaces;
            *self.v4.lock().unwrap() = v4.map(str::to_owned);
            *self.v6.lock().unwrap() = v6.map(str::to_owned);
        }
    }

    fn failure() -> io::Error {
        io::Error::other("simulated read failure")
    }

    impl OwnAddressSource for Fixed {
        fn interface_addrs(&self) -> io::Result<Vec<IpAddr>> {
            self.ifaces.lock().unwrap().clone().ok_or_else(failure)
        }
        fn route_table_v4(&self) -> io::Result<String> {
            self.v4.lock().unwrap().clone().ok_or_else(failure)
        }
        fn route_table_v6(&self) -> io::Result<String> {
            self.v6.lock().unwrap().clone().ok_or_else(failure)
        }
    }

    #[test]
    fn pure_derivation_keeps_only_host_addresses_of_the_right_kinds() {
        let ifaces = [
            ip("192.0.2.10"),
            ip("127.0.0.1"),
            ip("169.254.7.7"),
            ip("224.0.0.1"),
            ip("0.0.0.0"),
            ip("2001:db8::10"),
            ip("::1"),
            ip("fe80::5"),
            ip("ff02::1"),
            ip("::"),
            ip("::ffff:198.51.100.9"),
            ip("192.0.2.10"),
        ];
        assert_eq!(
            host_nets(ifaces),
            vec![
                net("192.0.2.10/32"),
                net("198.51.100.9/32"),
                net("2001:db8::10/128"),
            ]
        );
        // Gateways: IPv4 192.168.2.1 and IPv6 fe80::1 (link-local, left out).
        assert_eq!(
            gateway_nets(ROUTE_V4, ROUTE_V6),
            vec![net("192.168.2.1/32")]
        );
    }

    #[test]
    fn ipv6_gateway_is_taken_when_global() {
        let v6 = "00000000000000000000000000000000 00 00000000000000000000000000000000 00 20010db8000000000000000000000000 00000064 00000001 00000000 00000003 eth0\n";
        assert_eq!(gateway_nets("", v6), vec![net("2001:db8::/128")]);
    }

    #[test]
    fn read_failure_keeps_the_last_known_set() {
        let src = Arc::new(Fixed::default());
        src.set(Some(vec![ip("192.0.2.10")]), Some(ROUTE_V4), Some(ROUTE_V6));
        let mut state = OwnAddressState::new(src.clone());
        assert_eq!(state.read(), vec![net("192.0.2.10/32")]);
        assert_eq!(state.protected_nets().len(), 2);

        // Both kinds fail: nothing changes, nothing is admitted.
        src.set(None, None, None);
        assert!(state.read().is_empty());
        assert_eq!(state.protected_nets().len(), 2);

        // Only the routing tables fail: the interfaces update, the gateways stay.
        src.set(Some(vec![ip("192.0.2.11")]), None, Some(ROUTE_V6));
        assert_eq!(state.read(), vec![net("192.0.2.11/32")]);
        assert!(state.protected_nets().contains(&net("192.168.2.1/32")));
        assert!(!state.protected_nets().contains(&net("192.0.2.10/32")));
    }

    #[test]
    fn gateway_adjusts_existing_blocks_only_after_two_consecutive_reads() {
        let src = Arc::new(Fixed::default());
        src.set(Some(vec![]), Some(ROUTE_V4), Some(""));
        let mut state = OwnAddressState::new(src.clone());
        // First read: the gateway protects new blocks but does not adjust existing ones.
        assert!(state.read().is_empty());
        assert!(state.protected_nets().contains(&net("192.168.2.1/32")));
        assert!(!state.adjust_nets().contains(&net("192.168.2.1/32")));
        // Second consecutive read: now it adjusts.
        assert_eq!(state.read(), vec![net("192.168.2.1/32")]);
        // Stays confirmed while present, nothing new to adjust.
        assert!(state.read().is_empty());
    }

    #[test]
    fn a_failed_read_does_not_count_as_one_of_the_two() {
        let src = Arc::new(Fixed::default());
        src.set(Some(vec![]), Some(ROUTE_V4), Some(""));
        let mut state = OwnAddressState::new(src.clone());
        assert!(state.read().is_empty());
        src.set(Some(vec![]), None, Some(""));
        assert!(state.read().is_empty());
        // The next successful read is only the second read after the first one.
        src.set(Some(vec![]), Some(ROUTE_V4), Some(""));
        assert_eq!(state.read(), vec![net("192.168.2.1/32")]);
    }

    #[test]
    fn gateway_that_vanishes_leaves_the_set_and_needs_two_reads_again() {
        let src = Arc::new(Fixed::default());
        src.set(Some(vec![]), Some(ROUTE_V4), Some(""));
        let mut state = OwnAddressState::new(src.clone());
        state.read();
        state.read();
        src.set(Some(vec![]), Some(""), Some(""));
        assert!(state.read().is_empty());
        assert!(state.protected_nets().is_empty());
        src.set(Some(vec![]), Some(ROUTE_V4), Some(""));
        // Back after one read: protects new blocks, does not adjust yet.
        assert!(state.read().is_empty());
        assert!(!state.adjust_nets().contains(&net("192.168.2.1/32")));
    }

    #[test]
    fn removed_interface_address_leaves_the_set_without_adjustment() {
        let src = Arc::new(Fixed::default());
        src.set(Some(vec![ip("192.0.2.10")]), Some(""), Some(""));
        let mut state = OwnAddressState::new(src.clone());
        state.read();
        src.set(Some(vec![]), Some(""), Some(""));
        assert!(state.read().is_empty());
        assert!(state.protected_nets().is_empty());
    }
}
