//! IP/CIDR primitives: normalization, prefix checks, protected sets
//! (never-block + allowlist) with "cut out gaps" and
//! IPv6 /64 aggregation keys.
//!
//! Normalization: only the IPv4-mapped range `::ffff:0:0/96` is normalized to IPv4.
//! `64:ff9b::/96` (NAT64), `::/96` (IPv4-compatible) and `2002::/16` (6to4)
//! deliberately count as separate IPv6 ranges (no conversion to IPv4). So that an
//! IPv6 block does not cover entire translation ranges, [`check_prefix`] rejects
//! networks that fully contain `64:ff9b::/96` or `::/96`, or are equal to them.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

use ipnet::{IpNet, Ipv4Net, Ipv6Net};
use thiserror::Error;

/// Errors of the network primitives.
#[derive(Debug, Error, PartialEq, Eq)]
pub enum NetError {
    /// `0.0.0.0/0` or `::/0`: always rejected.
    #[error("default route {0} is always rejected")]
    DefaultRoute(IpNet),
    /// Prefix is broader than permitted.
    #[error("prefix {net} is wider than allowed (minimum prefix length /{min_prefix_len})")]
    TooWide {
        /// Rejected network.
        net: IpNet,
        /// Smallest permitted prefix length.
        min_prefix_len: u8,
    },
    /// IPv6 network fully covers the IPv4-mapped range `::ffff:0:0/96`
    /// and would thus hit all of IPv4.
    #[error("ipv6 prefix {0} covers the whole IPv4-mapped range")]
    CoversMappedRange(IpNet),
    /// IPv6 network fully covers the NAT64 range `64:ff9b::/96` or the
    /// IPv4-compatible range `::/96` (or is equal to them).
    #[error(
        "ipv6 prefix {0} covers the whole NAT64 (64:ff9b::/96) or IPv4-compatible (::/96) range"
    )]
    CoversTranslationRange(IpNet),
    /// `cut_gaps_limited` would produce more partial prefixes than permitted.
    #[error("splitting would produce more than {max_parts} parts")]
    TooManyParts {
        /// Maximum permitted number of partial prefixes.
        max_parts: usize,
    },
    /// Invalid limit configuration.
    #[error("invalid prefix limits: {0}")]
    InvalidLimits(&'static str),
}

/// Result of a successful prefix check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PrefixClass {
    /// Within the default width.
    Standard,
    /// Wider than the default (only via admin exception); requires a TTL.
    Wide,
}

/// Prefix limits (smallest permitted prefix length per family).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixLimits {
    max_width_v4: u8,
    max_width_v6: u8,
    admin_floor_v4: u8,
    admin_floor_v6: u8,
}

impl Default for PrefixLimits {
    fn default() -> Self {
        Self {
            max_width_v4: 24,
            max_width_v6: 64,
            admin_floor_v4: 16,
            admin_floor_v6: 32,
        }
    }
}

impl PrefixLimits {
    /// Absolute limits: wider than IPv4 /16 or IPv6 /32 is never permitted.
    pub const ABS_FLOOR_V4: u8 = 16;
    /// See [`Self::ABS_FLOOR_V4`].
    pub const ABS_FLOOR_V6: u8 = 32;
    /// Default width IPv4.
    pub const DEFAULT_MAX_WIDTH_V4: u8 = 24;
    /// Default width IPv6.
    pub const DEFAULT_MAX_WIDTH_V6: u8 = 64;

    /// Configures the limits; only stricter values than the defaults are permitted.
    /// `*_width`: smallest prefix length without admin exception; `admin_floor_*`:
    /// smallest prefix length with `admin_wide` (must be <= `*_width`).
    pub fn new(
        max_width_v4: u8,
        max_width_v6: u8,
        admin_floor_v4: u8,
        admin_floor_v6: u8,
    ) -> Result<Self, NetError> {
        if !(Self::DEFAULT_MAX_WIDTH_V4..=32).contains(&max_width_v4) {
            return Err(NetError::InvalidLimits(
                "IPv4 width must be within /24../32",
            ));
        }
        if !(Self::DEFAULT_MAX_WIDTH_V6..=128).contains(&max_width_v6) {
            return Err(NetError::InvalidLimits(
                "IPv6 width must be within /64../128",
            ));
        }
        if !(Self::ABS_FLOOR_V4..=max_width_v4).contains(&admin_floor_v4) {
            return Err(NetError::InvalidLimits(
                "IPv4 admin floor must be within /16..IPv4 width",
            ));
        }
        if !(Self::ABS_FLOOR_V6..=max_width_v6).contains(&admin_floor_v6) {
            return Err(NetError::InvalidLimits(
                "IPv6 admin floor must be within /32..IPv6 width",
            ));
        }
        Ok(Self {
            max_width_v4,
            max_width_v6,
            admin_floor_v4,
            admin_floor_v6,
        })
    }
}

/// The IPv4-mapped range `::ffff:0:0/96`.
const MAPPED_RANGE: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0, 0), 96);

/// NAT64 range `64:ff9b::/96` (remains IPv6, see module documentation).
const NAT64_RANGE: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::new(0x64, 0xff9b, 0, 0, 0, 0, 0, 0), 96);
/// IPv4-compatible range `::/96` (remains IPv6, see module documentation).
const COMPAT_RANGE: Ipv6Net = Ipv6Net::new_assert(Ipv6Addr::UNSPECIFIED, 96);

/// IPv4-mapped IPv6 (`::ffff:a.b.c.d`) becomes IPv4. Only `::ffff:0:0/96`
/// is normalized; NAT64, IPv4-compatible and 6to4 remain IPv6.
#[must_use]
pub fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(IpAddr::V6(v6), IpAddr::V4),
        v4 => v4,
    }
}

/// Normalizes a network: IPv4-mapped IPv6 prefixes (`::ffff:0:0/96` and
/// narrower) become IPv4, host bits are zeroed.
#[must_use]
pub fn normalize_net(net: IpNet) -> IpNet {
    if let IpNet::V6(v6) = net {
        if v6.prefix_len() >= 96 {
            if let Some(v4) = v6.addr().to_ipv4_mapped() {
                if let Ok(n) = Ipv4Net::new(v4, v6.prefix_len() - 96) {
                    return IpNet::V4(n.trunc());
                }
            }
        }
    }
    net.trunc()
}

/// Checks the prefix width. Return value [`PrefixClass::Wide`] means: only permitted
/// with `admin_wide` and requires a TTL. `0.0.0.0/0`, `::/0` and everything
/// wider than the absolute lower bound is always rejected.
pub fn check_prefix(
    net: &IpNet,
    limits: &PrefixLimits,
    admin_wide: bool,
) -> Result<PrefixClass, NetError> {
    let net = normalize_net(*net);
    if net.prefix_len() == 0 {
        return Err(NetError::DefaultRoute(net));
    }
    if let IpNet::V6(v6) = net {
        if v6.contains(&MAPPED_RANGE) {
            return Err(NetError::CoversMappedRange(net));
        }
        if v6.contains(&NAT64_RANGE) || v6.contains(&COMPAT_RANGE) {
            return Err(NetError::CoversTranslationRange(net));
        }
    }
    let (standard, floor) = match net {
        IpNet::V4(_) => (limits.max_width_v4, limits.admin_floor_v4),
        IpNet::V6(_) => (limits.max_width_v6, limits.admin_floor_v6),
    };
    if net.prefix_len() >= standard {
        Ok(PrefixClass::Standard)
    } else if admin_wide && net.prefix_len() >= floor {
        Ok(PrefixClass::Wide)
    } else {
        Err(NetError::TooWide {
            net,
            min_prefix_len: if admin_wide { floor } else { standard },
        })
    }
}

/// Aggregation key: the address is normalized
/// ([`normalize_ip`]); IPv4 yields `/32`, IPv6 the `/64` of the address
/// (counting per /64).
#[must_use]
pub fn aggregation_key(ip: IpAddr) -> IpNet {
    match normalize_ip(ip) {
        IpAddr::V4(v4) => IpNet::V4(Ipv4Net::from(v4)),
        // Prefix length 64 is valid; the fallback only avoids `unwrap`.
        IpAddr::V6(v6) => {
            IpNet::V6(Ipv6Net::new(v6, 64).map_or_else(|_| Ipv6Net::from(v6), |n| n.trunc()))
        }
    }
}

/// Start/end (inclusive) of a network as `u128` per family.
fn bounds(net: &IpNet) -> (u128, u128) {
    match net {
        IpNet::V4(n) => (
            u128::from(u32::from(n.network())),
            u128::from(u32::from(n.broadcast())),
        ),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// Set of protected addresses/networks (never-block + allowlist).
///
/// Internally a set of disjoint networks (per family sorted by start address):
/// insertion and overlap checks are O(log n); networks contained in other
/// entries are not stored.
#[derive(Debug, Clone, Default)]
pub struct ProtectedSet {
    v4: BTreeMap<u128, IpNet>,
    v6: BTreeMap<u128, IpNet>,
}

impl ProtectedSet {
    /// Empty set.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    fn map(&self, net: &IpNet) -> &BTreeMap<u128, IpNet> {
        match net {
            IpNet::V4(_) => &self.v4,
            IpNet::V6(_) => &self.v6,
        }
    }

    /// All stored networks that intersect `net` (already normalized).
    fn overlapping(&self, net: &IpNet) -> Vec<IpNet> {
        let (start, end) = bounds(net);
        let map = self.map(net);
        let mut out = Vec::new();
        // A network that begins at or before `start` and reaches `net`.
        if let Some((_, p)) = map.range(..start).next_back() {
            if bounds(p).1 >= start {
                out.push(*p);
            }
        }
        out.extend(map.range(start..=end).map(|(_, p)| *p));
        out
    }

    /// Adds a network (normalized). O(log n) amortized.
    pub fn insert(&mut self, net: IpNet) {
        let net = normalize_net(net);
        let (start, end) = bounds(&net);
        let map = match net {
            IpNet::V4(_) => &mut self.v4,
            IpNet::V6(_) => &mut self.v6,
        };
        // Already covered by a stored network?
        if let Some((_, p)) = map.range(..=start).next_back() {
            if bounds(p).1 >= end {
                return;
            }
        }
        // Replace all contained (narrower) networks.
        let inner: Vec<u128> = map.range(start..=end).map(|(k, _)| *k).collect();
        for k in inner {
            map.remove(&k);
        }
        map.insert(start, net);
    }

    /// Adds a single address.
    pub fn insert_addr(&mut self, ip: IpAddr) {
        let ip = normalize_ip(ip);
        self.insert(IpNet::from(ip));
    }

    /// Number of (disjoint) entries.
    #[must_use]
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    /// Whether the set is empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4.is_empty() && self.v6.is_empty()
    }

    /// Does `net` overlap (equality, containment in either direction) with
    /// a protected entry?
    #[must_use]
    pub fn overlaps(&self, net: &IpNet) -> bool {
        let net = normalize_net(*net);
        let (start, end) = bounds(&net);
        let map = self.map(&net);
        if let Some((_, p)) = map.range(..start).next_back() {
            if bounds(p).1 >= start {
                return true;
            }
        }
        map.range(start..=end).next().is_some()
    }

    /// Splits `net` into the minimal set of disjoint partial prefixes that omit all
    /// protected addresses/networks and otherwise cover everything
    /// (sorted ascending). If `net` is fully protected, the
    /// result is empty.
    ///
    /// The result size is not limited (for wide networks up to
    /// `number of protected entries × prefix depth`). Callers must check `net`
    /// beforehand with [`check_prefix`] or use [`Self::cut_gaps_limited`].
    /// verwenden.
    #[must_use]
    pub fn cut_gaps(&self, net: &IpNet) -> Vec<IpNet> {
        let net = normalize_net(*net);
        let relevant = self.overlapping(&net);
        let mut out = Vec::new();
        // Without a limit, `cut` cannot fail.
        let _ = cut(net, &relevant, &mut out, usize::MAX);
        out
    }

    /// Like [`Self::cut_gaps`], but aborts with [`NetError::TooManyParts`]
    /// as soon as more than `max_parts` partial prefixes would arise.
    pub fn cut_gaps_limited(&self, net: &IpNet, max_parts: usize) -> Result<Vec<IpNet>, NetError> {
        let net = normalize_net(*net);
        let relevant = self.overlapping(&net);
        let mut out = Vec::new();
        cut(net, &relevant, &mut out, max_parts)?;
        Ok(out)
    }
}

fn overlap(a: &IpNet, b: &IpNet) -> bool {
    a.contains(b) || b.contains(a)
}

fn cut(
    net: IpNet,
    protected: &[IpNet],
    out: &mut Vec<IpNet>,
    max_parts: usize,
) -> Result<(), NetError> {
    let relevant: Vec<IpNet> = protected
        .iter()
        .copied()
        .filter(|p| overlap(p, &net))
        .collect();
    if relevant.is_empty() {
        if out.len() >= max_parts {
            return Err(NetError::TooManyParts { max_parts });
        }
        out.push(net);
        return Ok(());
    }
    if relevant.iter().any(|p| p.contains(&net)) {
        return Ok(());
    }
    // A protected network lies strictly within `net`, so `net`
    // is divisible (prefix_len < max_prefix_len).
    if let Ok(halves) = net.subnets(net.prefix_len() + 1) {
        for half in halves {
            cut(half, &relevant, out, max_parts)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    fn check(s: &str, admin: bool) -> Result<PrefixClass, NetError> {
        check_prefix(&n(s), &PrefixLimits::default(), admin)
    }

    #[test]
    fn standard_prefix_limits() {
        assert_eq!(check("192.0.2.0/24", false), Ok(PrefixClass::Standard));
        assert_eq!(check("192.0.2.0/25", false), Ok(PrefixClass::Standard));
        assert_eq!(check("192.0.2.1/32", false), Ok(PrefixClass::Standard));
        assert!(matches!(
            check("192.0.2.0/23", false),
            Err(NetError::TooWide { .. })
        ));
        assert!(matches!(
            check("10.0.0.0/16", false),
            Err(NetError::TooWide { .. })
        ));
        assert_eq!(check("2001:db8::/64", false), Ok(PrefixClass::Standard));
        assert_eq!(check("2001:db8::/128", false), Ok(PrefixClass::Standard));
        assert!(matches!(
            check("2001:db8::/63", false),
            Err(NetError::TooWide { .. })
        ));
        assert!(matches!(
            check("2001:db8::/32", false),
            Err(NetError::TooWide { .. })
        ));
    }

    #[test]
    fn admin_wide_exception_and_absolute_floor() {
        assert_eq!(check("192.0.2.0/23", true), Ok(PrefixClass::Wide));
        assert_eq!(check("10.0.0.0/16", true), Ok(PrefixClass::Wide));
        assert_eq!(check("192.0.2.0/24", true), Ok(PrefixClass::Standard));
        assert!(matches!(
            check("10.0.0.0/15", true),
            Err(NetError::TooWide {
                min_prefix_len: 16,
                ..
            })
        ));
        assert_eq!(check("2001:db8::/63", true), Ok(PrefixClass::Wide));
        assert_eq!(check("2001:db8::/32", true), Ok(PrefixClass::Wide));
        assert!(matches!(
            check("2001:db8::/31", true),
            Err(NetError::TooWide {
                min_prefix_len: 32,
                ..
            })
        ));
    }

    #[test]
    fn default_routes_always_rejected() {
        for admin in [false, true] {
            assert!(matches!(
                check("0.0.0.0/0", admin),
                Err(NetError::DefaultRoute(_))
            ));
            assert!(matches!(
                check("::/0", admin),
                Err(NetError::DefaultRoute(_))
            ));
        }
    }

    #[test]
    fn configurable_limits_only_narrower() {
        let l = PrefixLimits::new(28, 96, 20, 48).unwrap();
        assert!(check_prefix(&n("192.0.2.0/24"), &l, false).is_err());
        assert_eq!(
            check_prefix(&n("192.0.2.0/28"), &l, false),
            Ok(PrefixClass::Standard)
        );
        assert_eq!(
            check_prefix(&n("192.0.0.0/20"), &l, true),
            Ok(PrefixClass::Wide)
        );
        assert!(check_prefix(&n("192.0.0.0/19"), &l, true).is_err());
        assert!(PrefixLimits::new(23, 64, 16, 32).is_err());
        assert!(PrefixLimits::new(24, 63, 16, 32).is_err());
        assert!(PrefixLimits::new(24, 64, 15, 32).is_err());
        assert!(PrefixLimits::new(24, 64, 16, 31).is_err());
        assert!(PrefixLimits::new(24, 64, 25, 32).is_err());
        assert!(PrefixLimits::new(33, 64, 16, 32).is_err());
    }

    #[test]
    fn normalization_ipv4_mapped_and_host_bits() {
        let mapped: IpAddr = "::ffff:192.0.2.5".parse().unwrap();
        assert_eq!(normalize_ip(mapped), "192.0.2.5".parse::<IpAddr>().unwrap());
        let v6: IpAddr = "2001:db8::1".parse().unwrap();
        assert_eq!(normalize_ip(v6), v6);
        assert_eq!(normalize_net(n("::ffff:192.0.2.5/120")), n("192.0.2.0/24"));
        assert_eq!(normalize_net(n("::ffff:192.0.2.5/128")), n("192.0.2.5/32"));
        assert_eq!(normalize_net(n("192.0.2.77/24")), n("192.0.2.0/24"));
        assert_eq!(normalize_net(n("2001:db8::1234/64")), n("2001:db8::/64"));
        // A mapped prefix with length < 96 stays IPv6 and is rejected, since it
        // would hit the entire IPv4 space.
        assert!(matches!(
            check("::ffff:0:0/95", false),
            Err(NetError::CoversMappedRange(_))
        ));
        assert!(matches!(
            check("::/64", false),
            Err(NetError::CoversMappedRange(_))
        ));
        assert!(matches!(
            check("::/32", true),
            Err(NetError::CoversMappedRange(_))
        ));
        // The mapped form follows the IPv4 rules.
        assert_eq!(
            check("::ffff:192.0.2.0/120", false),
            Ok(PrefixClass::Standard)
        );
        assert!(check("::ffff:192.0.2.0/119", false).is_err());
    }

    #[test]
    fn aggregation_key_normalizes_and_uses_32_or_64() {
        let ip = |x: &str| -> IpAddr { x.parse().unwrap() };
        let a = ip("2001:db8:1:2:aaaa:bbbb:cccc:dddd");
        let b = ip("2001:db8:1:2::1");
        let c = ip("2001:db8:1:3::1");
        assert_eq!(aggregation_key(a), n("2001:db8:1:2::/64"));
        assert_eq!(aggregation_key(a), aggregation_key(b));
        assert_ne!(aggregation_key(a), aggregation_key(c));
        assert_eq!(aggregation_key(ip("192.0.2.5")), n("192.0.2.5/32"));
        // IPv4-mapped is normalized (not ::/64).
        assert_eq!(aggregation_key(ip("::ffff:1.2.3.4")), n("1.2.3.4/32"));
        assert_eq!(
            aggregation_key(ip("::ffff:1.2.3.4")),
            aggregation_key(ip("1.2.3.4"))
        );
        // NAT64 stays IPv6.
        assert_eq!(aggregation_key(ip("64:ff9b::1.2.3.4")), n("64:ff9b::/64"));
    }

    #[test]
    fn translation_ranges_are_own_ipv6_but_not_coverable() {
        // Not normalized: remain IPv6.
        assert_eq!(
            normalize_net(n("64:ff9b::102:304/128")),
            n("64:ff9b::102:304/128")
        );
        assert_eq!(
            normalize_net(n("2002:102:304::/48")),
            n("2002:102:304::/48")
        );
        // Fully covering or equal blocks are rejected.
        for s in ["64:ff9b::/96", "64:ff9b::/64", "64:ff9b::/48", "::/96"] {
            assert!(
                matches!(check(s, true), Err(NetError::CoversTranslationRange(_))),
                "{s}"
            );
        }
        // Narrower blocks within them are permitted.
        assert!(check("64:ff9b::/97", false).is_ok());
        assert!(check("64:ff9b::1.2.3.0/120", false).is_ok());
        assert!(check("2002:102:304::/64", false).is_ok());
    }

    #[test]
    fn protected_set_handles_100k_addresses_quickly() {
        let start = std::time::Instant::now();
        let mut p = ProtectedSet::new();
        for i in 0..100_000u32 {
            p.insert_addr(IpAddr::V4(std::net::Ipv4Addr::from(0x0a00_0000 + i * 2)));
        }
        p.insert(n("10.0.0.0/32")); // duplicate
        assert_eq!(p.len(), 100_000);
        assert!(p.overlaps(&n("10.0.0.0/8")));
        assert!(p.overlaps(&n("10.0.0.4/32")));
        assert!(!p.overlaps(&n("10.0.0.5/32")));
        // A covering network replaces the contained entries.
        p.insert(n("10.0.0.0/16"));
        assert!(p.len() < 100_000);
        assert!(p.overlaps(&n("10.0.0.5/32")));
        assert!(start.elapsed() < std::time::Duration::from_secs(1));
    }

    #[test]
    fn contained_and_containing_inserts_keep_set_disjoint() {
        let mut p = ProtectedSet::new();
        p.insert(n("10.0.0.0/8"));
        p.insert(n("10.1.0.0/16"));
        assert_eq!(p.len(), 1);
        p.insert(n("2001:db8::1/128"));
        p.insert(n("2001:db8::/32"));
        assert_eq!(p.len(), 2);
        assert!(p.overlaps(&n("2001:db8:5::/64")));
        assert!(!p.overlaps(&n("2001:db9::/64")));
    }

    #[test]
    fn cut_gaps_limited_aborts_on_too_many_parts() {
        let mut p = ProtectedSet::new();
        p.insert_addr("10.0.5.7".parse().unwrap());
        let net = n("10.0.0.0/16");
        assert_eq!(p.cut_gaps_limited(&net, 16).unwrap(), p.cut_gaps(&net));
        assert_eq!(
            p.cut_gaps_limited(&net, 15),
            Err(NetError::TooManyParts { max_parts: 15 })
        );
        // Fully protected: empty, even with limit 0.
        assert_eq!(p.cut_gaps_limited(&n("10.0.5.7/32"), 0), Ok(vec![]));
    }

    #[test]
    fn overlaps_both_directions() {
        let mut p = ProtectedSet::new();
        p.insert(n("10.0.5.7/32"));
        p.insert_addr("::ffff:192.0.2.1".parse().unwrap());
        assert!(p.overlaps(&n("10.0.0.0/16")));
        assert!(p.overlaps(&n("10.0.5.7/32")));
        assert!(!p.overlaps(&n("10.0.5.8/32")));
        assert!(p.overlaps(&n("192.0.2.0/24")));
        assert!(!p.overlaps(&n("2001:db8::/64")));
        let mut q = ProtectedSet::new();
        q.insert(n("10.0.0.0/8"));
        assert!(q.overlaps(&n("10.1.2.3/32")));
        assert_eq!(q.len(), 1);
        assert!(!q.is_empty());
    }

    /// Checks disjointness, completeness and omission for IPv4 (/n with a
    /// small address space, by enumeration).
    fn assert_exact_cover(net: IpNet, protected: &ProtectedSet, parts: &[IpNet]) {
        for (i, a) in parts.iter().enumerate() {
            assert!(net.contains(a), "{a} not inside {net}");
            for b in &parts[i + 1..] {
                assert!(!overlap(a, b), "{a} overlaps {b}");
            }
            assert!(!protected.overlaps(a), "{a} overlaps protected");
        }
        let IpNet::V4(v4) = net else { return };
        for addr in v4.hosts().chain([v4.network(), v4.broadcast()]) {
            let single = IpNet::from(IpAddr::V4(addr));
            let covered = parts.iter().any(|p| p.contains(&single));
            assert_eq!(covered, !protected.overlaps(&single), "address {addr}");
        }
    }

    #[test]
    fn cut_gaps_single_address_in_slash16() {
        let mut p = ProtectedSet::new();
        p.insert_addr("10.0.5.7".parse().unwrap());
        let net = n("10.0.0.0/16");
        let parts = p.cut_gaps(&net);
        // Minimal: one sibling prefix per level, /17../32 = 16 parts.
        assert_eq!(parts.len(), 16);
        assert!(parts.contains(&n("10.0.128.0/17")));
        assert!(parts.contains(&n("10.0.5.6/32")));
        assert_exact_cover(net, &p, &parts);
    }

    #[test]
    fn cut_gaps_multiple_and_network_entries() {
        let mut p = ProtectedSet::new();
        p.insert(n("10.0.5.7/32"));
        p.insert(n("10.0.8.0/22"));
        p.insert(n("10.0.0.0/32"));
        p.insert(n("10.9.0.0/24")); // outside
        let net = n("10.0.0.0/16");
        let parts = p.cut_gaps(&net);
        assert_exact_cover(net, &p, &parts);
        assert!(!parts.iter().any(|x| x.contains(&n("10.0.8.1/32"))));
    }

    #[test]
    fn cut_gaps_edge_cases() {
        let mut p = ProtectedSet::new();
        p.insert(n("10.0.0.0/8"));
        // fully protected
        assert!(p.cut_gaps(&n("10.1.0.0/24")).is_empty());
        // no overlap
        assert_eq!(p.cut_gaps(&n("192.0.2.0/24")), vec![n("192.0.2.0/24")]);
        // identical
        assert!(p.cut_gaps(&n("10.0.0.0/8")).is_empty());
        // single address protected, network == address
        let mut q = ProtectedSet::new();
        q.insert_addr("192.0.2.1".parse().unwrap());
        assert!(q.cut_gaps(&n("192.0.2.1/32")).is_empty());
        // IPv4-mapped input is normalized
        let parts = q.cut_gaps(&n("::ffff:192.0.2.0/120"));
        assert_exact_cover(n("192.0.2.0/24"), &q, &parts);
    }

    #[test]
    fn cut_gaps_ipv6() {
        let mut p = ProtectedSet::new();
        p.insert(n("2001:db8::1/128"));
        let net = n("2001:db8::/64");
        let parts = p.cut_gaps(&net);
        assert_eq!(parts.len(), 64);
        for (i, a) in parts.iter().enumerate() {
            assert!(net.contains(a));
            assert!(!p.overlaps(a));
            for b in &parts[i + 1..] {
                assert!(!overlap(a, b));
            }
        }
        // Sum of the address spaces == 2^64 - 1
        let total: u128 = parts.iter().map(|x| 1u128 << (128 - x.prefix_len())).sum();
        assert_eq!(total, (1u128 << 64) - 1);
    }
}
