//! Index for "is `net` covered by an entry of the set?" in
//! O(log n) (CIDR networks are either nested or disjoint).

use ipnet::IpNet;

fn bounds(net: &IpNet) -> (u128, u128) {
    match net {
        IpNet::V4(n) => (
            u128::from(u32::from(n.network())),
            u128::from(u32::from(n.broadcast())),
        ),
        IpNet::V6(n) => (u128::from(n.network()), u128::from(n.broadcast())),
    }
}

/// Coverage index over maximal (not contained) networks.
#[derive(Debug, Default, Clone)]
pub struct NetIndex {
    v4: Vec<(u128, u128)>,
    v6: Vec<(u128, u128)>,
}

fn maximal(mut v: Vec<(u128, u128)>) -> Vec<(u128, u128)> {
    // Start ascending; for equal starts the larger network first.
    v.sort_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
    let mut out: Vec<(u128, u128)> = Vec::with_capacity(v.len());
    for (s, e) in v {
        if out.last().is_some_and(|&(_, le)| s <= le) {
            continue;
        }
        out.push((s, e));
    }
    out
}

impl NetIndex {
    /// Builds the index.
    pub fn new<'a>(nets: impl IntoIterator<Item = &'a IpNet>) -> Self {
        let (mut v4, mut v6) = (Vec::new(), Vec::new());
        for n in nets {
            match n {
                IpNet::V4(_) => v4.push(bounds(n)),
                IpNet::V6(_) => v6.push(bounds(n)),
            }
        }
        Self {
            v4: maximal(v4),
            v6: maximal(v6),
        }
    }

    /// Whether `net` is completely covered by an entry.
    #[must_use]
    pub fn covers(&self, net: &IpNet) -> bool {
        let (s, e) = bounds(net);
        let list = match net {
            IpNet::V4(_) => &self.v4,
            IpNet::V6(_) => &self.v6,
        };
        let i = list.partition_point(|&(ls, _)| ls <= s);
        i > 0 && list[i - 1].1 >= e
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn n(s: &str) -> IpNet {
        s.parse().unwrap()
    }

    #[test]
    fn covers_nested_and_disjoint() {
        let nets = [
            n("192.0.2.0/24"),
            n("192.0.2.5/32"),
            n("198.51.100.0/25"),
            n("2001:db8::/64"),
        ];
        let idx = NetIndex::new(&nets);
        assert!(idx.covers(&n("192.0.2.77/32")));
        assert!(idx.covers(&n("192.0.2.0/24")));
        assert!(!idx.covers(&n("192.0.2.0/23")));
        assert!(!idx.covers(&n("198.51.100.128/25")));
        assert!(idx.covers(&n("198.51.100.1/32")));
        assert!(idx.covers(&n("2001:db8::1/128")));
        assert!(!idx.covers(&n("2001:db9::1/128")));
        assert!(!idx.covers(&n("203.0.113.1/32")));
        assert!(!NetIndex::default().covers(&n("203.0.113.1/32")));
    }
}
