//! Bounded in-memory ring buffer of the most recent enforcer cases.
//!
//! The buffer is reported through the status answer and from there to the master with the
//! heartbeat. It holds at most [`CASE_CAPACITY`] entries; the oldest is dropped first.

use std::collections::VecDeque;
use std::net::IpAddr;

use ipnet::IpNet;

use crate::ipc::{CaseInfo, CaseKind};

/// Number of cases kept in memory and reported to the master.
pub const CASE_CAPACITY: usize = 20;

/// Ring buffer of the most recent cases, oldest first.
#[derive(Debug, Default, Clone)]
pub struct CaseRing {
    cases: VecDeque<CaseInfo>,
}

impl CaseRing {
    /// Empty buffer.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Appends a case; if the buffer is full, the oldest case is dropped.
    pub fn push(&mut self, kind: CaseKind, net: IpNet, decision_id: Option<&[u8]>, time_ms: i64) {
        if self.cases.len() == CASE_CAPACITY {
            self.cases.pop_front();
        }
        let ip = match net.addr() {
            IpAddr::V4(a) => a.octets().to_vec(),
            IpAddr::V6(a) => a.octets().to_vec(),
        };
        self.cases.push_back(CaseInfo {
            kind: kind as i32,
            ip,
            prefix_len: u32::from(net.prefix_len()),
            decision_id: decision_id.map(<[u8]>::to_vec).unwrap_or_default(),
            time_ms,
        });
    }

    /// Copy of the buffer, oldest first.
    #[must_use]
    pub fn snapshot(&self) -> Vec<CaseInfo> {
        self.cases.iter().cloned().collect()
    }

    /// Number of cases held.
    #[must_use]
    pub fn len(&self) -> usize {
        self.cases.len()
    }

    /// Whether no case is held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.cases.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn net(last: u8) -> IpNet {
        format!("192.0.2.{last}/32").parse().unwrap()
    }

    #[test]
    fn ring_buffer_is_bounded_and_drops_the_oldest() {
        let mut ring = CaseRing::new();
        for i in 0..(CASE_CAPACITY as u8 + 5) {
            ring.push(CaseKind::WouldBlock, net(i), None, i64::from(i));
        }
        assert_eq!(ring.len(), CASE_CAPACITY);
        let snap = ring.snapshot();
        assert_eq!(snap.len(), CASE_CAPACITY);
        // Oldest first: the first five were dropped.
        assert_eq!(snap[0].time_ms, 5);
        assert_eq!(snap[0].ip, vec![192, 0, 2, 5]);
        assert_eq!(snap[CASE_CAPACITY - 1].time_ms, 24);
    }

    #[test]
    fn case_fields_are_stored() {
        let mut ring = CaseRing::new();
        let id = [7u8; 16];
        ring.push(
            CaseKind::Cut,
            "2001:db8::/48".parse().unwrap(),
            Some(&id),
            1_700_000_000_000,
        );
        ring.push(CaseKind::ImmediateRejectedLimit, net(9), None, 3);
        let snap = ring.snapshot();
        assert_eq!(snap[0].kind, CaseKind::Cut as i32);
        assert_eq!(snap[0].ip.len(), 16);
        assert_eq!(snap[0].prefix_len, 48);
        assert_eq!(snap[0].decision_id, id.to_vec());
        assert!(snap[1].decision_id.is_empty());
        assert!(!ring.is_empty());
    }
}
