//! Injizierbare Uhr: Alle zeitabhaengigen Entscheidungen des Masters (Fenster,
//! TTLs, Gueltigkeiten) lesen die Zeit ausschliesslich ueber [`Clock`].

use std::sync::atomic::{AtomicI64, Ordering};

use crate::store::Millis;

/// Zeitquelle (Unix-Millisekunden).
pub trait Clock: Send + Sync {
    /// Aktuelle Zeit.
    fn now_millis(&self) -> Millis;
}

/// Systemuhr.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now_millis(&self) -> Millis {
        crate::util::now_millis()
    }
}

/// Manuell gesteuerte Uhr (Tests).
#[derive(Debug)]
pub struct ManualClock(AtomicI64);

impl ManualClock {
    /// Uhr mit Startzeit `start`.
    #[must_use]
    pub fn new(start: Millis) -> Self {
        Self(AtomicI64::new(start))
    }

    /// Setzt die Zeit.
    pub fn set(&self, now: Millis) {
        self.0.store(now, Ordering::SeqCst);
    }

    /// Stellt die Uhr um `ms` Millisekunden vor.
    pub fn advance(&self, ms: Millis) {
        self.0.fetch_add(ms, Ordering::SeqCst);
    }
}

impl Clock for ManualClock {
    fn now_millis(&self) -> Millis {
        self.0.load(Ordering::SeqCst)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn manual_clock_moves_only_when_told() {
        let c = ManualClock::new(1_000);
        assert_eq!(c.now_millis(), 1_000);
        c.advance(500);
        assert_eq!(c.now_millis(), 1_500);
        c.set(7);
        assert_eq!(c.now_millis(), 7);
    }

    #[test]
    fn system_clock_is_positive() {
        assert!(SystemClock.now_millis() > 0);
    }
}
