use std::sync::{Arc, RwLock};

use time::{Duration, OffsetDateTime};

/// Injectable time source so domain logic never calls `OffsetDateTime::now_utc()` directly.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

/// Production clock backed by the system UTC clock.
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Deterministic clock for fast, repeatable unit and security tests.
#[derive(Debug, Clone)]
pub struct FakeClock {
    current: Arc<RwLock<OffsetDateTime>>,
}

impl FakeClock {
    #[must_use]
    pub fn new(initial: OffsetDateTime) -> Self {
        Self {
            current: Arc::new(RwLock::new(initial)),
        }
    }

    /// Sets the clock to an exact UTC timestamp.
    pub fn set(&self, instant: OffsetDateTime) {
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard = instant;
    }

    /// Advances the clock by `delta`.
    pub fn advance(&self, delta: Duration) {
        let mut guard = self
            .current
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        *guard += delta;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        self.current
            .read()
            .map(|guard| *guard)
            .unwrap_or_else(|poisoned| *poisoned.into_inner())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use time::format_description::well_known::Rfc3339;

    use super::*;

    #[test]
    fn fake_clock_advances_deterministically() {
        let start = OffsetDateTime::parse("2026-01-01T00:00:00Z", &Rfc3339).unwrap();
        let clock = FakeClock::new(start);
        assert_eq!(clock.now(), start);

        clock.advance(Duration::seconds(90));
        assert_eq!(clock.now(), start + Duration::seconds(90));
    }
}
