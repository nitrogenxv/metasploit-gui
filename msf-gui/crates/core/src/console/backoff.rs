//! Retry policy for the console reader task.

use std::time::Duration;

/// Consecutive read failures tolerated before the reader gives up.
pub const DEFAULT_MAX_FAILURES: u32 = 5;
const NAP: Duration = Duration::from_secs(1);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Retry {
    After(Duration),
    GiveUp,
}

/// Nap while failures are few; give up once `consecutive_failures >= max_failures`.
pub fn reader_backoff(consecutive_failures: u32, max_failures: u32) -> Retry {
    if consecutive_failures >= max_failures {
        Retry::GiveUp
    } else {
        Retry::After(NAP)
    }
}

/// Tracks consecutive failures: any success resets the count.
#[derive(Debug, Clone)]
pub struct Backoff {
    failures: u32,
    max_failures: u32,
}

impl Backoff {
    pub fn new(max_failures: u32) -> Self {
        Self {
            failures: 0,
            max_failures,
        }
    }

    pub fn on_success(&mut self) {
        self.failures = 0;
    }

    /// Records a failure and says whether to retry.
    pub fn on_failure(&mut self) -> Retry {
        self.failures = self.failures.saturating_add(1);
        reader_backoff(self.failures, self.max_failures)
    }

    pub fn failures(&self) -> u32 {
        self.failures
    }
}

impl Default for Backoff {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_FAILURES)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn policy() {
        assert_eq!(reader_backoff(1, 5), Retry::After(Duration::from_secs(1)));
        assert_eq!(reader_backoff(4, 5), Retry::After(Duration::from_secs(1)));
        assert_eq!(reader_backoff(5, 5), Retry::GiveUp);
    }

    #[test]
    fn gives_up_after_consecutive_failures() {
        let mut b = Backoff::default();
        for _ in 0..4 {
            assert!(matches!(b.on_failure(), Retry::After(_)));
        }
        assert_eq!(b.on_failure(), Retry::GiveUp);
    }

    #[test]
    fn success_resets_the_count() {
        let mut b = Backoff::default();
        for _ in 0..4 {
            b.on_failure();
        }
        b.on_success();
        assert_eq!(b.failures(), 0);
        for _ in 0..4 {
            assert!(matches!(b.on_failure(), Retry::After(_)));
        }
        assert_eq!(b.on_failure(), Retry::GiveUp);
    }

    #[test]
    fn zero_max_never_retries() {
        assert_eq!(Backoff::new(0).on_failure(), Retry::GiveUp);
    }
}
