use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;

use crate::error::AuthError;

/// Default hard cardinality cap on tracked rate-limiter buckets (prevents OOM & O(N²) scans).
pub const DEFAULT_MAX_RATE_LIMIT_BUCKETS: usize = 10_000;
const EVICTION_THROTTLE_SECS: i64 = 5;

/// Sliding-window rate-limit configuration.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RateLimitConfig {
    /// Maximum authentication attempts permitted per IP address within `window_secs`.
    pub max_attempts_per_ip: u32,
    /// Sliding window length in seconds for authentication attempts.
    pub window_secs: i64,
    /// Maximum read/polling requests (e.g., eGov Mobile QR status/meta/data polling)
    /// permitted per IP address within `polling_window_secs` (isolated from login attempts).
    pub max_polling_per_ip: u32,
    /// Sliding window length in seconds for read/polling requests.
    pub polling_window_secs: i64,
    /// Maximum failed password/MFA attempts per account before lockout.
    pub max_failed_per_account: u32,
    /// Account lockout duration in seconds.
    pub lockout_secs: i64,
}

impl Default for RateLimitConfig {
    fn default() -> Self {
        Self {
            max_attempts_per_ip: 30,
            window_secs: 900, // 15 minutes
            max_polling_per_ip: 180,
            polling_window_secs: 60, // 1 minute
            max_failed_per_account: 5,
            lockout_secs: 900, // 15 minutes
        }
    }
}

impl RateLimitConfig {
    /// Configures the per-IP authentication attempt limit and sliding window.
    #[must_use]
    pub fn with_ip_limit(mut self, max_attempts_per_ip: u32, window_secs: i64) -> Self {
        self.max_attempts_per_ip = max_attempts_per_ip;
        self.window_secs = window_secs;
        self
    }

    /// Configures the dedicated higher-budget per-IP read/polling limit (e.g., eGov QR status polling).
    #[must_use]
    pub fn with_polling_limit(mut self, max_polling_per_ip: u32, polling_window_secs: i64) -> Self {
        self.max_polling_per_ip = max_polling_per_ip;
        self.polling_window_secs = polling_window_secs;
        self
    }

    /// Configures per-account consecutive failure lockout threshold and duration.
    #[must_use]
    pub fn with_account_lockout(mut self, max_failed_per_account: u32, lockout_secs: i64) -> Self {
        self.max_failed_per_account = max_failed_per_account;
        self.lockout_secs = lockout_secs;
        self
    }
}

#[derive(Debug)]
struct LimiterState {
    buckets: HashMap<String, VecDeque<i64>>,
    last_evict_unix: i64,
}

/// Bounded in-memory sliding-window rate limiter keyed by arbitrary bucket string (e.g., client IP).
///
/// # Examples
///
/// ```
/// use unbatch_auth::RateLimiter;
///
/// let limiter = RateLimiter::new(2, 60);
/// assert!(limiter.check_and_record("198.51.100.1", 1_000).is_ok());
/// assert!(limiter.check_and_record("198.51.100.1", 1_010).is_ok());
/// assert!(limiter.check_and_record("198.51.100.1", 1_020).is_err());
/// ```
#[derive(Debug)]
pub struct RateLimiter {
    max_attempts: u32,
    window_secs: i64,
    max_buckets: usize,
    state: Mutex<LimiterState>,
}

impl RateLimiter {
    #[must_use]
    pub fn new(max_attempts: u32, window_secs: i64) -> Self {
        Self::with_max_buckets(max_attempts, window_secs, DEFAULT_MAX_RATE_LIMIT_BUCKETS)
    }

    #[must_use]
    pub fn with_max_buckets(max_attempts: u32, window_secs: i64, max_buckets: usize) -> Self {
        Self {
            max_attempts,
            window_secs: window_secs.max(1),
            max_buckets: max_buckets.max(1),
            state: Mutex::new(LimiterState { buckets: HashMap::new(), last_evict_unix: i64::MIN }),
        }
    }

    /// Checks and records an attempt for `key` at `now_unix`.
    ///
    /// # Errors
    /// Returns [`AuthError::RateLimited`] if the bucket is exhausted or if the hard cardinality cap
    /// is saturated under a distributed flood, or [`AuthError::Storage`] if the internal lock is poisoned.
    pub fn check_and_record(&self, key: &str, now_unix: i64) -> Result<(), AuthError> {
        if self.max_attempts == 0 {
            return Ok(());
        }
        let mut guard = self.state.lock().map_err(|_| AuthError::storage("rate limiter lock poisoned"))?;
        let cutoff = now_unix.saturating_sub(self.window_secs);
        let max_attempts = usize::try_from(self.max_attempts).unwrap_or(usize::MAX);

        // Fast path: existing bucket requires a single hash lookup and zero key allocation.
        if let Some(queue) = guard.buckets.get_mut(key) {
            while let Some(&ts) = queue.front() {
                if ts <= cutoff {
                    queue.pop_front();
                } else {
                    break;
                }
            }
            if queue.len() >= max_attempts {
                let oldest = queue.front().copied().unwrap_or(now_unix);
                let retry_after = oldest.saturating_add(self.window_secs).saturating_sub(now_unix).max(1);
                return Err(AuthError::RateLimited { retry_after_secs: retry_after.cast_unsigned() });
            }
            queue.push_back(now_unix);
            return Ok(());
        }

        // Enforce hard cardinality cap with throttled expiration sweeps (avoids O(N²) Mutex stalls).
        if guard.buckets.len() >= self.max_buckets {
            if now_unix.saturating_sub(guard.last_evict_unix) >= EVICTION_THROTTLE_SECS {
                guard.buckets.retain(|_, q| q.back().is_some_and(|&ts| ts > cutoff));
                guard.last_evict_unix = now_unix;
            }
            if guard.buckets.len() >= self.max_buckets {
                // Fail closed rather than unbounded growth or evicting active attackers' counters.
                return Err(AuthError::RateLimited { retry_after_secs: 1 });
            }
        }

        let mut queue = VecDeque::with_capacity(1);
        queue.push_back(now_unix);
        guard.buckets.insert(key.to_owned(), queue);
        Ok(())
    }

    /// Clears recorded attempts for `key`.
    pub fn reset(&self, key: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard.buckets.remove(key);
        }
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use std::assert_matches;

    use super::*;

    #[test]
    fn sliding_window_blocks_and_recovers() {
        let rl = RateLimiter::new(3, 60);
        assert!(rl.check_and_record("10.0.0.1", 1000).is_ok());
        assert!(rl.check_and_record("10.0.0.1", 1010).is_ok());
        assert!(rl.check_and_record("10.0.0.1", 1020).is_ok());
        let err = rl.check_and_record("10.0.0.1", 1030).unwrap_err();
        assert_matches!(err, AuthError::RateLimited { retry_after_secs: 30 });
        // After window passes oldest timestamp (1000 + 60 = 1060), next attempt succeeds.
        assert!(rl.check_and_record("10.0.0.1", 1060).is_ok());
    }

    #[test]
    fn bounded_cardinality_fails_closed_and_evicts_expired_entries() {
        let rl = RateLimiter::with_max_buckets(2, 60, 2);
        assert!(rl.check_and_record("ip1", 1000).is_ok());
        assert!(rl.check_and_record("ip2", 1000).is_ok());
        // 3rd distinct IP at capacity fails closed without growing map.
        assert_matches!(rl.check_and_record("ip3", 1001), Err(AuthError::RateLimited { .. }));
        // After window expires, sweep frees slots and ip3 succeeds.
        assert!(rl.check_and_record("ip3", 1061).is_ok());
    }
}
