use std::collections::{HashMap, VecDeque};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use crate::crypto::now_unix_secs;
use crate::principal::{Principal, SessionRecord};

/// Default bounded capacity for [`SessionCache`].
pub const DEFAULT_SESSION_CACHE_CAPACITY: usize = 4096;
/// Default short TTL for cached authenticated sessions (15 seconds).
pub const DEFAULT_SESSION_CACHE_TTL_SECS: u64 = 15;

/// Cached authenticated session snapshot returned by [`SessionCache::get`].
#[derive(Clone, Debug)]
pub struct CachedSession {
    pub session: SessionRecord,
    pub principal: Principal,
}

struct CacheEntry {
    value: CachedSession,
    cached_until: Instant,
    seq: u64,
}

struct CacheInner {
    entries: HashMap<String, CacheEntry>,
    order: VecDeque<(String, u64)>,
    next_seq: u64,
}

/// Optional bounded LRU + short-TTL in-memory session cache with instant per-token
/// and per-user invalidation.
///
/// Attach to [`crate::AuthService::with_session_cache`] to reduce PostgreSQL round-trips under
/// bursty parallel API traffic. In multi-replica deployments, pair with
/// `postgres::spawn_pg_cache_invalidation_listener` (or another pub/sub bus) to broadcast
/// `invalidate_token` / `invalidate_user` across replicas immediately.
pub struct SessionCache {
    capacity: usize,
    ttl: Duration,
    inner: Mutex<CacheInner>,
}

impl std::fmt::Debug for SessionCache {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut s = f.debug_struct("SessionCache");
        s.field("capacity", &self.capacity).field("ttl", &self.ttl);
        match self.inner.try_lock() {
            Ok(guard) => {
                s.field("len", &guard.entries.len());
            }
            Err(std::sync::TryLockError::Poisoned(_)) => {
                s.field("poisoned", &true);
            }
            Err(std::sync::TryLockError::WouldBlock) => {
                s.field("len", &"<locked>");
            }
        }
        s.finish_non_exhaustive()
    }
}

impl Default for SessionCache {
    fn default() -> Self {
        Self::new(DEFAULT_SESSION_CACHE_CAPACITY, Duration::from_secs(DEFAULT_SESSION_CACHE_TTL_SECS))
    }
}

impl SessionCache {
    /// Creates a new bounded `SessionCache` with the given entry `capacity` and `ttl`.
    #[must_use]
    pub fn new(capacity: usize, ttl: Duration) -> Self {
        let cap = capacity.max(1);
        Self {
            capacity: cap,
            ttl,
            inner: Mutex::new(CacheInner {
                entries: HashMap::with_capacity(cap.min(256)),
                order: VecDeque::with_capacity(cap.min(256)),
                next_seq: 0,
            }),
        }
    }

    /// Acquires the inner lock, recovering fail-closed from a poisoned mutex by discarding all
    /// potentially inconsistent entries, resetting the LRU queue, and clearing the poison flag.
    fn lock_or_recover(&self) -> MutexGuard<'_, CacheInner> {
        match self.inner.lock() {
            Ok(guard) => guard,
            Err(poisoned) => {
                let mut guard = poisoned.into_inner();
                guard.entries.clear();
                guard.order.clear();
                guard.next_seq = 0;
                self.inner.clear_poison();
                tracing::warn!("SessionCache mutex was poisoned; cleared stale entries and recovered");
                guard
            }
        }
    }

    #[must_use]
    pub fn len(&self) -> usize {
        self.lock_or_recover().entries.len()
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Looks up a cached session by `token_hash` (SHA-256 hex), verifying both cache TTL and
    /// session idle/absolute expiration at `now_unix`.
    #[must_use]
    pub fn get(&self, token_hash: &str) -> Option<CachedSession> {
        let now_inst = Instant::now();
        let now_unix = now_unix_secs();
        let mut inner = self.lock_or_recover();
        let valid = match inner.entries.get(token_hash) {
            Some(entry) if now_inst < entry.cached_until && entry.value.session.is_active_at(now_unix) => true,
            Some(_) => {
                inner.entries.remove(token_hash);
                false
            }
            None => false,
        };
        if !valid {
            return None;
        }
        inner.next_seq = inner.next_seq.wrapping_add(1);
        let seq = inner.next_seq;
        if let Some(entry) = inner.entries.get_mut(token_hash) {
            entry.seq = seq;
            let value = entry.value.clone();
            inner.order.push_back((token_hash.to_owned(), seq));
            Self::compact_order(&mut inner, self.capacity);
            return Some(value);
        }
        None
    }

    fn compact_order(inner: &mut CacheInner, capacity: usize) {
        if inner.order.len() > capacity.saturating_mul(4) {
            let mut compacted: Vec<(String, u64)> = inner.entries.iter().map(|(k, e)| (k.clone(), e.seq)).collect();
            compacted.sort_unstable_by_key(|&(_, seq)| seq);
            inner.order = compacted.into();
        }
    }

    /// Inserts or refreshes a validated session in the cache, clamping TTL to the session's
    /// remaining idle/absolute lifetime.
    pub fn insert(&self, session: SessionRecord, principal: Principal) {
        if self.ttl.is_zero() {
            return;
        }
        let now_inst = Instant::now();
        let now_unix = now_unix_secs();
        let remaining_secs = session.effective_expires_at().saturating_sub(now_unix);
        if remaining_secs <= 0 {
            return;
        }
        let effective_ttl = self.ttl.min(Duration::from_secs(remaining_secs.cast_unsigned()));
        if effective_ttl.is_zero() {
            return;
        }

        let mut inner = self.lock_or_recover();
        inner.next_seq = inner.next_seq.wrapping_add(1);
        let seq = inner.next_seq;
        let key = session.token_hash.clone();
        inner.entries.insert(
            key.clone(),
            CacheEntry { value: CachedSession { session, principal }, cached_until: now_inst + effective_ttl, seq },
        );
        inner.order.push_back((key, seq));

        while inner.entries.len() > self.capacity {
            let Some((old_key, old_seq)) = inner.order.pop_front() else {
                break;
            };
            if inner.entries.get(&old_key).is_some_and(|e| e.seq == old_seq) {
                inner.entries.remove(&old_key);
            }
        }
        Self::compact_order(&mut inner, self.capacity);
    }

    /// Evicts a single cached session by `token_hash` (SHA-256 hex).
    pub fn invalidate_token(&self, token_hash: &str) {
        let mut inner = self.lock_or_recover();
        inner.entries.remove(token_hash);
    }

    /// Evicts a single cached session by `session_id`.
    pub fn invalidate_session_id(&self, session_id: &str) {
        let mut inner = self.lock_or_recover();
        inner.entries.retain(|_, e| e.value.session.session_id != session_id);
    }

    /// Evicts all cached sessions belonging to `user_id`.
    pub fn invalidate_user(&self, user_id: &str) {
        let mut inner = self.lock_or_recover();
        inner.entries.retain(|_, e| e.value.session.user_id != user_id);
    }

    /// Clears all entries from the cache.
    pub fn clear(&self) {
        let mut inner = self.lock_or_recover();
        inner.entries.clear();
        inner.order.clear();
    }
}

#[cfg(test)]
#[expect(clippy::unwrap_used, reason = "unit test assertions")]
mod tests {
    use super::*;
    use crate::principal::{Amr, AuthMethod};

    fn sample_pair(uid: &str, sid: &str, hash: &str) -> (SessionRecord, Principal) {
        let now = now_unix_secs();
        let principal = Principal::new(uid, uid, uid, AuthMethod::Local, vec![Amr::Pwd], sid, now, now + 600);
        let session = SessionRecord::new(sid, hash, uid, principal.clone(), now, now + 600, now + 3600);
        (session, principal)
    }

    #[test]
    fn session_cache_evicts_lru_and_invalidates_by_token_session_or_user() {
        let cache = SessionCache::new(2, Duration::from_secs(30));
        let (s1, p1) = sample_pair("u1", "s1", "h1");
        let (s2, p2) = sample_pair("u1", "s2", "h2");
        let (s3, p3) = sample_pair("u2", "s3", "h3");

        cache.insert(s1, p1);
        cache.insert(s2, p2);
        // Touch h1 so h2 becomes LRU.
        assert!(cache.get("h1").is_some());
        cache.insert(s3, p3);
        assert_eq!(cache.len(), 2);
        assert!(cache.get("h2").is_none());
        assert!(cache.get("h1").is_some());
        assert!(cache.get("h3").is_some());

        cache.invalidate_user("u1");
        assert!(cache.get("h1").is_none());
        assert!(cache.get("h3").is_some());

        cache.invalidate_session_id("s3");
        assert!(cache.is_empty());
    }

    #[test]
    fn session_cache_compacts_order_in_get_preserving_lru_and_enforces_ttl() {
        let cache = SessionCache::new(2, Duration::from_secs(30));
        let (s1, p1) = sample_pair("u1", "s1", "h1");
        let (s2, p2) = sample_pair("u2", "s2", "h2");
        let (s3, p3) = sample_pair("u3", "s3", "h3");

        cache.insert(s1, p1);
        cache.insert(s2, p2);
        // Repeatedly read h1 so order.len() exceeds capacity * 4 and triggers compaction inside get().
        for _ in 0..20 {
            assert!(cache.get("h1").is_some());
        }
        {
            let inner = cache.inner.lock().unwrap();
            assert!(inner.order.len() <= 8, "get() must compact order queue");
        }
        // Because h1 was touched most recently, inserting h3 MUST evict h2 (not h1) even after compaction!
        cache.insert(s3, p3);
        assert!(cache.get("h1").is_some(), "compaction must preserve LRU order");
        assert!(cache.get("h2").is_none(), "h2 should be evicted as LRU");
        assert!(cache.get("h3").is_some());

        // Short TTL expiration.
        let short = SessionCache::new(4, Duration::from_millis(20));
        let (s4, p4) = sample_pair("u4", "s4", "h4");
        short.insert(s4, p4);
        assert!(short.get("h4").is_some());
        std::thread::sleep(Duration::from_millis(35));
        assert!(short.get("h4").is_none());
    }

    #[test]
    fn session_cache_recovers_fail_closed_from_poisoned_mutex() {
        use std::sync::Arc;

        let cache = Arc::new(SessionCache::new(4, Duration::from_secs(30)));
        let (s1, p1) = sample_pair("u1", "s1", "h_stale");
        cache.insert(s1, p1);
        assert!(cache.get("h_stale").is_some());

        // Poison the inner mutex by panicking while holding the lock.
        let poisoned_ref = Arc::clone(&cache);
        let handle = std::thread::spawn(move || {
            let _guard = poisoned_ref.inner.lock();
            #[expect(clippy::panic, reason = "deliberately poison mutex to test fail-closed recovery")]
            {
                panic!("simulated panic while holding SessionCache lock");
            }
        });
        assert!(handle.join().is_err());
        assert!(cache.inner.is_poisoned());

        // Formatting Debug must remain read-only and never silently mutate or clear poison state.
        let debug_str = format!("{cache:?}");
        assert!(debug_str.contains("poisoned: true"));
        assert!(cache.inner.is_poisoned());

        // Fail-closed: stale entries MUST NOT be returned, and poison flag MUST be cleared.
        assert!(cache.get("h_stale").is_none());
        assert!(!cache.inner.is_poisoned());
        assert!(cache.is_empty());

        // Cache MUST remain functional after recovery (not permanently degraded).
        let (s2, p2) = sample_pair("u2", "s2", "h_fresh");
        cache.insert(s2, p2);
        assert!(cache.get("h_fresh").is_some());
        assert_eq!(cache.len(), 1);

        // Poison again before insert() and verify stale entries are wiped before storing the new session.
        let poisoned_ref_insert = Arc::clone(&cache);
        let handle_insert = std::thread::spawn(move || {
            let _guard = poisoned_ref_insert.inner.lock();
            #[expect(clippy::panic, reason = "deliberately poison mutex to test insert recovery")]
            {
                panic!("simulated panic before insert");
            }
        });
        assert!(handle_insert.join().is_err());
        assert!(cache.inner.is_poisoned());
        let (s3, p3) = sample_pair("u3", "s3", "h_after_insert");
        cache.insert(s3, p3);
        assert!(!cache.inner.is_poisoned());
        assert!(cache.get("h_fresh").is_none());
        assert!(cache.get("h_after_insert").is_some());
        assert_eq!(cache.len(), 1);

        // Poison again before invalidate_token and verify full fail-closed wipe + recovery.
        let poisoned_ref2 = Arc::clone(&cache);
        let handle2 = std::thread::spawn(move || {
            let _guard = poisoned_ref2.inner.lock();
            #[expect(clippy::panic, reason = "deliberately poison mutex to test invalidation recovery")]
            {
                panic!("simulated panic before invalidate_token");
            }
        });
        assert!(handle2.join().is_err());
        assert!(cache.inner.is_poisoned());
        cache.invalidate_token("unrelated");
        assert!(!cache.inner.is_poisoned());
        assert!(cache.is_empty());
        assert!(cache.get("h_after_insert").is_none());
    }
}
