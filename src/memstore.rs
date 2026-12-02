//! Short-lived state kept in memory only: pending passkey ceremonies,
//! account-page grants, login codes and access tokens. Nothing here is
//! written to disk or the database, and a restart simply forgets it.

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use rand::{RngCore, rngs::OsRng};

/// A map from random 32-byte keys to values that expire.
pub struct Expiring<T> {
    entries: Mutex<HashMap<[u8; 32], (Instant, T)>>,
    ttl: Duration,
    capacity: usize,
}

/// The store is full of unexpired entries.
#[derive(Debug, PartialEq, Eq)]
pub struct Full;

impl<T: Clone> Expiring<T> {
    pub fn new(ttl: Duration, capacity: usize) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
            capacity,
        }
    }

    pub fn ttl(&self) -> Duration {
        self.ttl
    }

    /// Stores `value` under a fresh random key and returns the key.
    pub fn insert(&self, value: T) -> Result<[u8; 32], Full> {
        self.insert_at(value, Instant::now())
    }

    pub fn insert_at(&self, value: T, now: Instant) -> Result<[u8; 32], Full> {
        let mut key = [0u8; 32];
        OsRng.fill_bytes(&mut key);
        self.insert_keyed_at(key, value, now)?;
        Ok(key)
    }

    /// Stores `value` under a key the caller chose, such as the hash of a
    /// secret handed out elsewhere. The key must be unguessable.
    pub fn insert_keyed(&self, key: [u8; 32], value: T) -> Result<(), Full> {
        self.insert_keyed_at(key, value, Instant::now()).map(|_| ())
    }

    fn insert_keyed_at(&self, key: [u8; 32], value: T, now: Instant) -> Result<[u8; 32], Full> {
        let mut entries = self.entries.lock().unwrap();
        if entries.len() >= self.capacity {
            entries.retain(|_, (expires, _)| *expires > now);
            if entries.len() >= self.capacity {
                return Err(Full);
            }
        }
        entries.insert(key, (now + self.ttl, value));
        Ok(key)
    }

    /// Removes and returns the value if it exists and hasn't expired.
    /// Each key can be taken once.
    pub fn take(&self, key: &[u8; 32]) -> Option<T> {
        self.take_at(key, Instant::now())
    }

    pub fn take_at(&self, key: &[u8; 32], now: Instant) -> Option<T> {
        let (expires, value) = self.entries.lock().unwrap().remove(key)?;
        (expires > now).then_some(value)
    }

    /// Returns a copy of the value without removing it.
    pub fn get(&self, key: &[u8; 32]) -> Option<T> {
        self.get_at(key, Instant::now())
    }

    pub fn get_at(&self, key: &[u8; 32], now: Instant) -> Option<T> {
        let mut entries = self.entries.lock().unwrap();
        match entries.get(key) {
            Some((expires, value)) if *expires > now => Some(value.clone()),
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }

    pub fn remove(&self, key: &[u8; 32]) {
        self.entries.lock().unwrap().remove(key);
    }

    /// Removes every entry whose value matches.
    pub fn remove_where(&self, mut matches: impl FnMut(&T) -> bool) {
        self.entries
            .lock()
            .unwrap()
            .retain(|_, (_, value)| !matches(value));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_are_single_use_and_expire() {
        let store = Expiring::new(Duration::from_secs(120), 10);
        let now = Instant::now();

        let key = store.insert_at("a", now).unwrap();
        assert_eq!(store.take_at(&key, now), Some("a"));
        assert_eq!(store.take_at(&key, now), None, "second use must fail");

        let key = store.insert_at("b", now).unwrap();
        let later = now + Duration::from_secs(121);
        assert_eq!(store.take_at(&key, later), None, "expired after 2 minutes");

        let key = store.insert_at("c", now).unwrap();
        assert_eq!(store.get_at(&key, now), Some("c"));
        assert_eq!(store.get_at(&key, now), Some("c"));
        assert_eq!(store.get_at(&key, later), None);
    }

    #[test]
    fn capacity_is_enforced_but_expired_entries_make_room() {
        let store = Expiring::new(Duration::from_secs(10), 2);
        let now = Instant::now();
        store.insert_at(1, now).unwrap();
        store.insert_at(2, now).unwrap();
        assert_eq!(store.insert_at(3, now), Err(Full));
        assert!(store.insert_at(3, now + Duration::from_secs(11)).is_ok());
    }

    #[test]
    fn keys_are_random() {
        let store = Expiring::new(Duration::from_secs(10), 10);
        let a = store.insert(()).unwrap();
        let b = store.insert(()).unwrap();
        assert_ne!(a, b);
    }
}
