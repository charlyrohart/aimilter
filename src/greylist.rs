//! Asks unknown senders of doubtful mail to come back later. Real mail
//! servers retry; much spam software does not, and in the meantime its address
//! may appear on blocklists.
//!
//! Senders are remembered in memory only. After a restart they are asked to
//! wait once more, which costs a real sender a few minutes.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

pub const DELAY: Duration = Duration::from_secs(5 * 60);
/// A retry must come within a day; after that the sender is unknown again.
const RETRY_WINDOW: Duration = Duration::from_secs(24 * 3600);
/// Senders that passed are remembered this long after their last message.
const REMEMBER: Duration = Duration::from_secs(35 * 24 * 3600);
/// Limits the memory used to a few dozen megabytes.
const MAX_ENTRIES: usize = 500_000;

struct Entry {
    first: Instant,
    last: Instant,
    passed: bool,
}

impl Entry {
    fn expired(&self, now: Instant) -> bool {
        if self.passed { now > self.last + REMEMBER } else { now > self.first + RETRY_WINDOW }
    }
}

pub struct Greylist {
    /// Mail scoring less is never delayed.
    threshold: f64,
    delay: Duration,
    entries: Mutex<HashMap<u128, Entry>>,
}

impl Greylist {
    pub fn new(threshold: f64, delay: Duration) -> Self {
        Self { threshold, delay, entries: Mutex::default() }
    }

    pub fn applies_to(&self, score: f64) -> bool {
        score >= self.threshold
    }

    /// True if the sender should be asked to retry.
    pub fn must_wait(&self, key: u128) -> bool {
        self.must_wait_at(key, Instant::now())
    }

    fn must_wait_at(&self, key: u128, now: Instant) -> bool {
        let mut entries = self.entries.lock().unwrap();
        if let Some(entry) = entries.get_mut(&key).filter(|entry| !entry.expired(now)) {
            entry.passed |= now >= entry.first + self.delay;
            entry.last = now;
            return !entry.passed;
        }
        if entries.len() >= MAX_ENTRIES {
            entries.retain(|_, entry| !entry.expired(now));
            if entries.len() >= MAX_ENTRIES {
                // Without room to remember the sender, a retry could never pass.
                return false;
            }
        }
        entries.insert(key, Entry { first: now, last: now, passed: false });
        true
    }
}

/// Identifies a sender, recipients and origin. A hash takes the same
/// small space for any number of recipients.
///
/// `verified_domain` is the sender's domain if SPF passed: large providers
/// retry from other addresses, which would otherwise look like new senders.
pub fn key(ip: Option<IpAddr>, verified_domain: Option<&str>, sender: &str, recipients: &[String]) -> u128 {
    let origin = match (verified_domain, ip) {
        (Some(domain), _) => domain.to_lowercase(),
        (None, Some(IpAddr::V4(ip))) => format!("{:?}", &ip.octets()[..3]),
        (None, Some(IpAddr::V6(ip))) => format!("{:?}", &ip.segments()[..4]),
        (None, None) => String::new(),
    };
    let mut recipients: Vec<String> = recipients.iter().map(|r| r.to_lowercase()).collect();
    recipients.sort();
    let mut hash = Sha256::new();
    for part in [origin, sender.to_lowercase()].iter().chain(&recipients) {
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part.as_bytes());
    }
    let digest = hash.finalize();
    digest[..16].iter().fold(0, |key, byte| key << 8 | u128::from(*byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_passes_after_the_delay_and_is_remembered() {
        let (list, start) = (Greylist::new(2.0, DELAY), Instant::now());
        let second = Duration::from_secs(1);
        assert!(list.must_wait_at(1, start));
        assert!(list.must_wait_at(1, start + DELAY - second));
        assert!(!list.must_wait_at(1, start + DELAY));
        assert!(!list.must_wait_at(1, start + DELAY + REMEMBER));
        assert!(list.must_wait_at(1, start + DELAY + 2 * REMEMBER + second));
        assert!(list.must_wait_at(2, start));
        assert!(list.must_wait_at(2, start + RETRY_WINDOW + second), "too late, counts as new");
    }

    #[test]
    fn keys_tolerate_what_retries_change() {
        let ip = |s: &str| Some(s.parse().unwrap());
        let to = |list: &[&str]| list.iter().map(|s| s.to_string()).collect::<Vec<_>>();
        let base = key(ip("192.0.2.1"), None, "a@b.c", &to(&["x@y", "z@y"]));
        assert_eq!(base, key(ip("192.0.2.9"), None, "A@b.c", &to(&["z@y", "x@y"])));
        assert_ne!(base, key(ip("192.0.3.1"), None, "a@b.c", &to(&["x@y", "z@y"])));
        let verified = |s| key(ip(s), Some("b.c"), "a@b.c", &to(&["x@y"]));
        assert_eq!(verified("192.0.2.1"), verified("198.51.100.1"));
    }
}
