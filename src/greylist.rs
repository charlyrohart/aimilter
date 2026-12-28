//! Asks unknown senders of doubtful mail to come back later. Real mail
//! servers retry; much spam software does not, and in the meantime its address
//! may appear on blocklists.
//!
//! Senders are remembered in the database. Without a database file, they are
//! asked to wait once more after a restart, which costs a real sender a few
//! minutes.

use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use rusqlite::{OptionalExtension, Transaction};

use crate::store::{self, Key, Store};

pub const DELAY: Duration = Duration::from_secs(5 * 60);
/// A retry must come within a day; after that the sender is unknown again.
const RETRY_WINDOW: i64 = 24 * 3600;
/// Senders that passed are remembered this long after their last message.
const REMEMBER: i64 = 30 * 24 * 3600;

pub struct Greylist {
    /// Mail scoring less is never delayed.
    threshold: f64,
    delay: Duration,
    store: Arc<Store>,
}

impl Greylist {
    pub fn new(threshold: f64, delay: Duration, store: Arc<Store>) -> Self {
        Self { threshold, delay, store }
    }

    pub fn applies_to(&self, score: f64) -> bool {
        score >= self.threshold
    }

    /// True if the sender should be asked to retry.
    pub async fn must_wait(&self, key: Key) -> bool {
        let delay = self.delay.as_millis() as i64;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_millis() as i64);
        let wait = self.store.run(move |db| must_wait_at(db, key, delay, now)).await;
        // Without a way to remember the sender, a retry could never pass.
        wait.unwrap_or(false)
    }
}

/// `delay` and `now` are in milliseconds, for delays shorter than a minute.
fn must_wait_at(db: &Transaction<'_>, key: Key, delay: i64, now: i64) -> rusqlite::Result<bool> {
    let seconds = now / 1000;
    let known: Option<(i64, bool)> = db
        .prepare_cached("SELECT first, passed FROM greylist WHERE key = ?1 AND expires >= ?2")?
        .query_row((key, seconds), |row| Ok((row.get(0)?, row.get(1)?)))
        .optional()?;
    match known {
        Some((first, passed)) if passed || now >= first + delay => {
            db.prepare_cached("UPDATE greylist SET passed = 1, expires = ?2 WHERE key = ?1")?
                .execute((key, seconds + REMEMBER))?;
            Ok(false)
        }
        Some(_) => Ok(true),
        None => {
            db.prepare_cached("INSERT OR REPLACE INTO greylist (key, first, passed, expires) VALUES (?1, ?2, 0, ?3)")?
                .execute((key, now, seconds + RETRY_WINDOW))?;
            Ok(true)
        }
    }
}

/// Identifies a sender, recipients and origin. A hash takes the same
/// small space for any number of recipients.
///
/// `verified_domain` is the sender's domain if SPF passed: large providers
/// retry from other addresses, which would otherwise look like new senders.
pub fn key(ip: Option<IpAddr>, verified_domain: Option<&str>, sender: &str, recipients: &[String]) -> Key {
    let origin = match (verified_domain, ip) {
        (Some(domain), _) => domain.to_lowercase(),
        (None, Some(IpAddr::V4(ip))) => format!("{:?}", &ip.octets()[..3]),
        (None, Some(IpAddr::V6(ip))) => format!("{:?}", &ip.segments()[..4]),
        (None, None) => String::new(),
    };
    let mut parts = vec![origin, sender.to_lowercase()];
    let mut recipients: Vec<String> = recipients.iter().map(|r| r.to_lowercase()).collect();
    recipients.sort();
    parts.extend(recipients);
    store::key(&parts.iter().map(String::as_str).collect::<Vec<_>>())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn retry_passes_after_the_delay_and_is_remembered() {
        let store = Store::in_memory();
        let (delay, second, start) = (DELAY.as_millis() as i64, 1000, 1_800_000_000_000);
        let (remember, retry_window) = (REMEMBER * 1000, RETRY_WINDOW * 1000);
        let wait = |name: &str, now: i64| store.transact(|db| must_wait_at(db, store::key(&[name]), delay, now)).unwrap();
        assert!(wait("a", start));
        assert!(wait("a", start + delay - second));
        assert!(!wait("a", start + delay));
        assert!(!wait("a", start + delay + remember));
        assert!(wait("a", start + delay + 2 * remember + second));
        assert!(wait("b", start));
        assert!(wait("b", start + retry_window + second), "too late, counts as new");
        assert!(wait("c", start));
        assert!(!wait("c", start + retry_window), "just in time");
    }

    #[tokio::test]
    async fn senders_are_remembered_across_restarts() {
        let directory = std::env::temp_dir().join(format!("aimilter-unit-{}-greylist", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        let path = directory.join("db.sqlite");
        let list = |delay| Greylist::new(2.0, delay, Store::open(&path).unwrap());
        assert!(list(Duration::ZERO).must_wait(store::key(&["a"])).await);
        assert!(!list(Duration::ZERO).must_wait(store::key(&["a"])).await);
        assert!(!list(DELAY).must_wait(store::key(&["a"])).await, "passed for good");
        assert!(list(DELAY).must_wait(store::key(&["b"])).await);
        std::fs::remove_dir_all(&directory).unwrap();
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
