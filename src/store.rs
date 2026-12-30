//! The database: what aimilter remembers from one message to the next.
//!
//! One SQLite file, or memory if no file is configured. Every entry carries the
//! time at which it expires: from then on it is ignored, and within the hour
//! it is deleted.
//!
//! The database helps, but nothing depends on it. If it fails or is slow, mail
//! is checked without it.

use std::fs::{DirBuilder, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, ErrorCode, Transaction};
use sha2::{Digest, Sha256};
use tracing::{debug, warn};

/// Stands for addresses and message IDs, so that the database cannot be read
/// as a list of who writes to whom.
pub type Key = [u8; 16];

/// Changes whenever a table does.
const VERSION: i64 = 2;

/// Times are in seconds since 1970, except `greylist.first`, which is in
/// milliseconds.
const SCHEMA: &str = "
    CREATE TABLE meta (name TEXT PRIMARY KEY, value INTEGER NOT NULL) WITHOUT ROWID;

    -- Senders of doubtful mail that were asked to try again.
    CREATE TABLE greylist (
        key BLOB PRIMARY KEY, first INTEGER NOT NULL, passed INTEGER NOT NULL, expires INTEGER NOT NULL
    ) WITHOUT ROWID;
    CREATE INDEX greylist_expires ON greylist (expires);

    -- A user wrote to an address: both in the key.
    CREATE TABLE contacts (key BLOB PRIMARY KEY, expires INTEGER NOT NULL) WITHOUT ROWID;
    CREATE INDEX contacts_expires ON contacts (expires);

    -- A user sent a message to a domain: its ID and both in the key.
    CREATE TABLE sent (key BLOB PRIMARY KEY, expires INTEGER NOT NULL) WITHOUT ROWID;
    CREATE INDEX sent_expires ON sent (expires);

    -- Mail of a sender to a recipient, counted per period of 30 days.
    CREATE TABLE senders (
        key BLOB NOT NULL, period INTEGER NOT NULL, first INTEGER NOT NULL, good INTEGER NOT NULL,
        bad INTEGER NOT NULL, expires INTEGER NOT NULL, PRIMARY KEY (key, period)
    ) WITHOUT ROWID;
    CREATE INDEX senders_expires ON senders (expires);

    -- What the model said about a text, for when the same text comes again.
    -- The category is the one it was sure enough of, if any.
    CREATE TABLE answers (
        key BLOB PRIMARY KEY, legitimate REAL NOT NULL, newsletter REAL NOT NULL, spam REAL NOT NULL,
        phishing REAL NOT NULL, scam REAL NOT NULL, manipulation REAL NOT NULL, expires INTEGER NOT NULL,
        category TEXT
    ) WITHOUT ROWID;
    CREATE INDEX answers_expires ON answers (expires);
";

/// Every table that holds entries, with its primary key.
const TABLES: [(&str, &str); 5] =
    [("greylist", "key"), ("contacts", "key"), ("sent", "key"), ("senders", "key, period"), ("answers", "key")];

/// The file cannot grow beyond this. When it is full, the entries that would
/// expire first make room.
const FILE_LIMIT: i64 = 4 << 30;
const MEMORY_LIMIT: i64 = 128 << 20;
/// What the write-ahead log may keep on disk between two writes.
const LOG_LIMIT: i64 = 32 << 20;
/// How long another program that has the file open may hold it.
const BUSY: Duration = Duration::from_millis(500);
/// How long a message waits for the database.
const PATIENCE: Duration = Duration::from_secs(2);
/// After that the database is left alone for this long, so that a hanging
/// disk does not delay every message.
const PAUSE: Duration = Duration::from_secs(60);
const WARN_EVERY: Duration = Duration::from_secs(60);
const CLEAN_EVERY: Duration = Duration::from_secs(3600);
/// Entries deleted at a time, between which messages get their turn.
const BATCH: usize = 5000;
/// Unused pages given back to the disk at a time, and how many may stay.
const SHRINK_STEP: i64 = 1000;
const SPARE_PAGES: i64 = 2000;

pub struct Store {
    /// `None` keeps everything in memory.
    path: Option<PathBuf>,
    connection: Mutex<Connection>,
    health: Mutex<Health>,
}

#[derive(Default)]
struct Health {
    paused_until: Option<Instant>,
    warned: Option<Instant>,
}

/// Seconds since 1970.
pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_secs() as i64)
}

/// Hash of the parts, which cannot run into each other.
pub fn key(parts: &[impl AsRef<[u8]>]) -> Key {
    let mut hash = Sha256::new();
    for part in parts {
        let part = part.as_ref();
        hash.update((part.len() as u64).to_be_bytes());
        hash.update(part);
    }
    let mut key = Key::default();
    key.copy_from_slice(&hash.finalize()[..16]);
    key
}

impl Store {
    /// Opens the file and creates it if needed. A damaged file is set aside
    /// and replaced by an empty one, because nothing in it is needed.
    pub fn open(path: &Path) -> Result<Arc<Self>> {
        let connection = match connect(path) {
            Err(error) if error.downcast_ref().is_some_and(is_damaged) => {
                set_aside(path, &error);
                connect(path)
            }
            result => result,
        };
        let connection = connection.with_context(|| format!("cannot use the database {}", path.display()))?;
        Ok(Arc::new(Self { path: Some(path.to_owned()), connection: Mutex::new(connection), health: Mutex::default() }))
    }

    /// The file in use, if any.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// Forgets everything when the program ends.
    pub fn in_memory() -> Arc<Self> {
        Arc::new(Self { path: None, connection: Mutex::new(memory()), health: Mutex::default() })
    }

    /// Runs `work` in a transaction, on a thread that may wait for the disk.
    /// Returns nothing if the database fails or takes too long.
    pub async fn run<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T> + Send + 'static,
    ) -> Option<T> {
        self.wait(move |store| store.transact(work)).await
    }

    /// Like `run`, for the caller's thread.
    pub fn transact<T>(&self, work: impl FnOnce(&Transaction<'_>) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        self.call(|connection| {
            let transaction = connection.transaction()?;
            let value = work(&transaction)?;
            transaction.commit()?;
            Ok(value)
        })
    }

    /// Deletes what has expired, now and then every hour, for as long as the
    /// service runs.
    pub async fn keep_clean(self: Arc<Self>) {
        let mut ticks = tokio::time::interval(CLEAN_EVERY);
        loop {
            ticks.tick().await;
            let deleted = self.clean().await;
            if deleted > 0 {
                debug!(deleted, "expired entries deleted from the database");
            }
        }
    }

    async fn clean(self: &Arc<Self>) -> usize {
        let mut deleted = 0;
        for (table, key) in TABLES {
            loop {
                let now = now();
                let Some(count) = self.run(move |db| delete_expired(db, table, key, now)).await else { return deleted };
                deleted += count;
                if count < BATCH {
                    break;
                }
                tokio::task::yield_now().await;
            }
        }
        // Not possible within a transaction.
        while self.wait(|store| store.call(|connection| shrink(connection))).await == Some(true) {
            tokio::task::yield_now().await;
        }
        deleted
    }

    async fn wait<T: Send + 'static>(
        self: &Arc<Self>,
        work: impl FnOnce(&Store) -> rusqlite::Result<T> + Send + 'static,
    ) -> Option<T> {
        if self.health().paused_until.is_some_and(|until| Instant::now() < until) {
            return None;
        }
        let store = self.clone();
        let task = tokio::task::spawn_blocking(move || work(&store));
        match tokio::time::timeout(PATIENCE, task).await {
            Ok(Ok(Ok(value))) => Some(value),
            Ok(Ok(Err(error))) => self.complain(&error.to_string()),
            Ok(Err(error)) => self.complain(&error.to_string()),
            Err(_) => {
                self.health().paused_until = Some(Instant::now() + PAUSE);
                self.complain(&format!("no answer within {PATIENCE:?}, not used for {PAUSE:?}"))
            }
        }
    }

    fn call<T>(&self, work: impl FnOnce(&mut Connection) -> rusqlite::Result<T>) -> rusqlite::Result<T> {
        let mut connection = self.connection();
        let result = work(&mut connection);
        match &result {
            Err(error) if is_damaged(error) => self.replace(&mut connection, error),
            // What failed is lost, what comes next finds room. Otherwise the
            // greylist would stop with the first table that fills the file.
            Err(error) if is_full(error) => match make_room(&mut connection) {
                Ok(0) => {}
                Ok(dropped) => warn!(dropped, "the database is full: the entries that expire first were dropped"),
                Err(error) => debug!("no room made in the database: {error}"),
            },
            _ => {}
        }
        result
    }

    /// Starts again with an empty file.
    fn replace(&self, connection: &mut Connection, error: &rusqlite::Error) {
        let Some(path) = &self.path else { return };
        // Closes the file.
        *connection = memory();
        set_aside(path, error);
        match connect(path) {
            Ok(new) => *connection = new,
            Err(error) => warn!("cannot replace the database: {error:#}; nothing is kept when the service stops"),
        }
    }

    /// Always returns nothing, for the caller to pass on.
    fn complain<T>(&self, error: &str) -> Option<T> {
        let mut health = self.health();
        if health.warned.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            health.warned = Some(Instant::now());
            warn!("database not used: {error}");
        } else {
            debug!("database not used: {error}");
        }
        None
    }

    // A thread that failed while holding one of these left nothing half done
    // that the next one could not use.
    fn connection(&self) -> MutexGuard<'_, Connection> {
        self.connection.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn health(&self) -> MutexGuard<'_, Health> {
        self.health.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }
}

/// When the first entry could have been made.
pub fn created(db: &Transaction<'_>) -> rusqlite::Result<i64> {
    db.prepare_cached("SELECT value FROM meta WHERE name = 'created'")?.query_row([], |row| row.get(0))
}

fn memory() -> Connection {
    let mut connection = Connection::open_in_memory().expect("SQLite works in memory");
    prepare(&mut connection, MEMORY_LIMIT).expect("SQLite works in memory");
    connection
}

fn connect(path: &Path) -> Result<Connection> {
    // The packages create the directory of the usual file. Elsewhere, this
    // works where the user of the service may create one.
    if let Some(directory) = path.parent() {
        let _ = DirBuilder::new().mode(0o750).create(directory);
    }
    // Others must not read who exchanges mail, hashed or not. SQLite gives
    // the files it puts next to this one the same permissions.
    OpenOptions::new().append(true).create(true).mode(0o640).open(path)?;
    let mut connection = Connection::open(path)?;
    prepare(&mut connection, FILE_LIMIT)?;
    Ok(connection)
}

fn prepare(connection: &mut Connection, limit: i64) -> Result<()> {
    connection.busy_timeout(BUSY)?;
    // Lets `shrink` give space back. Only has an effect on an empty file.
    connection.pragma_update(None, "auto_vacuum", 2)?;
    // Readers and the writer do not wait for each other, and a crash loses at
    // most the last entries.
    connection.pragma_update_and_check(None, "journal_mode", "WAL", |_| Ok(()))?;
    connection.pragma_update(None, "synchronous", 1)?;
    connection.pragma_update_and_check(None, "journal_size_limit", LOG_LIMIT, |_| Ok(()))?;
    let page_size: i64 = connection.pragma_query_value(None, "page_size", |row| row.get(0))?;
    connection.pragma_update_and_check(None, "max_page_count", limit / page_size, |_| Ok(()))?;

    let version: i64 = connection.pragma_query_value(None, "user_version", |row| row.get(0))?;
    match version {
        VERSION => {}
        0 => {
            let transaction = connection.transaction()?;
            transaction.execute_batch(SCHEMA)?;
            transaction.execute("INSERT INTO meta (name, value) VALUES ('created', ?1)", [now()])?;
            transaction.pragma_update(None, "user_version", VERSION)?;
            transaction.commit()?;
        }
        // Before the model was asked about categories.
        1 => {
            let transaction = connection.transaction()?;
            transaction.execute_batch("ALTER TABLE answers ADD COLUMN category TEXT")?;
            transaction.pragma_update(None, "user_version", VERSION)?;
            transaction.commit()?;
        }
        _ => bail!("it was made by another version of aimilter"),
    }
    Ok(())
}

/// The file is not a database, or no longer a sound one.
fn is_damaged(error: &rusqlite::Error) -> bool {
    matches!(error.sqlite_error_code(), Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase))
}

/// The limit of the file is reached, or the disk is full.
fn is_full(error: &rusqlite::Error) -> bool {
    error.sqlite_error_code() == Some(ErrorCode::DiskFull)
}

/// What goes first when the file is full: what mail from outside left behind,
/// then what the users' own mail showed, and last the senders that wait for
/// their second try.
const ROOM: [&[(&str, &str)]; 3] =
    [&[("answers", "key"), ("senders", "key, period")], &[("sent", "key"), ("contacts", "key")], &[("greylist", "key")]];

/// Drops the entries that would expire first, if the file has reached its
/// limit. On a full disk, less in the file helps nobody.
fn make_room(connection: &mut Connection) -> rusqlite::Result<usize> {
    let pages: i64 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
    let limit: i64 = connection.pragma_query_value(None, "max_page_count", |row| row.get(0))?;
    if pages < limit {
        return Ok(0);
    }
    let transaction = connection.transaction()?;
    let mut dropped = 0;
    for tables in ROOM {
        for (table, key) in tables {
            let sql =
                format!("DELETE FROM {table} WHERE ({key}) IN (SELECT {key} FROM {table} ORDER BY expires LIMIT {BATCH})");
            dropped += transaction.execute(&sql, [])?;
        }
        if dropped > 0 {
            break;
        }
    }
    transaction.commit()?;
    Ok(dropped)
}

fn beside(path: &Path, ending: &str) -> PathBuf {
    let mut name = path.as_os_str().to_owned();
    name.push(ending);
    name.into()
}

/// Keeps the damaged file for whoever wants to look at it. The log next to it
/// belongs to that file and must not be applied to a new one.
fn set_aside(path: &Path, error: &dyn std::fmt::Display) {
    let broken = beside(path, ".broken");
    warn!("the database {} is damaged ({error}): starting an empty one, the old one is {}", path.display(), broken.display());
    let _ = std::fs::rename(path, broken);
    for ending in ["-wal", "-shm"] {
        let _ = std::fs::remove_file(beside(path, ending));
    }
}

fn delete_expired(db: &Transaction<'_>, table: &str, key: &str, now: i64) -> rusqlite::Result<usize> {
    let sql =
        format!("DELETE FROM {table} WHERE ({key}) IN (SELECT {key} FROM {table} WHERE expires < ?1 LIMIT {BATCH})");
    db.prepare_cached(&sql)?.execute([now])
}

/// Gives unused pages back to the disk if they are a good part of the file.
/// True if there is more to give back.
fn shrink(connection: &Connection) -> rusqlite::Result<bool> {
    let free: i64 = connection.pragma_query_value(None, "freelist_count", |row| row.get(0))?;
    let pages: i64 = connection.pragma_query_value(None, "page_count", |row| row.get(0))?;
    if free <= SPARE_PAGES || free * 5 < pages {
        return Ok(false);
    }
    connection.execute_batch(&format!("PRAGMA incremental_vacuum({SHRINK_STEP})"))?;
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!("aimilter-unit-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&directory);
        directory
    }

    fn contact(db: &Transaction<'_>, name: &str, expires: i64) -> rusqlite::Result<usize> {
        db.execute("INSERT OR REPLACE INTO contacts (key, expires) VALUES (?1, ?2)", (key(&[name]), expires))
    }

    fn contacts(store: &Store) -> i64 {
        store.transact(|db| db.query_row("SELECT count(*) FROM contacts", [], |row| row.get(0))).unwrap()
    }

    #[test]
    fn keys_keep_their_parts_apart() {
        assert_ne!(key(&["ab", "c"]), key(&["a", "bc"]));
        assert_eq!(key(&["a", "b"]), key(&["a", "b"]));
    }

    #[test]
    fn every_table_is_cleaned() {
        let store = Store::in_memory();
        let tables: Vec<String> = store
            .transact(|db| {
                let mut query = db.prepare("SELECT name FROM sqlite_schema WHERE type = 'table' AND name != 'meta'")?;
                query.query_map([], |row| row.get(0))?.collect()
            })
            .unwrap();
        assert_eq!(tables.len(), TABLES.len());
        for (table, key) in TABLES {
            assert!(tables.iter().any(|name| name == table), "{table}");
            // Must use the index, or cleaning reads the whole table every hour.
            let plan: String = store
                .transact(|db| {
                    let sql = format!("EXPLAIN QUERY PLAN SELECT {key} FROM {table} WHERE expires < 1 LIMIT 1");
                    db.query_row(&sql, [], |row| row.get(3))
                })
                .unwrap();
            assert!(plan.contains(&format!("{table}_expires")), "{table}: {plan}");
            store.transact(|db| delete_expired(db, table, key, 1)).unwrap();
        }
    }

    #[tokio::test]
    async fn expired_entries_are_deleted_and_the_rest_stays() {
        let directory = directory("clean");
        let path = directory.join("db.sqlite");
        let store = Store::open(&path).unwrap();
        let now = now();
        store
            .transact(|db| {
                for number in 0..BATCH + 10 {
                    contact(db, &format!("old {number}"), now - 1)?;
                }
                contact(db, "current", now + 100)
            })
            .unwrap();
        assert_eq!(store.clean().await, BATCH + 10);
        assert_eq!(contacts(&store), 1);
        drop(store);

        let store = Store::open(&path).unwrap();
        assert_eq!(contacts(&store), 1, "kept across restarts");
        let created = store.transact(created).unwrap();
        assert!((now..=now + 5).contains(&created));
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&path).unwrap().mode() & 0o137, 0, "readable by others");
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn a_damaged_file_is_replaced() {
        let directory = directory("damaged");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("db.sqlite");
        std::fs::write(&path, "not a database, but long enough to be taken for one".repeat(100)).unwrap();
        let store = Store::open(&path).unwrap();
        store.transact(|db| contact(db, "a", 1)).unwrap();
        assert!(beside(&path, ".broken").exists());

        // Damage found later, while the service runs.
        let error = rusqlite::Error::SqliteFailure(rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT), None);
        assert!(store.transact(|_| Err::<(), _>(error)).is_err());
        assert_eq!(contacts(&store), 0, "an empty database took its place");
        drop(store);
        assert_eq!(contacts(&Store::open(&path).unwrap()), 0);
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn an_older_database_is_kept() {
        let directory = directory("older");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("db.sqlite");
        let store = Store::open(&path).unwrap();
        store.transact(|db| contact(db, "a", i64::MAX)).unwrap();
        drop(store);
        let old = Connection::open(&path).unwrap();
        old.execute_batch("ALTER TABLE answers DROP COLUMN category; PRAGMA user_version = 1").unwrap();
        drop(old);
        let store = Store::open(&path).unwrap();
        assert_eq!(contacts(&store), 1);
        store.transact(|db| db.execute("UPDATE answers SET category = 'x'", [])).unwrap();
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[test]
    fn other_versions_are_left_alone() {
        let directory = directory("version");
        std::fs::create_dir_all(&directory).unwrap();
        let path = directory.join("db.sqlite");
        drop(Store::open(&path).unwrap());
        Connection::open(&path).unwrap().pragma_update(None, "user_version", VERSION + 1).unwrap();
        let error = format!("{:#}", Store::open(&path).err().unwrap());
        assert!(error.contains("another version"), "{error}");
        assert!(!beside(&path, ".broken").exists());
        std::fs::remove_dir_all(&directory).unwrap();
    }

    #[tokio::test]
    async fn a_full_database_fails_without_harm() {
        let store = Store::in_memory();
        store.connection().pragma_update_and_check(None, "max_page_count", 40, |_| Ok(())).unwrap();
        let filled = store
            .run(|db| {
                for number in 0..100_000 {
                    contact(db, &number.to_string(), i64::MAX)?;
                }
                Ok(())
            })
            .await;
        assert_eq!(filled, None);
        assert_eq!(contacts(&store), 0, "all or nothing");
        assert_eq!(store.run(|db| contact(db, "one", i64::MAX)).await, Some(1));
    }

    /// Entries kept for months must not leave the greylist without room.
    #[tokio::test]
    async fn a_full_database_drops_what_expires_first() {
        let store = Store::in_memory();
        store.connection().pragma_update_and_check(None, "max_page_count", 200, |_| Ok(())).unwrap();
        let greylisted = |db: &Transaction<'_>, number: i64| {
            let entry = (key(&[&format!("sender {number}")]), number);
            db.execute("INSERT INTO greylist (key, first, passed, expires) VALUES (?1, 0, 0, ?2)", entry)
        };
        // A full disk is another matter: nothing is dropped for it.
        assert_eq!(store.transact(|db| greylisted(db, 0)).unwrap(), 1);
        assert_eq!(make_room(&mut store.connection()).unwrap(), 0);
        let (mut written, mut failed) = (0, 0);
        for number in 0..40_000_i64 {
            // The later an entry is made, the later it expires.
            match store.transact(|db| contact(db, &number.to_string(), number)) {
                Ok(_) => written += 1,
                Err(_) => failed += 1,
            }
        }
        assert!(failed > 0, "the limit was never reached");
        assert!(failed * 1000 < written, "{failed} of {written} entries lost");
        let (oldest, newest): (i64, i64) = store
            .transact(|db| db.query_row("SELECT min(expires), max(expires) FROM contacts", [], |row| Ok((row.get(0)?, row.get(1)?))))
            .unwrap();
        assert!(oldest > 0 && newest == 39_999, "{oldest} {newest}");
        assert!(contacts(&store) > 5000);
        let waiting: i64 = store.transact(|db| db.query_row("SELECT count(*) FROM greylist", [], |row| row.get(0))).unwrap();
        assert_eq!(waiting, 1, "the greylist goes last");
        // Mail from outside goes before what the users' own mail showed.
        store.transact(|db| db.execute("INSERT INTO senders VALUES (?1, 0, 0, 1, 0, ?2)", (key(&["a"]), i64::MAX))).unwrap();
        store.connection().pragma_update_and_check(None, "max_page_count", 1, |_| Ok(())).unwrap();
        let before = contacts(&store);
        assert_eq!(make_room(&mut store.connection()).unwrap(), 1);
        assert_eq!(contacts(&store), before);
        assert_eq!(store.run(move |db| greylisted(db, i64::MAX)).await, Some(1));
    }

    #[tokio::test]
    async fn a_slow_database_is_left_alone() {
        let store = Store::in_memory();
        let started = Instant::now();
        let slow = store.run(|_| {
            std::thread::sleep(PATIENCE + Duration::from_millis(300));
            Ok(())
        });
        assert_eq!(slow.await, None);
        assert_eq!(store.run(|db| contact(db, "a", 1)).await, None, "not even tried");
        assert!(started.elapsed() < PATIENCE + Duration::from_millis(250), "mail must not wait longer");
        store.health().paused_until = Some(Instant::now());
        assert_eq!(store.run(|db| contact(db, "a", 1)).await, Some(1));
    }

    #[tokio::test]
    async fn space_is_given_back() {
        let directory = directory("shrink");
        let path = directory.join("db.sqlite");
        let store = Store::open(&path).unwrap();
        let now = now();
        store
            .transact(|db| {
                for number in 0..300_000 {
                    contact(db, &number.to_string(), now - 1)?;
                }
                Ok(())
            })
            .unwrap();
        let pages = |store: &Store| -> i64 { store.connection().pragma_query_value(None, "page_count", |row| row.get(0)).unwrap() };
        let before = pages(&store);
        assert!(before > 2 * SPARE_PAGES, "{before}");
        store.clean().await;
        assert!(pages(&store) < SPARE_PAGES * 2, "{} of {before} pages left", pages(&store));
        std::fs::remove_dir_all(&directory).unwrap();
    }
}
