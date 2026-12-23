//! base/parts/storage/node/storage.ts: `SQLiteStorageDatabase` with the `Storage` cache in front of it, the
//! `state.vscdb` files of the global and workspace storage scopes. Writes go to disk on every change, where
//! upstream batches them for 100 ms. A fresh opener handles corruption under an exclusive file lock.

#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use rusqlite::types::ValueRef;
use rusqlite::{Connection, ErrorCode, OptionalExtension, TransactionBehavior, ffi, params};

pub mod profiles;
pub mod state;

/// Matches upstream `SQLiteStorageDatabase.BUSY_OPEN_TIMEOUT` (2000 ms).
const OPEN_BUSY_TIMEOUT: Duration = Duration::from_millis(2000);

pub struct Storage {
    items: BTreeMap<String, String>,
    /// Closed immediately on corruption, before releasing the shared file lock.
    connection: Option<Connection>,
    /// Declared after `connection` so field drop order keeps the shared lock through SQLite close.
    lease: Option<fs::File>,
    /// The database file; `None` for a storage that lives in memory by request.
    path: Option<PathBuf>,
    /// SQLite busy timeout used only when opening or flushing pending writes on close (never on interactive calls).
    open_busy_timeout: Duration,
    /// The file could not be opened or created and the data lives in memory until close.
    in_memory_fallback: bool,
    /// `in_memory_fallback` was caused by `SQLITE_BUSY`/`SQLITE_LOCKED` on open, so pending writes can replay on close.
    opened_busy: bool,
    /// The corrupt connection has retired. Only the local cache remains accessible.
    erroneous: bool,
    /// Unpersisted writes (including those made during a busy-open fallback), replayed on a later write or close.
    pending_writes: BTreeMap<String, Option<String>>,
}

impl Storage {
    /// Opens or creates the database at `path`. A corrupt file is replaced by its `.backup`, else by an empty
    /// database; a locked or unwritable path falls back to memory without touching the file on disk.
    pub fn open(path: &Path) -> Storage {
        Self::open_with_busy_timeout(path, OPEN_BUSY_TIMEOUT)
    }

    fn open_with_busy_timeout(path: &Path, open_busy_timeout: Duration) -> Storage {
        let mut storage = Self::in_memory();
        storage.path = Some(path.to_owned());
        storage.open_busy_timeout = open_busy_timeout;
        match connect(path, open_busy_timeout) {
            Ok((connection, items, lease)) => {
                storage.connection = Some(connection);
                storage.items = items;
                storage.lease = Some(lease);
            }
            Err(error) => {
                eprintln!("[storage {}] open(): {error}", path.display());
                storage.in_memory_fallback = true;
                storage.opened_busy = error.downcast_ref::<rusqlite::Error>().is_some_and(is_busy_error)
                    || error.downcast_ref::<std::io::Error>().is_some_and(|err| err.kind() == std::io::ErrorKind::WouldBlock);
            }
        }
        storage
    }

    pub fn in_memory() -> Storage {
        Storage {
            items: BTreeMap::new(),
            connection: None,
            lease: None,
            path: None,
            open_busy_timeout: Duration::ZERO,
            in_memory_fallback: false,
            opened_busy: false,
            erroneous: false,
            pending_writes: BTreeMap::new(),
        }
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.items.get(key).map(String::as_str)
    }

    /// One current item across windows. Never return a cached permission if the database is unavailable.
    pub fn get_current(&mut self, key: &str) -> Option<String> {
        if self.path.is_none() {
            return self.get(key).map(str::to_owned);
        }
        let result = query_item(self.connection.as_ref()?, key);
        self.check(result, "getCurrent()").flatten()
    }

    /// Merge a shared item with the latest committed value. A failed operation must not replay over
    /// another window's later change. Use only for keys managed exclusively through this method.
    pub fn update_current(&mut self, key: &str, update: impl FnOnce(Option<&str>) -> Option<String>) -> bool {
        let next = if self.path.is_none() {
            update(self.get(key))
        } else {
            let Some(connection) = self.connection.as_mut() else { return false };
            let result = (|| {
                let tx = connection.transaction_with_behavior(TransactionBehavior::Immediate)?;
                let next = update(query_item(&tx, key)?.as_deref());
                match &next {
                    Some(value) => write_item(&tx, key, value)?,
                    None => delete_item(&tx, key)?,
                };
                tx.commit()?;
                Ok(next)
            })();
            let Some(next) = self.check(result, "updateCurrent()") else { return false };
            next
        };
        match next {
            Some(value) => self.take_written(key, value),
            None => {
                self.items.remove(key);
                self.pending_writes.remove(key);
            }
        }
        true
    }

    /// Revoke even if this window never cached the item. Unlike a failed grant, a failed
    /// deletion must be retried on the next write or close (with the closing busy timeout).
    pub fn delete_current(&mut self, key: &str) -> bool {
        if self.update_current(key, |_| None) {
            return true;
        }
        self.items.remove(key);
        self.pending_writes.insert(key.to_owned(), None);
        false
    }

    pub fn items(&self) -> impl Iterator<Item = (&str, &String)> {
        self.items.iter().map(|(key, value)| (key.as_str(), value))
    }

    /// The items whose keys start with `prefix`, in key order, without walking the others.
    pub fn items_with_prefix<'a>(&'a self, prefix: &'a str) -> impl Iterator<Item = (&'a str, &'a String)> {
        self.items.range::<str, _>((std::ops::Bound::Included(prefix), std::ops::Bound::Unbounded)).take_while(move |(key, _)| key.starts_with(prefix)).map(|(key, value)| (key.as_str(), value))
    }

    pub fn set(&mut self, key: &str, value: String) {
        if self.items.get(key) == Some(&value) {
            return;
        }
        self.items.insert(key.to_owned(), value);
        if self.in_memory_fallback {
            if self.opened_busy {
                self.pending_writes.insert(key.to_owned(), Some(self.items[key].clone()));
            }
            return;
        }
        let Some(connection) = self.connection.as_ref() else { return };
        let value = &self.items[key];
        let result = write_item(connection, key, value);
        if let Err(error) = result {
            self.pending_writes.insert(key.to_owned(), Some(value.clone()));
            self.check::<()>(Err(error), "updateItems()");
        } else {
            self.pending_writes.remove(key);
            self.flush_pending_writes();
        }
    }

    pub fn delete(&mut self, key: &str) {
        if self.items.remove(key).is_none() && !self.opened_busy {
            return;
        }
        if self.in_memory_fallback {
            if self.opened_busy {
                self.pending_writes.insert(key.to_owned(), None);
            }
            return;
        }
        let Some(connection) = self.connection.as_ref() else { return };
        let result = delete_item(connection, key);
        if let Err(error) = result {
            self.pending_writes.insert(key.to_owned(), None);
            self.check::<()>(Err(error), "updateItems()");
        } else {
            self.pending_writes.remove(key);
            self.flush_pending_writes();
        }
    }

    /// The database file; `None` for a storage in memory.
    pub fn path(&self) -> Option<&Path> {
        self.path.as_deref()
    }

    /// The cache takes a value that another window's `Storage` of the same file already wrote (storage.ts
    /// `onDidChangeValue` of another window).
    pub fn take_written(&mut self, key: &str, value: String) {
        self.items.insert(key.to_owned(), value);
        self.pending_writes.remove(key);
    }

    /// Rereads the cache from the file, which another process may have written.
    pub fn refresh(&mut self) {
        if self.connection.is_none() || self.in_memory_fallback {
            return;
        }
        if let Some(mut items) = self.read_stored_items() {
            for (key, value) in &self.pending_writes {
                match value {
                    Some(value) => {
                        items.insert(key.clone(), value.clone());
                    }
                    None => {
                        items.remove(key);
                    }
                }
            }
            self.items = items;
        }
    }

    /// `checkIntegrity(full)`: SQLite's verdict, `ok` for a healthy file.
    pub fn check_integrity(&mut self, full: bool) -> String {
        if self.erroneous {
            return "error".into();
        }
        let Some(connection) = self.connection.as_ref() else { return "ok".into() };
        let sql = if full { "PRAGMA integrity_check" } else { "PRAGMA quick_check" };
        let result = connection.query_row(sql, [], |row| row.get::<_, String>(0));
        self.check(result, "checkIntegrity()").unwrap_or_else(|| "error".into())
    }

    fn flush_pending_writes(&mut self) {
        if self.pending_writes.is_empty() || self.in_memory_fallback {
            return;
        }
        let Some(connection) = self.connection.as_mut() else { return };
        let result = replay_writes(connection, &self.pending_writes);
        if self.check(result, "updateItems()").is_some() {
            self.pending_writes.clear();
        }
    }

    /// `getItems()` read from the database, not the cache.
    fn read_stored_items(&mut self) -> Option<BTreeMap<String, String>> {
        let result = read_items(self.connection.as_ref()?);
        self.check(result, "getItems()")
    }

    #[cfg(test)]
    fn stored_items(&mut self) -> BTreeMap<String, String> {
        self.read_stored_items().unwrap_or_default()
    }

    /// Retire the connection before allowing a new opener to replace its database.
    fn check<T>(&mut self, result: rusqlite::Result<T>, operation: &str) -> Option<T> {
        match result {
            Ok(value) => Some(value),
            Err(error) => {
                eprintln!("[storage {}] {operation}: {error}", self.name());
                if is_corrupt_error(&error) {
                    self.erroneous = true;
                    self.connection.take();
                    self.lease.take();
                }
                None
            }
        }
    }

    fn name(&self) -> String {
        self.path.as_deref().map_or(":memory:".into(), |path| path.display().to_string())
    }
}

impl Storage {
    /// Replay outstanding changes before publishing a backup of this database.
    fn close(&mut self, path: &Path) -> Result<(), Box<dyn Error>> {
        if self.opened_busy && !self.pending_writes.is_empty() {
            let lease = shared_lease(path)?;
            let (connection, _) = do_connect(path, self.open_busy_timeout)?;
            self.connection = Some(connection);
            self.lease = Some(lease);
        }
        let Some(connection) = self.connection.as_mut() else { return Ok(()) };
        if !self.pending_writes.is_empty() {
            connection.busy_timeout(self.open_busy_timeout)?;
            replay_writes(connection, &self.pending_writes)?;
        }
        backup(connection, path)
    }
}

impl Drop for Storage {
    fn drop(&mut self) {
        let Some(path) = self.path.take() else { return };
        if let Err(error) = self.close(&path) {
            eprintln!("[storage {}] close(): {error}", path.display());
        }
    }
}

/// One item of a database another app owns (an import): opened read-only, so neither the file nor its journal
/// changes; `None` when the file or the key is missing or the database is locked.
pub fn read_item(path: &Path, key: &str) -> Option<String> {
    let connection = Connection::open_with_flags(path, rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY | rusqlite::OpenFlags::SQLITE_OPEN_NO_MUTEX).ok()?;
    query_item(&connection, key).ok().flatten()
}

fn query_item(connection: &Connection, key: &str) -> rusqlite::Result<Option<String>> {
    connection.query_row("SELECT value FROM ItemTable WHERE key = ?1", params![key], |row| row.get_ref(0).map(text)).optional()
}

fn lock_file(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new().read(true).write(true).create(true).truncate(false).open(path)
}

fn shared_lease(path: &Path) -> std::io::Result<fs::File> {
    let lease = lock_file(&path.with_added_extension("lock"))?;
    lease.try_lock_shared().map_err(std::io::Error::from)?;
    Ok(lease)
}

type OpenDatabase = (Connection, BTreeMap<String, String>, fs::File);

fn connect(path: &Path, timeout: Duration) -> Result<OpenDatabase, Box<dyn Error>> {
    let lease = shared_lease(path)?;
    match do_connect(path, timeout) {
        Ok((connection, items)) => return Ok((connection, items, lease)),
        Err(error) if is_corrupt_error(&error) => (),
        Err(error) => return Err(error.into()),
    }

    // Only replace the path with every participating SQLite connection closed. Recheck
    // under the exclusive lock because another opener may already have restored it.
    lease.unlock()?;
    match lease.try_lock() {
        Ok(()) => {
            match do_connect(path, timeout) {
                Err(error) if is_corrupt_error(&error) => recover_from_backup(path, timeout)?,
                result => drop(result?),
            }
            lease.unlock()?;
        }
        Err(fs::TryLockError::WouldBlock) => (),
        Err(fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    lease.try_lock_shared().map_err(std::io::Error::from)?;
    let (connection, items) = do_connect(path, timeout)?;
    Ok((connection, items, lease))
}

fn recover_from_backup(path: &Path, timeout: Duration) -> Result<(), Box<dyn Error>> {
    // SQLite sidecars belong to the damaged database. Never attach them to a replacement.
    for suffix in ["-wal", "-shm", "-journal"] {
        let mut sidecar = path.as_os_str().to_owned();
        sidecar.push(suffix);
        if Path::new(&sidecar).try_exists()? {
            return Err("database still has SQLite sidecars".into());
        }
    }

    let parent = path.parent().unwrap_or(Path::new("."));
    let mut replacement = tempfile::NamedTempFile::new_in(parent)?;
    match fs::copy(backup_path(path), replacement.path()) {
        Ok(_) => match do_connect(replacement.path(), timeout) {
            Ok(connected) => drop(connected),
            Err(error) if is_corrupt_error(&error) => replacement = tempfile::NamedTempFile::new_in(parent)?,
            Err(error) => return Err(error.into()),
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
        Err(error) => return Err(error.into()),
    }
    replacement.persist(path)?;
    Ok(())
}

/// Opens the file, creates the table, reads all items to verify the table pages are intact, then clears
/// `busy_timeout` so interactive main-thread statements never block the UI thread.
fn do_connect(path: &Path, open_busy_timeout: Duration) -> rusqlite::Result<(Connection, BTreeMap<String, String>)> {
    let connection = Connection::open(path)?;
    connection.busy_timeout(open_busy_timeout)?;
    connection.execute_batch("PRAGMA user_version = 1;CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);")?;
    let items = read_items(&connection)?;
    connection.busy_timeout(Duration::ZERO)?;
    Ok((connection, items))
}

fn write_item(connection: &Connection, key: &str, value: &str) -> rusqlite::Result<usize> {
    let sql = "INSERT INTO ItemTable VALUES (?1, ?2) ON CONFLICT (key) DO UPDATE SET value = excluded.value WHERE value != excluded.value";
    connection.execute(sql, params![key, value])
}

fn delete_item(connection: &Connection, key: &str) -> rusqlite::Result<usize> {
    connection.execute("DELETE FROM ItemTable WHERE key = ?1", params![key])
}

fn replay_writes(connection: &mut Connection, pending: &BTreeMap<String, Option<String>>) -> rusqlite::Result<()> {
    let transaction = connection.transaction()?;
    for (key, value) in pending {
        match value {
            Some(value) => {
                write_item(&transaction, key, value)?;
            }
            None => {
                delete_item(&transaction, key)?;
            }
        }
    }
    transaction.commit()
}

fn is_busy_error(error: &rusqlite::Error) -> bool {
    matches!(error.sqlite_error_code(), Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked))
}

fn is_corrupt_error(error: &rusqlite::Error) -> bool {
    matches!(error.sqlite_error_code(), Some(ErrorCode::DatabaseCorrupt | ErrorCode::NotADatabase))
        || matches!(error.sqlite_error().map(|err| err.extended_code.get()), Some(ffi::SQLITE_IOERR_SHORT_READ))
}

fn read_items(connection: &Connection) -> rusqlite::Result<BTreeMap<String, String>> {
    let mut statement = connection.prepare("SELECT * FROM ItemTable")?;
    let rows = statement.query_map([], |row| Ok((text(row.get_ref(0)?), text(row.get_ref(1)?))))?;
    rows.collect()
}

/// Upstream writes strings, which SQLite stores as TEXT; a BLOB written by another tool is read as UTF-8.
fn text(value: ValueRef) -> String {
    match value {
        ValueRef::Text(bytes) | ValueRef::Blob(bytes) => String::from_utf8_lossy(bytes).into_owned(),
        ValueRef::Integer(number) => number.to_string(),
        ValueRef::Real(number) => number.to_string(),
        ValueRef::Null => String::new(),
    }
}

/// Publish a consistent SQLite snapshot, including committed WAL pages, only after it succeeds.
fn backup(connection: &Connection, path: &Path) -> Result<(), Box<dyn Error>> {
    // Serialize snapshot creation and publication so an older snapshot cannot publish last.
    let publisher = lock_file(&path.with_added_extension("backup.lock"))?;
    match publisher.try_lock() {
        Ok(()) => (),
        Err(fs::TryLockError::WouldBlock) => return Ok(()),
        Err(fs::TryLockError::Error(error)) => return Err(error.into()),
    }
    let temporary = tempfile::NamedTempFile::new_in(path.parent().unwrap_or(Path::new(".")))?;
    connection.backup(rusqlite::MAIN_DB, temporary.path(), rusqlite::backup::NO_PROGRESS)?;
    // A snapshot of a WAL database can inherit WAL mode. Make the published file readable without sidecars.
    {
        let snapshot = Connection::open(temporary.path())?;
        snapshot.execute_batch("PRAGMA journal_mode=DELETE")?;
        let verdict: String = snapshot.query_row("PRAGMA quick_check", [], |row| row.get(0))?;
        if verdict != "ok" {
            return Err(verdict.into());
        }
    }
    temporary.persist(backup_path(path))?;
    Ok(())
}

fn backup_path(path: &Path) -> PathBuf {
    let mut backup = path.as_os_str().to_owned();
    backup.push(".backup");
    PathBuf::from(backup)
}

/// The SQLiteStorageDatabase and Storage cases of base/parts/storage/test/node/storage.integrationTest.ts.
/// Left out: event, flush-timing and concurrency cases (writes here are synchronous) and `optimize`.
#[cfg(test)]
mod tests {
    use super::*;

    fn test_dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("code-gpui-storage-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn sample_items() -> Vec<(String, String)> {
        vec![("foo".into(), "bar".into()), ("some/foo/path".into(), "some/bar/path".into()), (r#"{"foo":"bar"}"#.into(), r#"{"bar":"foo"}"#.into())]
    }

    #[test]
    fn current_items_merge_across_windows_and_never_replay_failed_writes() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.vscdb");
        let mut a = Storage::open(&path);
        let mut b = Storage::open(&path);
        assert!(a.update_current("access", |_| Some("a".into())));
        assert!(b.update_current("access", |old| Some(format!("{}b", old.unwrap()))));
        assert_eq!(a.get_current("access").as_deref(), Some("ab"));
        let lock = Connection::open(&path).unwrap();
        lock.execute_batch("BEGIN EXCLUSIVE").unwrap();
        assert!(a.get_current("access").is_none());
        assert!(!a.update_current("access", |_| Some("stale".into())));
        lock.execute_batch("ROLLBACK").unwrap();
        assert!(b.update_current("access", |_| None));
        drop(a);
        assert!(b.get_current("access").is_none());
    }

    fn insert(storage: &mut Storage, items: &[(String, String)]) {
        for (key, value) in items {
            storage.set(key, value.clone());
        }
    }

    /// `testDBBasics`, checked against the file rather than the cache.
    fn db_basics(path: &Path) -> bool {
        let mut storage = Storage::open(path);
        let opened_erroneous = storage.erroneous || storage.in_memory_fallback;
        assert_eq!(storage.stored_items().len(), 0);
        let items = sample_items();
        insert(&mut storage, &items);
        let stored = storage.stored_items();
        assert_eq!(stored.len(), 3);
        assert_eq!(stored["foo"], "bar");
        assert_eq!(stored["some/foo/path"], "some/bar/path");
        assert_eq!(stored[r#"{"foo":"bar"}"#], r#"{"bar":"foo"}"#);

        storage.delete("foo");
        let stored = storage.stored_items();
        assert_eq!(stored.len(), 2);
        assert!(!stored.contains_key("foo"));

        insert(&mut storage, &items);
        storage.set("foo", "otherbar".into());
        assert_eq!(storage.stored_items()["foo"], "otherbar");

        for key in ["foo", "bar", "some/foo/path", r#"{"foo":"bar"}"#] {
            storage.delete(key);
        }
        assert_eq!(storage.stored_items().len(), 0);
        assert!(!storage.erroneous);
        opened_erroneous
    }

    #[test]
    fn basics() {
        let dir = test_dir("basics");
        assert!(!db_basics(&dir.join("storage.db")));
        assert!(!db_basics(&dir.join("storage.db")), "open multiple times");
    }

    #[test]
    fn corrupt_db_falls_back_to_empty_db() {
        let dir = test_dir("corrupt");
        let path = dir.join("broken.db");
        fs::write(&path, "This is a broken DB").unwrap();
        let mut storage = Storage::open(&path);
        assert!(!storage.in_memory_fallback);
        assert_eq!(storage.stored_items().len(), 0);
        drop(storage);
        db_basics(&path);
    }

    #[test]
    fn corrupt_db_restores_from_previous_backup() {
        let dir = test_dir("backup");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        fs::write(&path, "This is now a broken DB").unwrap();
        let mut storage = Storage::open(&path);
        let stored = storage.stored_items();
        assert_eq!(stored.len(), 3);
        assert_eq!(stored["some/foo/path"], "some/bar/path");
        assert!(!storage.erroneous);
    }

    #[test]
    fn corrupt_db_falls_back_to_empty_db_if_backup_is_corrupt() {
        let dir = test_dir("backup-corrupt");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        fs::write(&path, "This is now a broken DB").unwrap();
        fs::write(backup_path(&path), "This is now also a broken DB").unwrap();
        assert_eq!(Storage::open(&path).stored_items().len(), 0);
        db_basics(&path);
    }

    #[test]
    fn corrupt_close_defers_to_backup_on_reopen() {
        let path = test_dir("runtime-corrupt").join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        let mut storage = Storage::open(&path);
        fs::write(&path, "broken database").unwrap();
        assert_ne!(storage.check_integrity(true), "ok");
        drop(storage);
        assert_eq!(fs::read(&path).unwrap(), b"broken database");
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());
        assert_eq!(Storage::open(&path).stored_items(), expected_sample_map());
    }

    #[test]
    fn values_survive_reopen_and_pass_integrity_checks() {
        let dir = test_dir("reopen");
        let path = dir.join("storage.db");
        let mut storage = Storage::open(&path);
        storage.set("workbench.panel.height", "419".into());
        storage.set(&"very.long.key.".repeat(40), "is long".into());
        assert_eq!(storage.check_integrity(true), "ok");
        assert_eq!(storage.check_integrity(false), "ok");
        drop(storage);
        let storage = Storage::open(&path);
        assert_eq!(storage.get("workbench.panel.height"), Some("419"));
        assert_eq!(storage.get(&"very.long.key.".repeat(40)), Some("is long"));
    }

    #[test]
    fn very_large_item_value() {
        let dir = test_dir("large");
        let mut storage = Storage::open(&dir.join("storage.db"));
        let large: String = (0..3_600_000u32).map(|index| char::from(b'a' + (index % 26) as u8)).collect();
        storage.set("super.large.string", large.clone());
        storage.set("colorthemedata", "{}".into());
        assert_eq!(storage.stored_items()["super.large.string"], large);
        storage.delete("super.large.string");
        let stored = storage.stored_items();
        assert!(!stored.contains_key("super.large.string"));
        assert_eq!(stored["colorthemedata"], "{}");
    }

    #[test]
    fn lots_of_insert_and_delete() {
        let dir = test_dir("many");
        let mut storage = Storage::open(&dir.join("storage.db"));
        for index in 0..400 {
            storage.set(&format!("key{index}"), format!("value{index}"));
        }
        assert_eq!(storage.stored_items().len(), 400);
        for index in 0..400 {
            storage.delete(&format!("key{index}"));
        }
        assert_eq!(storage.stored_items().len(), 0);
    }

    #[test]
    fn invalid_path_falls_back_to_memory() {
        let dir = test_dir("invalid");
        let mut storage = Storage::open(&dir.join("nonexist/storage.db"));
        assert!(storage.in_memory_fallback);
        storage.set("foo", "bar".into());
        assert_eq!(storage.get("foo"), Some("bar"));
    }

    fn read_file_items(path: &Path) -> BTreeMap<String, String> {
        let connection = Connection::open(path).unwrap();
        read_items(&connection).unwrap()
    }

    fn expected_sample_map() -> BTreeMap<String, String> {
        sample_items().into_iter().collect()
    }

    fn hold_exclusive_lock(path: &Path, hold: Duration, insert_row: Option<(&'static str, &'static str)>) -> std::thread::JoinHandle<()> {
        let path = path.to_owned();
        let (locked_tx, locked_rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let connection = Connection::open(&path).unwrap();
            connection.execute_batch("BEGIN EXCLUSIVE").unwrap();
            locked_tx.send(()).unwrap();
            std::thread::sleep(hold);
            if let Some((key, value)) = insert_row {
                connection.execute("INSERT INTO ItemTable VALUES (?1, ?2)", params![key, value]).unwrap();
            }
            connection.execute_batch("COMMIT").unwrap();
        });
        locked_rx.recv().unwrap();
        handle
    }

    #[test]
    fn busy_refresh_preserves_cache_live_db_and_backup() {
        let dir = test_dir("busy-refresh");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());

        let mut storage = Storage::open_with_busy_timeout(&path, Duration::from_millis(20));
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

        storage.refresh();
        assert!(!storage.erroneous);
        assert_eq!(storage.get("foo"), Some("bar"));
        assert_eq!(storage.get("some/foo/path"), Some("some/bar/path"));
        assert_eq!(storage.get(r#"{"foo":"bar"}"#), Some(r#"{"bar":"foo"}"#));

        drop(storage);
        blocker.execute_batch("ROLLBACK").unwrap();
        drop(blocker);

        assert_eq!(read_file_items(&path), expected_sample_map());
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());
    }

    #[test]
    fn busy_set_and_delete_replay_on_drop_preserving_concurrent_writes() {
        let dir = test_dir("busy-write-replay");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());

        let mut storage = Storage::open_with_busy_timeout(&path, Duration::from_millis(50));
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        blocker.execute("INSERT INTO ItemTable VALUES (?1, ?2)", params!["concurrent", "kept"]).unwrap();

        storage.set("blocked", "value".into());
        storage.delete("foo");
        assert!(!storage.erroneous);
        assert_eq!(storage.pending_writes.len(), 2);

        blocker.execute_batch("COMMIT").unwrap();
        drop(blocker);
        drop(storage);

        let mut expected = expected_sample_map();
        expected.insert("concurrent".into(), "kept".into());
        expected.insert("blocked".into(), "value".into());
        expected.remove("foo");
        assert_eq!(read_file_items(&path), expected);
        assert_eq!(read_file_items(&backup_path(&path)), expected);
    }

    #[test]
    fn busy_write_held_through_drop_does_not_wipe_live_db_or_backup() {
        let dir = test_dir("busy-write-drop");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());

        let mut storage = Storage::open_with_busy_timeout(&path, Duration::from_millis(20));
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();

        storage.set("blocked", "value".into());
        storage.delete("foo");
        assert!(!storage.erroneous);

        drop(storage);
        blocker.execute_batch("ROLLBACK").unwrap();
        drop(blocker);

        assert_eq!(read_file_items(&path), expected_sample_map());
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());
    }

    #[test]
    fn busy_open_does_not_unlink_live_db_and_replays_writes_on_drop() {
        let dir = test_dir("busy-open");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());

        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        blocker.execute("INSERT INTO ItemTable VALUES (?1, ?2)", params!["during_lock", "kept"]).unwrap();

        let mut storage = Storage::open_with_busy_timeout(&path, Duration::from_millis(20));
        assert!(storage.in_memory_fallback);
        assert!(storage.opened_busy);
        assert!(!storage.erroneous);
        storage.set("fallback", "in-memory".into());
        storage.delete("foo");
        assert_eq!(storage.get("fallback"), Some("in-memory"));

        blocker.execute_batch("COMMIT").unwrap();
        drop(blocker);
        drop(storage);

        let mut expected_live = expected_sample_map();
        expected_live.remove("foo");
        expected_live.insert("during_lock".into(), "kept".into());
        expected_live.insert("fallback".into(), "in-memory".into());
        assert_eq!(read_file_items(&path), expected_live);
        assert_eq!(read_file_items(&backup_path(&path)), expected_live);
    }

    #[test]
    fn recovery_lock_allows_busy_open_and_replays_queued_write() {
        let dir = test_dir("contended-recovery-lock");
        let path = dir.join("state.vscdb");
        let lease = lock_file(&path.with_added_extension("lock")).unwrap();
        lease.lock().unwrap();
        let (opened, ready) = std::sync::mpsc::channel();
        let (release, closing) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            let path = &path;
            scope.spawn(move || {
                let mut storage = Storage::open(path);
                storage.set("pending", "value".into());
                opened.send(()).unwrap();
                closing.recv().unwrap();
                drop(storage);
            });
            let result = ready.recv_timeout(Duration::from_secs(2));
            drop(lease);
            release.send(()).unwrap();
            result.unwrap();
        });
        assert_eq!(read_item(&path, "pending").as_deref(), Some("value"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn backup_lock_allows_close_and_preserves_last_snapshot() {
        let dir = test_dir("contended-backup-lock");
        let path = dir.join("state.vscdb");
        Storage::open(&path).set("value", "previous".into());
        let mut storage = Storage::open(&path);
        storage.set("value", "current".into());
        let publisher = lock_file(&path.with_added_extension("backup.lock")).unwrap();
        publisher.lock().unwrap();
        let (closed, finished) = std::sync::mpsc::channel();
        std::thread::scope(|scope| {
            scope.spawn(move || {
                drop(storage);
                closed.send(()).unwrap();
            });
            let result = finished.recv_timeout(Duration::from_secs(2));
            drop(publisher);
            result.unwrap();
        });
        assert_eq!(read_item(&path, "value").as_deref(), Some("current"));
        assert_eq!(read_item(&backup_path(&path), "value").as_deref(), Some("previous"));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn backup_includes_committed_rows_in_another_connections_wal() {
        let path = test_dir("wal-backup").join("storage.db");
        let storage = Storage::open(&path);
        let writer = Connection::open(&path).unwrap();
        writer.execute_batch("PRAGMA journal_mode=WAL").unwrap();
        write_item(&writer, "committed", "present").unwrap();
        drop(storage);
        assert_eq!(read_item(&backup_path(&path), "committed").as_deref(), Some("present"));
    }

    #[test]
    fn stale_corrupt_handle_preserves_recovered_rows_on_close() {
        let path = test_dir("stale-corrupt-close").join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        let mut stale = Storage::open(&path);
        fs::write(&path, "broken database").unwrap();
        assert_ne!(stale.check_integrity(true), "ok");
        assert!(stale.erroneous);

        let mut recovered = Storage::open(&path);
        assert_eq!(recovered.get("foo"), Some("bar"));
        recovered.set("new", "committed".into());
        drop(recovered);
        let mut expected = expected_sample_map();
        expected.insert("new".into(), "committed".into());
        assert_eq!(read_file_items(&path), expected);
        assert_eq!(read_file_items(&backup_path(&path)), expected);
        drop(stale);
        assert_eq!(read_file_items(&path), expected);
        assert_eq!(read_file_items(&backup_path(&path)), expected);
    }

    #[test]
    fn recovery_waits_for_other_disk_handles_to_retire() {
        let path = test_dir("recovery-shared-lock").join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());
        let mut live = Storage::open(&path);
        fs::write(&path, "broken database").unwrap();
        let fallback = Storage::open(&path);
        assert!(fallback.in_memory_fallback);
        assert_eq!(fs::read(&path).unwrap(), b"broken database");
        assert_ne!(live.check_integrity(true), "ok");
        let recovered = Storage::open(&path);
        assert_eq!(recovered.items, expected_sample_map());
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());
    }

    #[test]
    fn readonly_write_failure_preserves_other_windows_rows() {
        let path = test_dir("readonly-write").join("storage.db");
        let mut storage = Storage::open(&path);
        let writer = Connection::open(&path).unwrap();
        write_item(&writer, "concurrent", "present").unwrap();
        storage.connection.as_ref().unwrap().execute_batch("PRAGMA query_only=ON").unwrap();
        storage.set("failed", "local".into());
        drop(storage);
        assert_eq!(read_item(&path, "concurrent").as_deref(), Some("present"));
    }

    #[test]
    fn corrupt_item_table_page_recovers_from_backup_on_open() {
        let dir = test_dir("corrupt-table-page");
        let path = dir.join("storage.db");
        {
            let mut storage = Storage::open(&path);
            for i in 0..80 {
                storage.set(&format!("key-{i:03}"), "v".repeat(200));
            }
        }
        let expected = read_file_items(&backup_path(&path));
        assert_eq!(expected.len(), 80);

        // Corrupt the last data page while keeping the SQLite header and schema (page 1) valid.
        let mut bytes = fs::read(&path).unwrap();
        assert!(bytes.len() >= 8192, "expected multi-page database, got {} bytes", bytes.len());
        let last_page_start = bytes.len() - 4096;
        for byte in &mut bytes[last_page_start..] {
            *byte = 0xFF;
        }
        fs::write(&path, bytes).unwrap();

        // Confirm schema pragma still succeeds while SELECT fails with corruption.
        let probe = Connection::open(&path).unwrap();
        probe.execute_batch("PRAGMA user_version = 1; CREATE TABLE IF NOT EXISTS ItemTable (key TEXT UNIQUE ON CONFLICT REPLACE, value BLOB);").unwrap();
        assert!(is_corrupt_error(&read_items(&probe).unwrap_err()));
        drop(probe);

        let storage = Storage::open(&path);
        assert!(!storage.in_memory_fallback);
        assert!(!storage.erroneous);
        assert_eq!(storage.items, expected);
        assert_eq!(read_file_items(&backup_path(&path)), expected);
        drop(storage);
        assert_eq!(read_file_items(&path), expected);
    }

    #[test]
    fn brief_lock_succeeds_on_open_and_interactive_calls_do_not_block() {
        let dir = test_dir("brief-lock");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());

        let handle = hold_exclusive_lock(&path, Duration::from_millis(25), Some(("from_open_lock", "1")));
        let mut storage = Storage::open_with_busy_timeout(&path, Duration::from_millis(1000));
        handle.join().unwrap();
        assert!(!storage.in_memory_fallback);
        assert!(!storage.erroneous);
        assert_eq!(storage.get("foo"), Some("bar"));
        assert_eq!(storage.get("from_open_lock"), Some("1"));

        // Interactive set/refresh must return promptly instead of blocking for open_busy_timeout (1000 ms).
        let blocker = Connection::open(&path).unwrap();
        blocker.execute_batch("BEGIN EXCLUSIVE").unwrap();
        let started = std::time::Instant::now();
        storage.refresh();
        storage.set("queued", "val".into());
        assert!(started.elapsed() < Duration::from_millis(200), "interactive call blocked for {:?}", started.elapsed());
        blocker.execute_batch("ROLLBACK").unwrap();
        drop(blocker);

        // Next successful write opportunistically flushes pending writes too.
        storage.set("flush_trigger", "ok".into());
        assert!(storage.pending_writes.is_empty());
        assert_eq!(read_file_items(&path).get("queued").map(String::as_str), Some("val"));
        assert_eq!(read_file_items(&path).get("flush_trigger").map(String::as_str), Some("ok"));
        drop(storage);
        assert_eq!(read_item(&backup_path(&path), "queued").as_deref(), Some("val"));
    }

    #[test]
    fn runtime_corruption_on_refresh_retires_the_connection() {
        let dir = test_dir("runtime-corrupt-refresh");
        let path = dir.join("storage.db");
        insert(&mut Storage::open(&path), &sample_items());

        let mut storage = Storage::open(&path);
        fs::write(&path, "This is now a broken DB").unwrap();
        storage.refresh();
        assert!(storage.erroneous);
        assert_eq!(storage.get("foo"), Some("bar"));

        storage.set("retired", "local".into());
        assert_eq!(storage.get("retired"), Some("local"));
        drop(storage);

        assert_eq!(fs::read(&path).unwrap(), b"This is now a broken DB");
        assert_eq!(read_file_items(&backup_path(&path)), expected_sample_map());
    }
}
