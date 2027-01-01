use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use rusqlite::Connection;

use crate::config::StateError;

mod queries;

pub const STATE_DB_PATH: &str = "~/.config/dotler/state.db";
pub const STATE_DB_SCHEMA_VERSION: u32 = 1;
pub use crate::config::lock::{
    ATOMIC_REPLACE_RETRIES, DOTLER_LOCK_PATH, DOTLER_LOCK_POLL_INTERVAL_MS, DOTLER_LOCK_TIMEOUT_MS,
    DotlerLock, DotlerLockGuard, TMP_FILE_PREFIX, get_lock, write_file_safe,
};
pub const BACKUPS_DIR_PATH: &str = "~/.config/dotler/backups";
pub const SQLITE_JOURNAL_MODE: &str = "WAL";
pub const SQLITE_SYNCHRONOUS: &str = "NORMAL";
pub const SQLITE_BUSY_TIMEOUT_MS: u64 = 5000;

const SCHEMA_V1_DDL: &str = "CREATE TABLE IF NOT EXISTS synced_files (
        target_path   TEXT PRIMARY KEY NOT NULL,
        repo_label    TEXT NOT NULL,
        group_name    TEXT NOT NULL,
        relative_path TEXT NOT NULL,
        file_hash     TEXT NOT NULL,
        updated_at    INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_synced_files_group ON synced_files (repo_label, group_name);

    CREATE TABLE IF NOT EXISTS installed_files (
        target_path   TEXT PRIMARY KEY NOT NULL,
        repo_url      TEXT NOT NULL,
        group_name    TEXT NOT NULL,
        relative_path TEXT NOT NULL,
        file_hash     TEXT NOT NULL,
        updated_at    INTEGER NOT NULL,
        backup_path   TEXT NULL
    );
    CREATE INDEX IF NOT EXISTS idx_installed_files_group ON installed_files (repo_url, group_name);";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncedFileRecord {
    pub target_path: String,
    pub repo_label: String,
    pub group_name: String,
    pub relative_path: String,
    pub file_hash: String,
    pub updated_at: i64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledFileRecord {
    pub target_path: String,
    pub repo_url: String,
    pub group_name: String,
    pub relative_path: String,
    pub file_hash: String,
    pub updated_at: i64,
    pub backup_path: Option<String>,
}

pub struct StateDb {
    conn: Mutex<Option<Connection>>,
    db_path: PathBuf,
}

impl StateDb {
    pub fn open(path: &Path) -> Result<Self, StateError> {
        if path.is_dir() {
            return Err(StateError::Io(std::io::Error::new(
                std::io::ErrorKind::IsADirectory,
                "state.db path is a directory",
            )));
        }

        let conn = if path.exists() {
            Some(Self::init_conn(path)?)
        } else {
            None
        };

        Ok(Self {
            conn: Mutex::new(conn),
            db_path: path.to_path_buf(),
        })
    }

    fn init_conn(path: &Path) -> Result<Connection, StateError> {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }

        #[cfg(unix)]
        if !path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            let _ = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path);
        }

        let conn = Connection::open(path)?;

        conn.execute_batch(&format!(
            "PRAGMA busy_timeout = {SQLITE_BUSY_TIMEOUT_MS};\n\
             PRAGMA journal_mode = {SQLITE_JOURNAL_MODE};\n\
             PRAGMA synchronous = {SQLITE_SYNCHRONOUS};"
        ))?;

        let current_version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
        if current_version > STATE_DB_SCHEMA_VERSION {
            return Err(StateError::UnsupportedSchemaVersion {
                found: current_version,
                max_supported: STATE_DB_SCHEMA_VERSION,
            });
        }

        if current_version == 0 {
            conn.execute_batch(&format!(
                "BEGIN IMMEDIATE;\n\
                 {SCHEMA_V1_DDL}\n\
                 PRAGMA user_version = {STATE_DB_SCHEMA_VERSION};\n\
                 COMMIT;"
            ))?;
        } else {
            conn.execute_batch(SCHEMA_V1_DDL)?;
        }

        #[cfg(unix)]
        tighten_sqlite_permissions(path);

        Ok(conn)
    }

    pub(super) fn ensure_conn(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<Connection>>, StateError> {
        let mut guard = self.conn.lock().unwrap();
        if guard.is_none() {
            *guard = Some(Self::init_conn(&self.db_path)?);
        }
        Ok(guard)
    }

    pub(super) fn open_existing_conn(
        &self,
    ) -> Result<std::sync::MutexGuard<'_, Option<Connection>>, StateError> {
        let mut guard = self.conn.lock().unwrap();
        if guard.is_none() && self.db_path.is_file() {
            *guard = Some(Self::init_conn(&self.db_path)?);
        }
        Ok(guard)
    }

    pub fn path(&self) -> &Path {
        &self.db_path
    }

    pub fn schema_version(&self) -> Result<u32, StateError> {
        let guard = self.open_existing_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(STATE_DB_SCHEMA_VERSION);
        };
        let version: u32 = conn.query_row("PRAGMA user_version;", [], |row| row.get(0))?;
        Ok(version)
    }
}

#[cfg(unix)]
fn tighten_sqlite_permissions(db_path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    let mode = fs::Permissions::from_mode(0o600);
    let _ = fs::set_permissions(db_path, mode.clone());
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let _ = fs::set_permissions(&sidecar_path, mode.clone());
        }
    }
}

/// Creates a lazy [`crate::config::Resource`] for `~/.config/dotler/state.db` (or a custom path).
pub fn get_state_db(db_path: PathBuf) -> crate::config::Resource<StateDb, StateError> {
    crate::config::Resource::new(move || StateDb::open(&db_path), |_| Ok(()))
}

#[cfg(test)]
mod tests;
