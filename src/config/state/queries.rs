use std::collections::HashSet;

use rusqlite::{OptionalExtension, params};

use crate::config::StateError;

use super::{InstalledFileRecord, StateDb, SyncedFileRecord};

fn map_synced_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<SyncedFileRecord> {
    Ok(SyncedFileRecord {
        target_path: row.get(0)?,
        repo_label: row.get(1)?,
        group_name: row.get(2)?,
        relative_path: row.get(3)?,
        file_hash: row.get(4)?,
        updated_at: row.get(5)?,
    })
}

fn map_installed_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<InstalledFileRecord> {
    Ok(InstalledFileRecord {
        target_path: row.get(0)?,
        repo_url: row.get(1)?,
        group_name: row.get(2)?,
        relative_path: row.get(3)?,
        file_hash: row.get(4)?,
        updated_at: row.get(5)?,
        backup_path: row.get(6)?,
    })
}

impl StateDb {
    pub fn upsert_synced_file(&self, record: &SyncedFileRecord) -> Result<(), StateError> {
        let guard = self.ensure_conn()?;
        let conn = guard.as_ref().unwrap();
        conn.execute(
            "INSERT INTO synced_files (target_path, repo_label, group_name, relative_path, file_hash, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6)
             ON CONFLICT(target_path) DO UPDATE SET
                 repo_label = excluded.repo_label,
                 group_name = excluded.group_name,
                 relative_path = excluded.relative_path,
                 file_hash = excluded.file_hash,
                 updated_at = excluded.updated_at;",
            params![
                record.target_path,
                record.repo_label,
                record.group_name,
                record.relative_path,
                record.file_hash,
                record.updated_at,
            ],
        )?;
        Ok(())
    }

    pub fn get_synced_file(
        &self,
        target_path: &str,
    ) -> Result<Option<SyncedFileRecord>, StateError> {
        let guard = self.open_existing_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(None);
        };
        conn.query_row(
            "SELECT target_path, repo_label, group_name, relative_path, file_hash, updated_at
             FROM synced_files WHERE target_path = ?1;",
            params![target_path],
            map_synced_row,
        )
        .optional()
        .map_err(StateError::from)
    }

    pub fn list_synced_files(
        &self,
        repo_label: Option<&str>,
    ) -> Result<Vec<SyncedFileRecord>, StateError> {
        let guard = self.open_existing_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let (sql, filter): (&str, Vec<&str>) = match repo_label {
            Some(label) => (
                "SELECT target_path, repo_label, group_name, relative_path, file_hash, updated_at
                 FROM synced_files WHERE repo_label = ?1 ORDER BY target_path ASC;",
                vec![label],
            ),
            None => (
                "SELECT target_path, repo_label, group_name, relative_path, file_hash, updated_at
                 FROM synced_files ORDER BY target_path ASC;",
                Vec::new(),
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(filter), map_synced_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn remove_synced_file(&self, target_path: &str) -> Result<bool, StateError> {
        let guard = self.open_existing_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(false);
        };
        let affected = conn.execute(
            "DELETE FROM synced_files WHERE target_path = ?1;",
            params![target_path],
        )?;
        Ok(affected > 0)
    }

    pub fn find_orphaned_synced_files(
        &self,
        repo_label: &str,
        active_target_paths: &[String],
    ) -> Result<Vec<String>, StateError> {
        let records = self.list_synced_files(Some(repo_label))?;
        let active_set: HashSet<&str> = active_target_paths.iter().map(String::as_str).collect();
        Ok(records
            .into_iter()
            .map(|r| r.target_path)
            .filter(|p| !active_set.contains(p.as_str()))
            .collect())
    }

    pub fn upsert_installed_file(&self, record: &InstalledFileRecord) -> Result<(), StateError> {
        let guard = self.ensure_conn()?;
        let conn = guard.as_ref().unwrap();
        conn.execute(
            "INSERT INTO installed_files (target_path, repo_url, group_name, relative_path, file_hash, updated_at, backup_path)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(target_path) DO UPDATE SET
                 repo_url = excluded.repo_url,
                 group_name = excluded.group_name,
                 relative_path = excluded.relative_path,
                 file_hash = excluded.file_hash,
                 updated_at = excluded.updated_at,
                 backup_path = COALESCE(installed_files.backup_path, excluded.backup_path);",
            params![
                record.target_path,
                record.repo_url,
                record.group_name,
                record.relative_path,
                record.file_hash,
                record.updated_at,
                record.backup_path,
            ],
        )?;
        Ok(())
    }

    pub fn get_installed_file(
        &self,
        target_path: &str,
    ) -> Result<Option<InstalledFileRecord>, StateError> {
        let guard = self.open_existing_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(None);
        };
        conn.query_row(
            "SELECT target_path, repo_url, group_name, relative_path, file_hash, updated_at, backup_path
             FROM installed_files WHERE target_path = ?1;",
            params![target_path],
            map_installed_row,
        )
        .optional()
        .map_err(StateError::from)
    }

    pub fn list_installed_files(
        &self,
        repo_url: Option<&str>,
    ) -> Result<Vec<InstalledFileRecord>, StateError> {
        let guard = self.open_existing_conn()?;
        let Some(conn) = guard.as_ref() else {
            return Ok(Vec::new());
        };
        let (sql, filter): (&str, Vec<&str>) = match repo_url {
            Some(url) => (
                "SELECT target_path, repo_url, group_name, relative_path, file_hash, updated_at, backup_path
                 FROM installed_files WHERE repo_url = ?1 ORDER BY target_path ASC;",
                vec![url],
            ),
            None => (
                "SELECT target_path, repo_url, group_name, relative_path, file_hash, updated_at, backup_path
                 FROM installed_files ORDER BY target_path ASC;",
                Vec::new(),
            ),
        };
        let mut stmt = conn.prepare(sql)?;
        let rows = stmt.query_map(rusqlite::params_from_iter(filter), map_installed_row)?;
        rows.collect::<Result<Vec<_>, _>>()
            .map_err(StateError::from)
    }

    pub fn remove_installed_file(
        &self,
        target_path: &str,
    ) -> Result<Option<InstalledFileRecord>, StateError> {
        let existing = self.get_installed_file(target_path)?;
        if existing.is_some()
            && let Some(conn) = self.open_existing_conn()?.as_ref()
        {
            conn.execute(
                "DELETE FROM installed_files WHERE target_path = ?1;",
                params![target_path],
            )?;
        }
        Ok(existing)
    }
}
