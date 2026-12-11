//! Local dotfile collection (`import`) and synchronization engine facade.

mod import;
#[cfg(test)]
mod tests;

use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::local::expand_tilde;
use crate::config::repo::{OsInfo, RepoConfig, is_cwd_group_path, is_home_group_path};
pub use crate::config::state::{ATOMIC_REPLACE_RETRIES, TMP_FILE_PREFIX, write_file_safe};
use crate::config::state::{DotlerLockGuard, StateDb, SyncedFileRecord};
use crate::crypto::vault::VaultKey;
use crate::engine::EngineError;
pub use crate::engine::check::{FileActionPlan, FileSyncStatus, plan};
pub use crate::engine::export::{export_files, run_export};
pub use crate::engine::tidy::{TidyOrphanPolicy, TidyReport, tidy, tidy_groups};
pub use import::{import_files, run_import};

fn is_zero(n: &usize) -> bool {
    *n == 0
}

/// Summary report returned by `import` and `export` operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct SyncReport {
    pub processed: usize,
    pub skipped: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub skipped_encrypted: usize,
    pub conflicts: Vec<PathBuf>,
}

/// Execution context for synchronizing a single repository.
pub struct SyncEngine<'a> {
    pub repo_label: String,
    pub repo_dir: PathBuf,
    pub repo_config: &'a RepoConfig,
    pub state_db: &'a StateDb,
    pub devices: Vec<String>,
    pub os_info: OsInfo,
    pub vault_key: Option<&'a VaultKey>,
    pub home_dir: Option<PathBuf>,
    pub cwd: Option<PathBuf>,
    pub skip_encrypted: bool,
}

impl<'a> SyncEngine<'a> {
    pub fn new(
        repo_label: impl Into<String>,
        repo_dir: impl Into<PathBuf>,
        repo_config: &'a RepoConfig,
        state_db: &'a StateDb,
        devices: Vec<String>,
        os_info: OsInfo,
        vault_key: Option<&'a VaultKey>,
    ) -> Self {
        Self {
            repo_label: repo_label.into(),
            repo_dir: repo_dir.into(),
            repo_config,
            state_db,
            devices,
            os_info,
            vault_key,
            home_dir: None,
            cwd: None,
            skip_encrypted: false,
        }
    }

    pub fn with_home_dir(mut self, home: impl Into<PathBuf>) -> Self {
        self.home_dir = Some(home.into());
        self
    }

    pub fn with_cwd(mut self, cwd: impl Into<PathBuf>) -> Self {
        self.cwd = Some(cwd.into());
        self
    }

    pub fn with_skip_encrypted(mut self, skip: bool) -> Self {
        self.skip_encrypted = skip;
        self
    }

    pub(crate) fn effective_home_dir(&self) -> PathBuf {
        if let Some(ref home) = self.home_dir {
            home.clone()
        } else {
            expand_tilde("~")
        }
    }

    pub(crate) fn effective_cwd(&self) -> Result<PathBuf, EngineError> {
        match &self.cwd {
            Some(cwd) => Ok(cwd.clone()),
            None => Ok(std::env::current_dir()?),
        }
    }

    pub(crate) fn expand_target_base_checked(
        &self,
        base_str: &str,
    ) -> Result<(PathBuf, PathBuf), EngineError> {
        if is_home_group_path(base_str) {
            let home = self.effective_home_dir();
            let rel = base_str.strip_prefix("~/").unwrap_or("").trim_matches('/');
            let target = if rel.is_empty() {
                home.clone()
            } else {
                home.join(rel)
            };
            return Ok((target, home));
        }

        if is_cwd_group_path(base_str) {
            let cwd = self.effective_cwd()?;
            let mut rel = base_str
                .strip_prefix('.')
                .unwrap_or(base_str)
                .trim_start_matches('/');
            while let Some(next) = rel.strip_prefix("./") {
                rel = next.trim_start_matches('/');
            }
            let rel = rel.trim_end_matches('/');
            let target = if rel.is_empty() || rel == "." {
                cwd.clone()
            } else {
                cwd.join(rel)
            };
            return Ok((target, cwd));
        }

        Ok((PathBuf::from(base_str), self.effective_home_dir()))
    }

    pub(crate) fn expand_target_base(&self, base_str: &str) -> PathBuf {
        self.expand_target_base_checked(base_str)
            .map(|(target, _)| target)
            .unwrap_or_else(|_| PathBuf::from(base_str))
    }

    pub(crate) fn boundary_for_group(&self, group_name: &str) -> Result<PathBuf, EngineError> {
        if let Some(base_str) =
            self.repo_config
                .resolve_target_path(group_name, &self.devices, &self.os_info)
        {
            let (_, boundary) = self.expand_target_base_checked(&base_str)?;
            return Ok(boundary);
        }
        Ok(self.effective_home_dir())
    }

    pub(crate) fn group_base_for(&self, group_name: &str) -> PathBuf {
        self.repo_config
            .resolve_target_path(group_name, &self.devices, &self.os_info)
            .map(|s| self.expand_target_base(&s))
            .unwrap_or_else(|| self.effective_home_dir())
    }

    pub(crate) fn record_synced_file(
        &self,
        plan: &FileActionPlan,
        file_hash: String,
    ) -> Result<(), EngineError> {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        self.state_db.upsert_synced_file(&SyncedFileRecord {
            target_path: plan.target_os_path.to_string_lossy().to_string(),
            repo_label: self.repo_label.clone(),
            group_name: plan.group_name.clone(),
            relative_path: plan.relative_path.clone(),
            file_hash,
            updated_at: now,
        })?;
        Ok(())
    }

    /// 3-Way Hash Reconciliation (`plan`).
    pub fn plan(
        &self,
        group_filter: Option<&str>,
        lock: &DotlerLockGuard,
    ) -> Result<Vec<FileActionPlan>, EngineError> {
        crate::engine::check::plan(self, group_filter, lock)
    }

    /// Integrated Tidy (`tidy`) for an optional single group filter.
    pub fn tidy(
        &self,
        group_filter: Option<&str>,
        lock: &DotlerLockGuard,
        policy: TidyOrphanPolicy,
        dry_run: bool,
    ) -> Result<TidyReport, EngineError> {
        crate::engine::tidy::tidy(self, group_filter, lock, policy, dry_run)
    }

    /// Integrated Tidy (`tidy`) supporting zero, one, or multiple group filters.
    pub fn tidy_groups(
        &self,
        group_filters: &[String],
        lock: &DotlerLockGuard,
        policy: TidyOrphanPolicy,
        dry_run: bool,
    ) -> Result<TidyReport, EngineError> {
        crate::engine::tidy::tidy_groups(self, group_filters, lock, policy, dry_run)
    }
}

pub(crate) fn collect_group_plans(
    engine: &SyncEngine,
    groups: &[String],
    lock: &DotlerLockGuard,
) -> Result<Vec<FileActionPlan>, EngineError> {
    if groups.is_empty() {
        return plan(engine, None, lock);
    }
    for g in groups {
        if !engine
            .repo_config
            .groups
            .keys()
            .any(|k| crate::config::repo::group_matches_filter(k, g))
        {
            return Err(EngineError::GroupNotFound {
                group: g.clone(),
                available: engine.repo_config.groups.keys().cloned().collect(),
            });
        }
    }
    let all = plan(engine, None, lock)?;
    Ok(all
        .into_iter()
        .filter(|p| {
            groups
                .iter()
                .any(|f| crate::config::repo::group_matches_filter(&p.group_name, f))
        })
        .collect())
}
