//! Atomic rollback and backup restoration for `git uninstall`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::resolve_home_for_config_path;
use crate::config::path_security::{
    remove_file_ignore_not_found, strip_relative_suffix_to_base, validate_target_under_home_or_base,
};
use crate::config::repo::{group_matches_filter, is_symlink, prune_empty_parent_dirs};
use crate::config::state::{DotlerLockGuard, InstalledFileRecord, StateDb, write_file_safe};
use crate::engine::EngineError;
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};

use super::UninstallReport;
use super::wal::resolve_backups_root;

/// Uninstalls tracked `git install` deployments using [`NoopObserver`].
pub fn uninstall_remote(
    groups: &[String],
    state: &StateDb,
    lock: &DotlerLockGuard,
    dry_run: bool,
) -> Result<UninstallReport, EngineError> {
    let mut noop = NoopObserver;
    uninstall_remote_with_observer(groups, state, lock, dry_run, &mut noop)
}

/// Restores backups and removes `installed_files` records with an interactive [`CommandObserver`].
pub fn uninstall_remote_with_observer(
    groups: &[String],
    state: &StateDb,
    _lock: &DotlerLockGuard,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<UninstallReport, EngineError> {
    let filtered_records = filter_installed_records(state.list_installed_files(None)?, groups);
    let preview_entries = build_uninstall_preview(&filtered_records);

    let approved = observer.confirm_plan(&preview_entries, dry_run)?;
    if !dry_run && !approved {
        return Ok(UninstallReport {
            removed_files: Vec::new(),
            restored_backups: Vec::new(),
        });
    }

    let mut removed_files = Vec::new();
    let mut restored_backups = Vec::new();
    let total = filtered_records.len();
    let backups_root = resolve_backups_root(state);
    let home = resolve_home_for_config_path(state.path());

    for record in filtered_records {
        let group_base = resolve_installed_group_base(
            Path::new(&record.target_path),
            &record.relative_path,
            &home,
        );
        rollback_installed_record(
            &record,
            &group_base,
            &home,
            &backups_root,
            state,
            dry_run,
            &mut removed_files,
            &mut restored_backups,
        )?;
        if !dry_run {
            observer.on_file_progress(&record.group_name, &group_base, &record.relative_path, None);
        }
    }

    if !dry_run && total > 0 {
        observer.finish_progress();
    }

    Ok(UninstallReport {
        removed_files,
        restored_backups,
    })
}

fn filter_installed_records(
    all_records: Vec<InstalledFileRecord>,
    groups: &[String],
) -> Vec<InstalledFileRecord> {
    if groups.is_empty() {
        return all_records;
    }
    all_records
        .into_iter()
        .filter(|r| {
            groups
                .iter()
                .any(|g| group_matches_filter(&r.group_name, g))
        })
        .collect()
}

fn build_uninstall_preview(records: &[InstalledFileRecord]) -> Vec<PlanPreviewEntry> {
    records
        .iter()
        .map(|record| {
            let target = PathBuf::from(&record.target_path);
            let has_backup = record.backup_path.is_some();
            let (os_action, repo_path) = if has_backup {
                (
                    PlanActionKind::Overwrite,
                    PathBuf::from(record.backup_path.as_deref().unwrap_or("")),
                )
            } else {
                (
                    PlanActionKind::Delete,
                    PathBuf::from(format!(
                        "{}/{}/{}",
                        record.repo_url, record.group_name, record.relative_path
                    )),
                )
            };
            PlanPreviewEntry {
                group_name: record.group_name.clone(),
                os_path: target,
                os_action,
                repo_path,
                repo_action: PlanActionKind::Okay,
                direction: PlanDirection::PlainToOs,
            }
        })
        .collect()
}

#[allow(clippy::too_many_arguments)]
fn rollback_installed_record(
    record: &InstalledFileRecord,
    group_base: &Path,
    home: &Path,
    backups_root: &Path,
    state: &StateDb,
    dry_run: bool,
    removed_files: &mut Vec<PathBuf>,
    restored_backups: &mut Vec<PathBuf>,
) -> Result<(), EngineError> {
    let target = PathBuf::from(&record.target_path);
    validate_target_under_home_or_base(
        &target,
        group_base,
        home,
        "target group base directory cannot be a symbolic link",
    )?;

    let bp = record.backup_path.as_deref().map(PathBuf::from);
    if let Some(ref backup_path) = bp {
        if !backup_path.is_file() {
            return Err(EngineError::Io(std::io::Error::new(
                std::io::ErrorKind::NotFound,
                format!(
                    "Recorded backup file '{}' for '{}' is missing; preserving OS target file and state record instead of deleting it",
                    backup_path.display(),
                    target.display()
                ),
            )));
        }
        if !dry_run {
            let backup_bytes = fs::read(backup_path)?;
            write_file_safe(&target, &backup_bytes)?;
            state.remove_installed_file(&record.target_path)?;
            remove_file_ignore_not_found(backup_path)?;
            prune_empty_parent_dirs(backup_path, backups_root);
        }
        restored_backups.push(target);
    } else {
        if !dry_run {
            if target.is_file() || is_symlink(&target) {
                remove_file_ignore_not_found(&target)?;
            }
            prune_empty_parent_dirs(&target, group_base);
            state.remove_installed_file(&record.target_path)?;
        }
        removed_files.push(target);
    }
    Ok(())
}

fn resolve_installed_group_base(target: &Path, relative_path: &str, home: &Path) -> PathBuf {
    strip_relative_suffix_to_base(target, relative_path).unwrap_or_else(|| home.to_path_buf())
}
