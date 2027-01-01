//! Write-Ahead Log execution, backup snapshot creation, and rollback (`git uninstall`).

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::{expand_tilde, resolve_home_for_config_path};
use crate::config::path_security::{normalize_lexical_path, validate_os_target_path_with_home};
use crate::config::repo::{
    group_matches_filter, group_repo_rel_path, is_symlink, prune_empty_parent_dirs,
};
use crate::config::state::{
    BACKUPS_DIR_PATH, DotlerLockGuard, InstalledFileRecord, StateDb, write_file_safe,
};
use crate::engine::EngineError;
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};
use crate::engine::remote::RemoteRepoUrl;

use super::{BACKUPS_DIR_NAME, InstallReport, PlannedInstallFile, UninstallReport};

pub(super) fn execute_install_wal(
    planned: Vec<PlannedInstallFile>,
    url: &RemoteRepoUrl,
    state: &StateDb,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let mut installed_files = Vec::new();
    let mut backed_up_files = Vec::new();
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64;
    let total = planned.len();

    for item in planned {
        let target_str = item.target_file_path.to_string_lossy().to_string();

        let existing = state.get_installed_file(&target_str)?;
        let backup_path = if let Some(ref ext) = existing {
            ext.backup_path.clone()
        } else if item.target_file_path.is_file() {
            let bp = create_backup_file(
                &item.target_file_path,
                &item.group_name,
                &item.clean_rel,
                timestamp,
                state,
            )?;
            backed_up_files.push(PathBuf::from(&bp));
            Some(bp)
        } else {
            None
        };

        let file_content = item.file_content;
        let hash = blake3::hash(&file_content).to_hex().to_string();
        state.upsert_installed_file(&InstalledFileRecord {
            target_path: target_str,
            repo_url: url.clone_url.clone(),
            group_name: item.group_name.clone(),
            relative_path: item.clean_rel.clone(),
            file_hash: hash,
            updated_at: timestamp,
            backup_path,
        })?;

        write_file_safe(&item.target_file_path, &file_content)?;
        installed_files.push(item.target_file_path);

        observer.on_file_progress(
            &item.group_name,
            &item.target_base,
            &item.clean_rel,
            Some(file_content.len() as u64),
        );
    }

    if total > 0 {
        observer.finish_progress();
    }

    Ok(InstallReport {
        installed_files,
        backed_up_files,
    })
}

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
    validate_uninstall_target_boundary(&target, group_base, home)?;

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

fn validate_uninstall_target_boundary(
    target: &Path,
    group_base: &Path,
    home: &Path,
) -> Result<(), EngineError> {
    let norm_home = normalize_lexical_path(home);
    let canon_home = fs::canonicalize(home).unwrap_or_else(|_| norm_home.clone());
    let norm_base = normalize_lexical_path(group_base);
    let under_home = norm_base.starts_with(&norm_home) || norm_base.starts_with(&canon_home);

    if under_home {
        validate_os_target_path_with_home(target, home, home)?;
    } else {
        if is_symlink(group_base) {
            return Err(EngineError::HardBlockedPath {
                path: group_base.to_path_buf(),
                reason: "target group base directory cannot be a symbolic link".to_string(),
            });
        }
        if group_base.exists() {
            validate_os_target_path_with_home(target, group_base, home)?;
        }
    }
    Ok(())
}

fn remove_file_ignore_not_found(path: &Path) -> Result<(), std::io::Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn resolve_backups_root(state: &StateDb) -> PathBuf {
    if let Some(dotler_dir) = state.path().parent() {
        dotler_dir.join(BACKUPS_DIR_NAME)
    } else {
        expand_tilde(BACKUPS_DIR_PATH)
    }
}

fn create_backup_file(
    source: &Path,
    group_name: &str,
    rel: &str,
    timestamp: i64,
    state: &StateDb,
) -> Result<String, EngineError> {
    let group_rel = group_repo_rel_path(group_name);
    let backup_root = resolve_backups_root(state)
        .join(timestamp.to_string())
        .join(&group_rel);
    let dest = backup_root.join(rel);
    let source_bytes = fs::read(source)?;
    write_file_safe(&dest, &source_bytes)?;
    Ok(dest.to_string_lossy().to_string())
}

fn resolve_installed_group_base(target: &Path, relative_path: &str, home: &Path) -> PathBuf {
    let rel_comps: Vec<_> = Path::new(relative_path)
        .components()
        .filter(|c| matches!(c, std::path::Component::Normal(_)))
        .collect();
    if !rel_comps.is_empty() {
        let mut base = target.to_path_buf();
        let mut matched = true;
        for comp in rel_comps.into_iter().rev() {
            if base.file_name() == Some(comp.as_os_str()) {
                base.pop();
            } else {
                matched = false;
                break;
            }
        }
        if matched && !base.as_os_str().is_empty() && base.parent().is_some() {
            return base;
        }
    }
    home.to_path_buf()
}
