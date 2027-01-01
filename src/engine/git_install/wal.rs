//! Write-Ahead Log execution and per-file backup snapshot creation for `git install`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::expand_tilde;
use crate::config::repo::group_repo_rel_path;
use crate::config::state::{BACKUPS_DIR_PATH, InstalledFileRecord, StateDb, write_file_safe};
use crate::engine::EngineError;
use crate::engine::observer::CommandObserver;
use crate::engine::remote::RemoteRepoUrl;

use super::{BACKUPS_DIR_NAME, InstallReport, PlannedInstallFile};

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

pub(super) fn resolve_backups_root(state: &StateDb) -> PathBuf {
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
