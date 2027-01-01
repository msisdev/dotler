//! Staging clone execution, promotion, and local repository registration for `git clone`.

use std::fs;
use std::path::Path;

use crate::config::local::{LocalConfig, format_home_repo_path, resolve_home_for_config_path};
use crate::config::repo::{RepoConfig, validate_path_security};
use crate::config::state::DotlerLockGuard;
use crate::engine::EngineError;
use crate::engine::git_transport::{GitRunner, TempDirGuard};
use crate::engine::observer::CommandObserver;
use crate::engine::remote::discover_manifests_in_tree;

use super::prune::apply_group_pruning_and_aliases;
use super::rekey::{rekey_cloned_manifest_for_local_vault, rekey_cloned_vault_files};
use super::select::{CloneFileItem, build_clone_preview, resolve_selected_pairs};
use super::{CloneReport, CloneRequest, LocalVaultRekeyTarget, STAGING_CLONE_PREFIX};

pub(super) fn clone_repo_inner(
    req: &CloneRequest<'_>,
    local_vault_target: Option<LocalVaultRekeyTarget<'_>>,
    _lock: &DotlerLockGuard,
    observer: &mut dyn CommandObserver,
) -> Result<CloneReport, EngineError> {
    let validated_repo_entry = validate_clone_destination(req.target_dir, req.local_config_path)?;

    let parent = req.target_dir.parent().unwrap_or(Path::new("."));
    let mut staging_guard = TempDirGuard::in_parent(parent, STAGING_CLONE_PREFIX)?;
    let staging_dir = staging_guard.path().to_path_buf();

    GitRunner::clone_shallow(&req.url.clone_url, req.branch, &staging_dir)?;
    let discovered =
        discover_manifests_in_tree(&staging_dir, req.url.subpath.as_deref(), &req.url.raw)?;
    let primary = &discovered[0];
    let repo_config = &primary.config;
    let manifest_dir = &primary.manifest_dir;

    let selected_pairs = resolve_selected_pairs(repo_config, req.selectors)?;
    let selected_groups: Vec<String> = selected_pairs
        .iter()
        .filter(|(rem, _)| !repo_config.is_anchor_only_group(rem))
        .map(|(_, eff)| eff.clone())
        .collect();

    for (remote_name, _) in &selected_pairs {
        for path in repo_config.effective_group_paths(remote_name).values() {
            validate_path_security(path)?;
        }
    }

    let (preview_entries, clone_files) = build_clone_preview(
        req.url,
        manifest_dir,
        repo_config,
        req.target_dir,
        &selected_pairs,
        &selected_groups,
    )?;

    let approved = observer.confirm_plan(&preview_entries, req.dry_run)?;
    if req.dry_run || !approved {
        let cloned_groups = if req.dry_run {
            selected_groups
        } else {
            Vec::new()
        };
        return Ok(CloneReport {
            repo_url: req.url.raw.clone(),
            destination: req.target_dir.to_path_buf(),
            cloned_groups,
        });
    }

    if !req.selectors.is_empty() {
        apply_group_pruning_and_aliases(manifest_dir, repo_config, &selected_pairs)?;
    }

    apply_clone_rekeying(req, manifest_dir, repo_config, local_vault_target)?;
    promote_staged_clone(
        &staging_dir,
        manifest_dir,
        req.target_dir,
        &mut staging_guard,
    )?;
    emit_clone_progress(&clone_files, observer);

    if let Some((cfg_path, repo_entry)) = req.local_config_path.zip(validated_repo_entry.as_deref())
    {
        register_cloned_repo(cfg_path, req.target_dir, repo_entry)?;
    }

    Ok(CloneReport {
        repo_url: req.url.raw.clone(),
        destination: req.target_dir.to_path_buf(),
        cloned_groups: selected_groups,
    })
}

fn validate_clone_destination(
    target_dir: &Path,
    local_config_path: Option<&Path>,
) -> Result<Option<String>, EngineError> {
    if target_dir.exists() && target_dir.read_dir()?.next().is_some() {
        return Err(EngineError::GitError {
            operation: "clone".to_string(),
            message: format!(
                "Destination directory '{}' already exists and is not empty",
                target_dir.display()
            ),
        });
    }
    if let Some(cfg_path) = local_config_path {
        let home = resolve_home_for_config_path(cfg_path);
        return Ok(Some(format_home_repo_path(target_dir, &home)?));
    }
    Ok(None)
}

fn apply_clone_rekeying(
    req: &CloneRequest<'_>,
    manifest_dir: &Path,
    repo_config: &RepoConfig,
    local_vault_target: Option<LocalVaultRekeyTarget<'_>>,
) -> Result<(), EngineError> {
    if let (Some(r_key), Some(l_key)) = (req.remote_vault_key, req.local_vault_key)
        && r_key.vault_id() != l_key.vault_id()
    {
        rekey_cloned_vault_files(manifest_dir, r_key, l_key)?;
    } else if let Some(local_target) = local_vault_target {
        rekey_cloned_manifest_for_local_vault(manifest_dir, repo_config, local_target)?;
    }
    Ok(())
}

fn promote_staged_clone(
    staging_dir: &Path,
    manifest_dir: &Path,
    target_dir: &Path,
    staging_guard: &mut TempDirGuard,
) -> Result<(), EngineError> {
    if manifest_dir == staging_dir {
        remove_staging_git_dir(&staging_dir.join(".git"))?;
        if target_dir.exists() {
            fs::remove_dir(target_dir)?;
        }
        fs::rename(staging_dir, target_dir)?;
        staging_guard.defuse();
    } else {
        if target_dir.exists() {
            fs::remove_dir(target_dir)?;
        }
        fs::rename(manifest_dir, target_dir)?;
    }
    Ok(())
}

fn remove_staging_git_dir(git_dir: &Path) -> std::io::Result<()> {
    if git_dir.is_dir() {
        #[cfg(not(windows))]
        fs::remove_dir_all(git_dir)?;
        #[cfg(windows)]
        if let Err(err) = fs::remove_dir_all(git_dir) {
            for entry in crate::config::local::WalkDir::new(git_dir)
                .into_iter()
                .flatten()
            {
                if let Ok(meta) = fs::symlink_metadata(entry.path()) {
                    let mut perms = meta.permissions();
                    if perms.readonly() {
                        // Windows-only: clear the NTFS read-only attribute on packed `.git/` objects before deletion.
                        #[allow(clippy::permissions_set_readonly_false)]
                        perms.set_readonly(false);
                        let _ = fs::set_permissions(entry.path(), perms);
                    }
                }
            }
            fs::remove_dir_all(git_dir).map_err(|_| err)?;
        }
    } else if git_dir.exists() {
        fs::remove_file(git_dir)?;
    }
    Ok(())
}

fn emit_clone_progress(clone_files: &[CloneFileItem], observer: &mut dyn CommandObserver) {
    for (g_name, g_base, rel, size) in clone_files {
        observer.on_file_progress(g_name, g_base, rel, Some(*size));
    }
    if !clone_files.is_empty() {
        observer.finish_progress();
    }
}

fn register_cloned_repo(
    cfg_path: &Path,
    target_dir: &Path,
    repo_path_entry: &str,
) -> Result<(), EngineError> {
    let mut local_config = if cfg_path.is_file() {
        LocalConfig::load(cfg_path)?
    } else {
        LocalConfig::default()
    };
    let label = target_dir
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    if local_config.default_repo.is_none() {
        local_config.default_repo = Some(label.clone());
    }
    if local_config.default_devices.is_empty() {
        local_config.default_devices.push("default".to_string());
    }
    local_config
        .repos
        .insert(label, repo_path_entry.to_string());
    local_config.save_atomic(cfg_path)?;
    Ok(())
}
