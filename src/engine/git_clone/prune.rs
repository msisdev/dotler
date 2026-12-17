//! Group directory pruning, alias reorganization, and manifest rewriting for `git clone`.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

use crate::config::local::WalkDir;
use crate::config::repo::{
    GroupConfig, RepoConfig, group_repo_dir, is_delegated_to_subgroup, is_symlink,
    split_group_root_and_subpath,
};
use crate::config::state::write_file_safe;
use crate::engine::EngineError;
use crate::engine::git_transport::TempDirGuard;

pub(super) fn apply_group_pruning_and_aliases(
    manifest_dir: &Path,
    repo_config: &RepoConfig,
    selected_pairs: &[(String, String)],
) -> Result<(), EngineError> {
    let reorg_guard = TempDirGuard::in_parent(manifest_dir, ".dotler-tmp-reorg-")?;
    stage_selected_group_files(
        manifest_dir,
        reorg_guard.path(),
        repo_config,
        selected_pairs,
    )?;
    replace_manifest_group_dirs(manifest_dir, reorg_guard.path(), repo_config)?;
    drop(reorg_guard);

    let updated_cfg = RepoConfig {
        vault: repo_config.vault.clone(),
        groups: build_pruned_groups(repo_config, selected_pairs),
    };
    updated_cfg.validate_inner_for_clone()?;
    let serialized = toml::to_string_pretty(&updated_cfg).map_err(|e| EngineError::GitError {
        operation: "clone".to_string(),
        message: format!("Failed to serialize pruned dotler.toml: {e}"),
    })?;
    write_file_safe(&manifest_dir.join("dotler.toml"), serialized.as_bytes())?;
    Ok(())
}

fn stage_selected_group_files(
    manifest_dir: &Path,
    reorg_dir: &Path,
    repo_config: &RepoConfig,
    selected_pairs: &[(String, String)],
) -> Result<(), EngineError> {
    for (remote_name, effective_name) in selected_pairs {
        let src_dir = group_repo_dir(manifest_dir, remote_name);
        if !src_dir.is_dir() {
            continue;
        }
        let delegated = repo_config.descendant_subpaths(remote_name);
        let dst_dir = group_repo_dir(reorg_dir, effective_name);
        for entry in WalkDir::new(&src_dir).min_depth(1).filter_entry(|e| {
            !e.path()
                .strip_prefix(&src_dir)
                .is_ok_and(|rel| is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated))
        }) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            if let Ok(rel) = entry.path().strip_prefix(&src_dir) {
                let dst_file = dst_dir.join(rel);
                if let Some(parent) = dst_file.parent() {
                    fs::create_dir_all(parent)?;
                }
                fs::rename(entry.path(), &dst_file)?;
            }
        }
    }
    Ok(())
}

fn replace_manifest_group_dirs(
    manifest_dir: &Path,
    reorg_dir: &Path,
    repo_config: &RepoConfig,
) -> Result<(), EngineError> {
    let mut top_level_group_roots = BTreeSet::new();
    for remote_group in repo_config.groups.keys() {
        let (root, _) = split_group_root_and_subpath(remote_group);
        top_level_group_roots.insert(root.to_string());
    }
    for root in top_level_group_roots {
        let dir = manifest_dir.join(&root);
        if dir.is_dir() {
            let _ = fs::remove_dir_all(&dir);
        }
    }

    if let Ok(entries) = fs::read_dir(reorg_dir) {
        for entry in entries.flatten() {
            let dst = manifest_dir.join(entry.file_name());
            if dst.is_file() || is_symlink(&dst) {
                let _ = fs::remove_file(&dst);
            } else if dst.is_dir() {
                let _ = fs::remove_dir_all(&dst);
            }
            fs::rename(entry.path(), &dst)?;
        }
    }
    Ok(())
}

fn build_pruned_groups(
    repo_config: &RepoConfig,
    selected_pairs: &[(String, String)],
) -> BTreeMap<String, GroupConfig> {
    let mut new_groups = BTreeMap::new();
    for (remote_name, effective_name) in selected_pairs {
        let Some(cfg) = repo_config.groups.get(remote_name) else {
            continue;
        };
        let (eff_root, eff_sub_opt) = split_group_root_and_subpath(effective_name);
        if eff_sub_opt.is_some() {
            let (rem_root, _) = split_group_root_and_subpath(remote_name);
            if !new_groups.contains_key(eff_root)
                && let Some(rem_root_cfg) = repo_config.groups.get(rem_root)
            {
                new_groups.insert(
                    eff_root.to_string(),
                    GroupConfig {
                        files: String::new(),
                        paths: rem_root_cfg.paths.clone(),
                    },
                );
            }
            new_groups.insert(
                effective_name.clone(),
                GroupConfig {
                    files: cfg.files.clone(),
                    paths: BTreeMap::new(),
                },
            );
        } else {
            new_groups.insert(
                effective_name.clone(),
                GroupConfig {
                    files: cfg.files.clone(),
                    paths: repo_config.effective_group_paths(remote_name),
                },
            );
        }
    }
    new_groups
}
