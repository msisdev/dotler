//! Group selection, preview construction, aliasing, and vault re-keying helpers for `git clone`.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{RepoConfig, is_symlink, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::core::vault_loader::{is_encrypted_repo_extension, unlock_vault_if_needed};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, is_content_enc_name, is_full_enc_name,
};
use crate::engine::EngineError;
use crate::engine::git_transport::TempDirGuard;
use crate::engine::observer::{PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::remote::RemoteRepoUrl;

use super::{GroupSelector, LocalVaultRekeyTarget};

pub(super) type CloneFileItem = (String, PathBuf, String, u64);

fn validate_local_alias(alias: &str) -> Result<(), EngineError> {
    let trimmed = alias.trim();
    if trimmed.is_empty()
        || trimmed == "."
        || trimmed == ".."
        || trimmed.eq_ignore_ascii_case(".git")
        || trimmed.contains('/')
        || trimmed.contains('\\')
        || trimmed.contains("..")
        || trimmed.contains('\0')
        || Path::new(trimmed).is_absolute()
    {
        return Err(EngineError::HardBlockedPath {
            path: PathBuf::from(alias),
            reason: "invalid local_alias: must be a non-empty relative group name without path separators, '..', or '.git'"
                .to_string(),
        });
    }
    if trimmed
        .split('.')
        .any(|seg| seg.is_empty() || seg.eq_ignore_ascii_case("git") && trimmed.starts_with('.'))
    {
        return Err(EngineError::HardBlockedPath {
            path: PathBuf::from(alias),
            reason: "invalid local_alias: group segments cannot be empty or start/end with '.'"
                .to_string(),
        });
    }
    Ok(())
}

pub(super) fn resolve_selected_pairs(
    repo_config: &RepoConfig,
    selectors: &[GroupSelector],
) -> Result<Vec<(String, String)>, EngineError> {
    if selectors.is_empty() {
        return Ok(repo_config
            .groups
            .keys()
            .map(|k| (k.clone(), k.clone()))
            .collect());
    }
    let mut pairs = Vec::new();
    let mut seen_remote = std::collections::BTreeSet::new();
    let mut seen_effective = std::collections::BTreeSet::new();
    for sel in selectors {
        if let Some(ref alias) = sel.local_alias {
            validate_local_alias(alias)?;
        }
        let matched: Vec<&String> = repo_config
            .groups
            .keys()
            .filter(|k| crate::config::repo::group_matches_filter(k, &sel.remote_group))
            .collect();
        if matched.is_empty() {
            return Err(EngineError::GroupNotFound {
                group: sel.remote_group.clone(),
                available: repo_config.groups.keys().cloned().collect(),
            });
        }
        for remote_key in matched {
            if !seen_remote.insert(remote_key.clone()) {
                continue;
            }
            let suffix = remote_key.strip_prefix(&sel.remote_group).unwrap_or("");
            let effective = match &sel.local_alias {
                Some(alias) => format!("{alias}{suffix}"),
                None => remote_key.clone(),
            };
            if !seen_effective.insert(effective.clone()) {
                return Err(EngineError::Config(
                    crate::config::ConfigError::InvalidGroupHierarchy {
                        group: effective,
                        reason: "duplicate effective target group name in git clone selectors"
                            .to_string(),
                    },
                ));
            }
            pairs.push((remote_key.clone(), effective));
        }
    }
    Ok(pairs)
}

pub(super) fn build_clone_preview(
    url: &RemoteRepoUrl,
    manifest_dir: &Path,
    repo_config: &RepoConfig,
    target_dir: &Path,
    selected_pairs: &[(String, String)],
    selected_groups: &[String],
) -> Result<(Vec<PlanPreviewEntry>, Vec<CloneFileItem>), EngineError> {
    let mut preview_entries = Vec::new();
    let mut clone_files = Vec::new();

    for (remote_name, effective_name) in selected_pairs {
        let g_dir = crate::config::repo::group_repo_dir(manifest_dir, remote_name);
        if !g_dir.is_dir() {
            continue;
        }
        let delegated = repo_config.descendant_subpaths(remote_name);
        let eff_target_dir = crate::config::repo::group_repo_dir(target_dir, effective_name);
        for entry in WalkDir::new(&g_dir).min_depth(1).filter_entry(|e| {
            !e.path().strip_prefix(&g_dir).is_ok_and(|rel| {
                crate::config::repo::is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated)
            })
        }) {
            let entry = entry?;
            if !entry.file_type().is_file() {
                continue;
            }
            let rel = entry
                .path()
                .strip_prefix(&g_dir)
                .unwrap_or(entry.path())
                .to_string_lossy()
                .to_string();
            let is_enc = is_encrypted_repo_extension(entry.path());
            let size = fs::metadata(entry.path()).map(|m| m.len()).unwrap_or(0);
            let remote_rel_dir = crate::config::repo::group_repo_rel_path(remote_name);
            preview_entries.push(PlanPreviewEntry {
                group_name: effective_name.clone(),
                os_path: PathBuf::from(format!(
                    "{}/{}/{}",
                    url.raw,
                    remote_rel_dir.to_string_lossy(),
                    rel
                )),
                os_action: PlanActionKind::Okay,
                repo_path: eff_target_dir.join(&rel),
                repo_action: PlanActionKind::Create,
                direction: if is_enc {
                    PlanDirection::EncryptToRepo
                } else {
                    PlanDirection::PlainToRepo
                },
            });
            clone_files.push((effective_name.clone(), eff_target_dir.clone(), rel, size));
        }
    }

    if preview_entries.is_empty() {
        let fallback_group = selected_groups
            .first()
            .cloned()
            .unwrap_or_else(|| "repo".to_string());
        preview_entries.push(PlanPreviewEntry {
            group_name: fallback_group.clone(),
            os_path: PathBuf::from(format!("{}/dotler.toml", url.raw)),
            os_action: PlanActionKind::Okay,
            repo_path: target_dir.join("dotler.toml"),
            repo_action: PlanActionKind::Create,
            direction: PlanDirection::PlainToRepo,
        });
        clone_files.push((
            fallback_group,
            target_dir.to_path_buf(),
            "dotler.toml".to_string(),
            0,
        ));
    }

    Ok((preview_entries, clone_files))
}

pub(super) fn apply_group_pruning_and_aliases(
    manifest_dir: &Path,
    repo_config: &RepoConfig,
    selected_pairs: &[(String, String)],
) -> Result<(), EngineError> {
    let reorg_guard = TempDirGuard::in_parent(manifest_dir, ".dotler-tmp-reorg-")?;
    let reorg_dir = reorg_guard.path();

    for (remote_name, effective_name) in selected_pairs {
        let src_dir = crate::config::repo::group_repo_dir(manifest_dir, remote_name);
        if !src_dir.is_dir() {
            continue;
        }
        let delegated = repo_config.descendant_subpaths(remote_name);
        let dst_dir = crate::config::repo::group_repo_dir(reorg_dir, effective_name);
        for entry in WalkDir::new(&src_dir).min_depth(1).filter_entry(|e| {
            !e.path().strip_prefix(&src_dir).is_ok_and(|rel| {
                crate::config::repo::is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated)
            })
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

    let mut top_level_group_roots = std::collections::BTreeSet::new();
    for remote_group in repo_config.groups.keys() {
        let (root, _) = crate::config::repo::split_group_root_and_subpath(remote_group);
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
    drop(reorg_guard);

    let mut new_groups = BTreeMap::new();
    for (remote_name, effective_name) in selected_pairs {
        let Some(cfg) = repo_config.groups.get(remote_name) else {
            continue;
        };
        let (eff_root, eff_sub_opt) =
            crate::config::repo::split_group_root_and_subpath(effective_name);
        if eff_sub_opt.is_some() {
            let (rem_root, _) = crate::config::repo::split_group_root_and_subpath(remote_name);
            if !new_groups.contains_key(eff_root)
                && let Some(rem_root_cfg) = repo_config.groups.get(rem_root)
            {
                new_groups.insert(
                    eff_root.to_string(),
                    crate::config::repo::GroupConfig {
                        files: String::new(),
                        paths: rem_root_cfg.paths.clone(),
                    },
                );
            }
            new_groups.insert(
                effective_name.clone(),
                crate::config::repo::GroupConfig {
                    files: cfg.files.clone(),
                    paths: BTreeMap::new(),
                },
            );
        } else {
            new_groups.insert(
                effective_name.clone(),
                crate::config::repo::GroupConfig {
                    files: cfg.files.clone(),
                    paths: repo_config.effective_group_paths(remote_name),
                },
            );
        }
    }
    let updated_cfg = RepoConfig {
        vault: repo_config.vault.clone(),
        groups: new_groups,
    };
    updated_cfg.validate_inner_for_clone()?;
    let serialized = toml::to_string_pretty(&updated_cfg).map_err(|e| EngineError::GitError {
        operation: "clone".to_string(),
        message: format!("Failed to serialize pruned dotler.toml: {e}"),
    })?;
    write_file_safe(&manifest_dir.join("dotler.toml"), serialized.as_bytes())?;
    Ok(())
}

pub(super) fn rekey_cloned_vault_files(
    manifest_dir: &Path,
    remote_key: &VaultKey,
    local_key: &VaultKey,
) -> Result<(), EngineError> {
    let entries: Vec<PathBuf> = WalkDir::new(manifest_dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file() && is_encrypted_repo_extension(e.path()))
        .map(|e| e.path().to_path_buf())
        .collect();

    let mut pending_writes: Vec<(PathBuf, Vec<u8>, Option<PathBuf>)> = Vec::new();
    for path in entries {
        let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
        if is_content_enc_name(fname) {
            let enc_bytes = fs::read(&path)?;
            let enc_file = EncryptedFile::from_bytes(&enc_bytes)?;
            let decrypted = remote_key.decrypt_file(&enc_file)?;
            let re_encrypted = local_key.encrypt_file(decrypted.expose_secret())?;
            pending_writes.push((path, re_encrypted.to_bytes(), None));
        } else if is_full_enc_name(fname) {
            let fenc_bytes = fs::read(&path)?;
            let fenc_file = FullEncryptedFile::from_bytes(&fenc_bytes)?;
            let (rel_path, decrypted) = remote_key.decrypt_full_file(fname, &fenc_file)?;
            let (new_fname, re_encrypted) =
                local_key.encrypt_full_file(&rel_path, decrypted.expose_secret())?;
            let parent = path.parent().unwrap_or(manifest_dir);
            let new_path = parent.join(new_fname);
            let stale = (new_path != path).then_some(path);
            pending_writes.push((new_path, re_encrypted.to_bytes(), stale));
        }
    }

    let written_paths: std::collections::HashSet<PathBuf> =
        pending_writes.iter().map(|(p, _, _)| p.clone()).collect();
    let mut stale_to_remove = Vec::new();
    for (dst_path, bytes, stale_opt) in pending_writes {
        write_file_safe(&dst_path, &bytes)?;
        if let Some(old_path) = stale_opt
            && !written_paths.contains(&old_path)
        {
            stale_to_remove.push(old_path);
        }
    }
    for old_path in stale_to_remove {
        let _ = fs::remove_file(old_path);
    }
    Ok(())
}

fn has_any_enc_files(manifest_dir: &Path) -> bool {
    WalkDir::new(manifest_dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .any(|e| e.file_type().is_file() && is_encrypted_repo_extension(e.path()))
}

pub(super) fn rekey_cloned_manifest_for_local_vault(
    manifest_dir: &Path,
    remote_cfg: &RepoConfig,
    local_target: LocalVaultRekeyTarget<'_>,
) -> Result<(), EngineError> {
    let remote_differs = remote_cfg
        .vault
        .as_ref()
        .is_some_and(|rv| rv.vault_id != local_target.config.vault_id);
    let has_enc = has_any_enc_files(manifest_dir);
    if !has_enc && !remote_differs {
        return Ok(());
    }
    if remote_cfg
        .vault
        .as_ref()
        .is_some_and(|rv| rv.vault_id == local_target.config.vault_id)
    {
        return Ok(());
    }

    if has_enc {
        let local_manifest_stub = RepoConfig {
            vault: Some(local_target.config.clone()),
            ..Default::default()
        };
        let local_key = unlock_vault_if_needed(
            &local_manifest_stub,
            local_target.use_keyring,
            local_target.is_interactive,
            true,
        )?
        .ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))?;
        let remote_key = unlock_vault_if_needed(
            remote_cfg,
            local_target.use_keyring,
            local_target.is_interactive,
            true,
        )?
        .ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))?;
        rekey_cloned_vault_files(manifest_dir, &remote_key, &local_key)?;
    }

    let manifest_path = manifest_dir.join("dotler.toml");
    if let Some(ref old_v) = remote_cfg.vault {
        let manifest_str = fs::read_to_string(&manifest_path)?;
        let updated = update_vault_manifest_section(&manifest_str, old_v, local_target.config);
        write_file_safe(&manifest_path, updated.as_bytes())?;
    } else {
        let mut updated_cfg = RepoConfig::load_without_vault_check(&manifest_path)?;
        updated_cfg.vault = Some(local_target.config.clone());
        updated_cfg.save_atomic(&manifest_path)?;
    }
    Ok(())
}
