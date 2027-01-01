//! Shared target repository discovery, group file walking, and keyring helpers.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::{LocalConfig, WalkDir, resolve_repo_path_with_cwd};
use crate::config::repo::{RepoConfig, VaultConfig};
use crate::crypto::keyring::OsKeyring;
use crate::crypto::{ExposeSecret, SecretString};
use crate::engine::EngineError;

#[derive(Clone)]
pub(super) struct VaultIdTargetRepo {
    pub(super) label: String,
    pub(super) repo_path: PathBuf,
    pub(super) manifest_path: PathBuf,
    pub(super) repo_cfg: RepoConfig,
    pub(super) vault_cfg: VaultConfig,
}

pub(super) fn normalize_hint(hint: &str) -> Option<String> {
    let trimmed = hint.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

pub(super) fn should_update_default_keyring_slot(
    old_pass: &SecretString,
    new_pass: &SecretString,
) -> bool {
    match OsKeyring::get().ok().flatten() {
        None => true,
        Some(ref sec) => {
            sec.expose_secret() == old_pass.expose_secret()
                || sec.expose_secret() == new_pass.expose_secret()
        }
    }
}

fn walk_group_files_iter(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    group_name: &str,
) -> impl Iterator<Item = std::io::Result<PathBuf>> {
    let group_dir = crate::config::repo::group_repo_dir(repo_path, group_name);
    let delegated = repo_cfg.descendant_subpaths(group_name);
    let exists = group_dir.is_dir();
    let filter_dir = group_dir.clone();

    exists
        .then(move || {
            WalkDir::new(group_dir)
                .filter_entry(move |e| {
                    if e.depth() == 0 {
                        return true;
                    }
                    !e.path().strip_prefix(&filter_dir).is_ok_and(|rel| {
                        crate::config::repo::is_delegated_to_subgroup(
                            &crate::config::repo::path_to_slash_string(rel),
                            &delegated,
                        )
                    })
                })
                .filter_map(|res| match res {
                    Ok(entry)
                        if entry.file_type().is_file()
                            && !entry
                                .file_name()
                                .to_string_lossy()
                                .starts_with(crate::config::state::TMP_FILE_PREFIX) =>
                    {
                        Some(Ok(entry.path().to_path_buf()))
                    }
                    Ok(_) => None,
                    Err(err) => Some(Err(err)),
                })
        })
        .into_iter()
        .flatten()
}

/// Walks all regular files directly owned by `group_name`, pruning subdirectories
/// delegated to descendant sub-groups and propagating filesystem walk errors.
pub(crate) fn try_walk_group_files(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    group_name: &str,
) -> std::io::Result<Vec<PathBuf>> {
    walk_group_files_iter(repo_path, repo_cfg, group_name).collect()
}

/// Lazily walks all regular files directly owned by `group_name`, pruning subdirectories
/// delegated to descendant sub-groups (best-effort for read-only inspection).
pub(super) fn walk_group_files(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    group_name: &str,
) -> impl Iterator<Item = PathBuf> {
    walk_group_files_iter(repo_path, repo_cfg, group_name).filter_map(Result::ok)
}

fn canonical_or_raw(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

fn load_active_vault_target(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<VaultIdTargetRepo, EngineError> {
    let (label, repo_path) = resolve_repo_path_with_cwd(local_cfg, requested_label)?;
    let manifest_path = repo_path.join("dotler.toml");
    if !manifest_path.is_file() {
        return Err(EngineError::Config(
            crate::config::ConfigError::RepoPathNotFound(repo_path.display().to_string()),
        ));
    }
    let repo_cfg = RepoConfig::load(&manifest_path)?;
    let vault_cfg = repo_cfg
        .vault
        .clone()
        .ok_or_else(|| EngineError::VaultLocked {
            reason: "Vault is not configured".to_string(),
        })?;
    Ok(VaultIdTargetRepo {
        label,
        repo_path,
        manifest_path,
        repo_cfg,
        vault_cfg,
    })
}

fn other_repo_uses_vault_id(
    local_cfg: &LocalConfig,
    active_canon: &Path,
    target_vid: &str,
) -> bool {
    for (_label, cand_path) in local_cfg.candidate_repos_with_cwd() {
        if canonical_or_raw(&cand_path) == active_canon {
            continue;
        }
        let manifest = cand_path.join("dotler.toml");
        if let Ok(cfg) = RepoConfig::load_without_vault_check(&manifest)
            && cfg.vault.as_ref().is_some_and(|v| v.vault_id == target_vid)
        {
            return true;
        }
    }
    false
}

fn scan_candidate_repos_for_vault_id(
    local_cfg: &LocalConfig,
    active: &VaultIdTargetRepo,
    active_canon: &Path,
) -> (Vec<VaultIdTargetRepo>, Vec<String>) {
    let target_vid = &active.vault_cfg.vault_id;
    let mut targets = Vec::new();
    let mut skipped_repos = Vec::new();
    let mut seen_paths = HashSet::new();

    for (label, cand_path) in local_cfg.candidate_repos_with_cwd() {
        let canon = canonical_or_raw(&cand_path);
        if !seen_paths.insert(canon) {
            continue;
        }
        let manifest = cand_path.join("dotler.toml");
        if !manifest.is_file() {
            skipped_repos.push(label);
            continue;
        }
        let Ok(cfg) = RepoConfig::load(&manifest) else {
            skipped_repos.push(label);
            continue;
        };
        match cfg.vault.clone() {
            Some(vcfg) if vcfg.vault_id == *target_vid => targets.push(VaultIdTargetRepo {
                label,
                repo_path: cand_path,
                manifest_path: manifest,
                repo_cfg: cfg,
                vault_cfg: vcfg,
            }),
            _ => skipped_repos.push(label),
        }
    }

    if !seen_paths.contains(active_canon) {
        targets.push(active.clone());
    }
    skipped_repos.sort();
    (targets, skipped_repos)
}

pub(super) fn collect_repos_sharing_vault_id(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<(VaultIdTargetRepo, Vec<VaultIdTargetRepo>, Vec<String>, bool), EngineError> {
    let active = load_active_vault_target(local_cfg, requested_label)?;
    let active_canon = canonical_or_raw(&active.repo_path);

    if requested_label.is_some() {
        let other_uses_vid =
            other_repo_uses_vault_id(local_cfg, &active_canon, &active.vault_cfg.vault_id);
        let targets = vec![active.clone()];
        return Ok((active, targets, Vec::new(), other_uses_vid));
    }

    let (targets, skipped_repos) =
        scan_candidate_repos_for_vault_id(local_cfg, &active, &active_canon);
    Ok((active, targets, skipped_repos, false))
}
