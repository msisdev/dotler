//! Remote Git staging clone, group selection/aliasing, and vault re-keying (`git clone`).

mod ops;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::local::{LocalConfig, format_home_repo_path, resolve_home_for_config_path};
use crate::config::repo::{VaultConfig, validate_path_security};
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::crypto::vault::VaultKey;
use crate::engine::EngineError;
use crate::engine::git_transport::{GitRunner, TempDirGuard};
use crate::engine::observer::{CommandObserver, NoopObserver};
use crate::engine::remote::{RemoteRepoUrl, discover_manifests_in_tree, parse_url};

use ops::{
    apply_group_pruning_and_aliases, build_clone_preview, rekey_cloned_manifest_for_local_vault,
    rekey_cloned_vault_files, resolve_selected_pairs,
};

pub const STAGING_CLONE_PREFIX: &str = ".dotler-tmp-clone-";

/// Remote group selector with optional local rename alias (`remote_group[:local_alias]`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GroupSelector {
    pub remote_group: String,
    pub local_alias: Option<String>,
}

impl GroupSelector {
    pub fn parse(s: &str) -> Self {
        if let Some((group, alias)) = s.split_once(':') {
            Self {
                remote_group: group.trim().to_string(),
                local_alias: Some(alias.trim().to_string()),
            }
        } else {
            Self {
                remote_group: s.trim().to_string(),
                local_alias: None,
            }
        }
    }
}

/// Summary report returned by `git clone`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CloneReport {
    pub repo_url: String,
    pub destination: PathBuf,
    pub cloned_groups: Vec<String>,
}

/// Request options for [`clone_repo_with_request`].
#[derive(Clone, Copy)]
pub struct CloneRequest<'a> {
    pub url: &'a RemoteRepoUrl,
    pub selectors: &'a [GroupSelector],
    pub branch: Option<&'a str>,
    pub target_dir: &'a Path,
    pub local_config_path: Option<&'a Path>,
    pub remote_vault_key: Option<&'a VaultKey>,
    pub local_vault_key: Option<&'a VaultKey>,
    pub dry_run: bool,
}

#[derive(Clone, Copy)]
pub(super) struct LocalVaultRekeyTarget<'a> {
    pub(super) config: &'a VaultConfig,
    pub(super) use_keyring: bool,
    pub(super) is_interactive: bool,
}

/// Clones a remote dotler repository via staging workspace using [`CloneRequest`].
pub fn clone_repo_with_request(
    req: &CloneRequest<'_>,
    lock: &DotlerLockGuard,
    observer: &mut dyn CommandObserver,
) -> Result<CloneReport, EngineError> {
    clone_repo_inner(req, None, lock, observer)
}

/// Clones a remote dotler repository using [`NoopObserver`].
#[allow(clippy::too_many_arguments)]
pub fn clone_repo(
    url: &RemoteRepoUrl,
    selectors: &[GroupSelector],
    branch: Option<&str>,
    target_dir: &Path,
    local_config_path: Option<&Path>,
    remote_vault_key: Option<&VaultKey>,
    local_vault_key: Option<&VaultKey>,
    lock: &DotlerLockGuard,
) -> Result<CloneReport, EngineError> {
    let mut noop = NoopObserver;
    let req = CloneRequest {
        url,
        selectors,
        branch,
        target_dir,
        local_config_path,
        remote_vault_key,
        local_vault_key,
        dry_run: false,
    };
    clone_repo_with_request(&req, lock, &mut noop)
}

/// Clones a remote dotler repository via staging workspace, optional group selection, and re-keying.
#[allow(clippy::too_many_arguments)]
pub fn clone_repo_with_observer(
    url: &RemoteRepoUrl,
    selectors: &[GroupSelector],
    branch: Option<&str>,
    target_dir: &Path,
    local_config_path: Option<&Path>,
    remote_vault_key: Option<&VaultKey>,
    local_vault_key: Option<&VaultKey>,
    lock: &DotlerLockGuard,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<CloneReport, EngineError> {
    let req = CloneRequest {
        url,
        selectors,
        branch,
        target_dir,
        local_config_path,
        remote_vault_key,
        local_vault_key,
        dry_run,
    };
    clone_repo_inner(&req, None, lock, observer)
}

fn clone_repo_inner(
    req: &CloneRequest<'_>,
    local_vault_target: Option<LocalVaultRekeyTarget<'_>>,
    _lock: &DotlerLockGuard,
    observer: &mut dyn CommandObserver,
) -> Result<CloneReport, EngineError> {
    if req.target_dir.exists() && req.target_dir.read_dir()?.next().is_some() {
        return Err(EngineError::GitError {
            operation: "clone".to_string(),
            message: format!(
                "Destination directory '{}' already exists and is not empty",
                req.target_dir.display()
            ),
        });
    }

    let validated_repo_entry = if let Some(cfg_path) = req.local_config_path {
        let home = resolve_home_for_config_path(cfg_path);
        Some(format_home_repo_path(req.target_dir, &home)?)
    } else {
        None
    };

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
    if req.dry_run {
        return Ok(CloneReport {
            repo_url: req.url.raw.clone(),
            destination: req.target_dir.to_path_buf(),
            cloned_groups: selected_groups,
        });
    }
    if !approved {
        return Ok(CloneReport {
            repo_url: req.url.raw.clone(),
            destination: req.target_dir.to_path_buf(),
            cloned_groups: Vec::new(),
        });
    }

    if !req.selectors.is_empty() {
        apply_group_pruning_and_aliases(manifest_dir, repo_config, &selected_pairs)?;
    }

    // In-memory re-keying if local vault exists and differs from remote vault.
    if let (Some(r_key), Some(l_key)) = (req.remote_vault_key, req.local_vault_key)
        && r_key.vault_id() != l_key.vault_id()
    {
        rekey_cloned_vault_files(manifest_dir, r_key, l_key)?;
    } else if let Some(local_target) = local_vault_target {
        rekey_cloned_manifest_for_local_vault(manifest_dir, repo_config, local_target)?;
    }

    if manifest_dir == &staging_dir {
        fs::rename(&staging_dir, req.target_dir)?;
        staging_guard.defuse();
    } else {
        if req.target_dir.exists() {
            let _ = fs::remove_dir(req.target_dir);
        }
        fs::rename(manifest_dir, req.target_dir)?;
    }

    let total = clone_files.len();
    for (g_name, g_base, rel, size) in &clone_files {
        observer.on_file_progress(g_name, g_base, rel, Some(*size));
    }
    if total > 0 {
        observer.finish_progress();
    }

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

/// High-level entry point for `dotler git clone` shared by CLI and MCP.
#[allow(clippy::too_many_arguments)]
pub fn run_git_clone(
    ctx: &CoreContext,
    url_raw: &str,
    selectors: &[GroupSelector],
    branch: Option<&str>,
    target_dir: &Path,
    local_config_path: Option<&Path>,
    lock: &DotlerLockGuard,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<CloneReport, EngineError> {
    let url = parse_url(url_raw)?;
    let resolved_local = if ctx.repo_override.is_some() {
        Some((ctx.resolve_repo()?, ctx.local_config.get()?.use_keyring))
    } else {
        None
    };
    let local_vault_target = resolved_local.as_ref().and_then(|(res, use_keyring)| {
        res.repo_config
            .vault
            .as_ref()
            .map(|vcfg| LocalVaultRekeyTarget {
                config: vcfg,
                use_keyring: *use_keyring,
                is_interactive: ctx.is_interactive,
            })
    });
    let req = CloneRequest {
        url: &url,
        selectors,
        branch,
        target_dir,
        local_config_path,
        remote_vault_key: None,
        local_vault_key: None,
        dry_run,
    };
    clone_repo_inner(&req, local_vault_target, lock, observer)
}
