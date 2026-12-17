//! Remote Git staging clone, group selection/aliasing, and vault re-keying (`git clone`).

mod exec;
mod prune;
mod rekey;
mod select;
#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::repo::VaultConfig;
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::crypto::vault::VaultKey;
use crate::engine::EngineError;
use crate::engine::observer::{CommandObserver, NoopObserver};
use crate::engine::remote::{RemoteRepoUrl, parse_url};

#[cfg(test)]
use crate::config::local::LocalConfig;
use exec::clone_repo_inner;
#[cfg(test)]
use select::resolve_selected_pairs;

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
    clone_repo_with_observer(
        url,
        selectors,
        branch,
        target_dir,
        local_config_path,
        remote_vault_key,
        local_vault_key,
        lock,
        false,
        &mut noop,
    )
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
