//! WAL-backed remote installation (`git install`) and atomic rollback (`git uninstall`).

mod plan;
#[cfg(test)]
mod tests;
mod wal;

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::local::resolve_home_for_config_path;
use crate::config::repo::OsInfo;
use crate::config::state::{DotlerLockGuard, StateDb};
use crate::core::context::CoreContext;
use crate::crypto::vault::VaultKey;
use crate::engine::EngineError;
use crate::engine::git_transport::{GitRunner, TempDirGuard};
use crate::engine::observer::{CommandObserver, NoopObserver};
use crate::engine::remote::{RemoteRepoUrl, discover_manifests_in_tree, parse_url};

pub use wal::{uninstall_remote, uninstall_remote_with_observer};

use plan::{InstallScanContext, InstallVaultResolver, collect_group_install_files};
use wal::execute_install_wal;

pub const BACKUPS_DIR_NAME: &str = "backups";

/// Request options for [`install_remote_with_request`].
#[derive(Clone, Copy)]
pub struct InstallRequest<'a> {
    pub url: &'a RemoteRepoUrl,
    pub groups: &'a [String],
    pub path_override: Option<&'a Path>,
    pub branch: Option<&'a str>,
    pub devices: &'a [String],
    pub dry_run: bool,
    pub use_keyring: bool,
    pub is_interactive: bool,
    pub vault_key_override: Option<&'a VaultKey>,
    pub cwd_override: Option<&'a Path>,
}

/// Summary report returned by `git install`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstallReport {
    pub installed_files: Vec<PathBuf>,
    pub backed_up_files: Vec<PathBuf>,
}

/// Summary report returned by `git uninstall`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UninstallReport {
    pub removed_files: Vec<PathBuf>,
    pub restored_backups: Vec<PathBuf>,
}

pub(super) struct PlannedInstallFile {
    pub(super) group_name: String,
    pub(super) target_base: PathBuf,
    pub(super) source_path: PathBuf,
    pub(super) clean_rel: String,
    pub(super) target_file_path: PathBuf,
    pub(super) file_content: Vec<u8>,
}

/// Installs remote repository dotfiles using [`InstallRequest`], WAL, and per-file backups.
pub fn install_remote_with_request(
    req: &InstallRequest<'_>,
    state: &StateDb,
    _lock: &DotlerLockGuard,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let temp_dir = TempDirGuard::new().map_err(EngineError::Io)?;
    GitRunner::clone_shallow(&req.url.clone_url, req.branch, temp_dir.path())?;
    let discovered =
        discover_manifests_in_tree(temp_dir.path(), req.url.subpath.as_deref(), &req.url.raw)?;
    let primary = &discovered[0];
    let repo_config = &primary.config;

    let target_groups: Vec<String> = repo_config
        .matching_groups(req.groups)
        .map_err(|missing| EngineError::GroupNotFound {
            group: missing,
            available: repo_config.groups.keys().cloned().collect(),
        })?
        .into_iter()
        .filter(|g| !repo_config.is_anchor_only_group(g))
        .map(str::to_string)
        .collect();

    let os_info = OsInfo::detect();
    let home = resolve_home_for_config_path(state.path());
    let cwd = match req.cwd_override {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let scan_ctx = InstallScanContext {
        url: req.url,
        repo_config,
        manifest_dir: &primary.manifest_dir,
        groups: req.groups,
        path_override: req.path_override,
        devices: req.devices,
        os_info: &os_info,
        home: &home,
        cwd: &cwd,
    };
    let mut vault_resolver = InstallVaultResolver {
        repo_config,
        use_keyring: req.use_keyring,
        is_interactive: req.is_interactive,
        vault_key_override: req.vault_key_override,
        unlocked: None,
    };
    let mut planned = Vec::new();
    let mut preview_entries = Vec::new();

    for g_name in &target_groups {
        collect_group_install_files(
            &scan_ctx,
            g_name,
            &mut vault_resolver,
            &mut planned,
            &mut preview_entries,
        )?;
    }

    let approved = observer.confirm_plan(&preview_entries, req.dry_run)?;
    if req.dry_run {
        return Ok(InstallReport {
            installed_files: planned.into_iter().map(|p| p.target_file_path).collect(),
            backed_up_files: Vec::new(),
        });
    }
    if !approved {
        return Ok(InstallReport {
            installed_files: Vec::new(),
            backed_up_files: Vec::new(),
        });
    }

    execute_install_wal(planned, req.url, state, observer)
}

/// Installs remote repository dotfiles directly to OS paths using [`NoopObserver`].
#[allow(clippy::too_many_arguments)]
pub fn install_remote(
    url: &RemoteRepoUrl,
    groups: &[String],
    path_override: Option<&Path>,
    branch: Option<&str>,
    devices: &[String],
    state: &StateDb,
    lock: &DotlerLockGuard,
) -> Result<InstallReport, EngineError> {
    let mut noop = NoopObserver;
    let req = InstallRequest {
        url,
        groups,
        path_override,
        branch,
        devices,
        dry_run: false,
        use_keyring: true,
        is_interactive: false,
        vault_key_override: None,
        cwd_override: None,
    };
    install_remote_with_request(&req, state, lock, &mut noop)
}

/// Installs remote repository dotfiles via Write-Ahead Logging and per-file backups.
#[allow(clippy::too_many_arguments)]
pub fn install_remote_with_observer(
    url: &RemoteRepoUrl,
    groups: &[String],
    path_override: Option<&Path>,
    branch: Option<&str>,
    devices: &[String],
    state: &StateDb,
    lock: &DotlerLockGuard,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let req = InstallRequest {
        url,
        groups,
        path_override,
        branch,
        devices,
        dry_run,
        use_keyring: true,
        is_interactive: false,
        vault_key_override: None,
        cwd_override: None,
    };
    install_remote_with_request(&req, state, lock, observer)
}

/// Installs remote repository dotfiles with explicit keyring, interactivity, and vault key options.
#[allow(clippy::too_many_arguments)]
pub fn install_remote_with_options(
    url: &RemoteRepoUrl,
    groups: &[String],
    path_override: Option<&Path>,
    branch: Option<&str>,
    devices: &[String],
    state: &StateDb,
    lock: &DotlerLockGuard,
    dry_run: bool,
    use_keyring: bool,
    is_interactive: bool,
    vault_key_override: Option<&VaultKey>,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let req = InstallRequest {
        url,
        groups,
        path_override,
        branch,
        devices,
        dry_run,
        use_keyring,
        is_interactive,
        vault_key_override,
        cwd_override: None,
    };
    install_remote_with_request(&req, state, lock, observer)
}

/// Installs remote repository dotfiles with explicit working directory resolution for `.`/`./...` paths.
#[allow(clippy::too_many_arguments)]
pub fn install_remote_with_cwd(
    url: &RemoteRepoUrl,
    groups: &[String],
    path_override: Option<&Path>,
    branch: Option<&str>,
    devices: &[String],
    state: &StateDb,
    lock: &DotlerLockGuard,
    dry_run: bool,
    use_keyring: bool,
    is_interactive: bool,
    vault_key_override: Option<&VaultKey>,
    cwd_override: Option<&Path>,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let req = InstallRequest {
        url,
        groups,
        path_override,
        branch,
        devices,
        dry_run,
        use_keyring,
        is_interactive,
        vault_key_override,
        cwd_override,
    };
    install_remote_with_request(&req, state, lock, observer)
}

/// High-level entry point for `dotler git install` shared by CLI and MCP.
#[allow(clippy::too_many_arguments)]
pub fn run_git_install(
    ctx: &CoreContext,
    url_raw: &str,
    groups: &[String],
    path_override: Option<&Path>,
    branch: Option<&str>,
    lock: &DotlerLockGuard,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let url = parse_url(url_raw)?;
    let local_cfg = ctx.local_config.get()?;
    let devices = ctx.effective_devices(local_cfg);
    let state = ctx.state_db.get()?;
    let effective_cwd = ctx.effective_cwd()?;
    let req = InstallRequest {
        url: &url,
        groups,
        path_override,
        branch,
        devices: &devices,
        dry_run,
        use_keyring: local_cfg.use_keyring,
        is_interactive: ctx.is_interactive,
        vault_key_override: None,
        cwd_override: Some(&effective_cwd),
    };
    install_remote_with_request(&req, state, lock, observer)
}

/// High-level entry point for `dotler git uninstall` shared by CLI and MCP.
pub fn run_git_uninstall(
    ctx: &CoreContext,
    groups: &[String],
    lock: &DotlerLockGuard,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<UninstallReport, EngineError> {
    let state = ctx.state_db.get()?;
    uninstall_remote_with_observer(groups, state, lock, dry_run, observer)
}
