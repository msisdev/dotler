//! WAL-backed remote installation (`git install`) and atomic rollback (`git uninstall`).

#[cfg(test)]
mod tests;
mod wal;

use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::local::{WalkDir, resolve_home_for_config_path};
use crate::config::repo::{
    OsInfo, RepoConfig, SelectionMode, evaluate_selection, group_matches_filter, group_repo_dir,
    group_repo_rel_path, is_cwd_group_path, is_delegated_to_subgroup, is_home_group_path,
    is_symlink, parse_selection_rules, render_home_template, validate_os_dir_path_with_home,
    validate_os_target_path_with_home, validate_path_security, validate_rule_pattern,
};
use crate::config::state::{DotlerLockGuard, StateDb};
use crate::core::context::CoreContext;
use crate::core::vault_loader::unlock_vault_if_needed;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, is_content_enc_name, is_full_enc_name,
    strip_content_enc_suffix,
};
use crate::engine::EngineError;
use crate::engine::git_transport::{GitRunner, TempDirGuard};
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};
use crate::engine::remote::{RemoteRepoUrl, discover_manifests_in_tree, parse_url};

pub use wal::{uninstall_remote, uninstall_remote_with_observer};

use wal::execute_install_wal;

pub const BACKUPS_DIR_NAME: &str = "backups";

/// CLI/engine target path override for a remote group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PathOverride {
    pub group_name: String,
    pub custom_path: PathBuf,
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
    install_remote_with_observer(
        url,
        groups,
        path_override,
        branch,
        devices,
        state,
        lock,
        false,
        &mut noop,
    )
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
    install_remote_with_options(
        url,
        groups,
        path_override,
        branch,
        devices,
        state,
        lock,
        dry_run,
        true,
        false,
        None,
        observer,
    )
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
    install_remote_with_cwd(
        url,
        groups,
        path_override,
        branch,
        devices,
        state,
        lock,
        dry_run,
        use_keyring,
        is_interactive,
        vault_key_override,
        None,
        observer,
    )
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
    _lock: &DotlerLockGuard,
    dry_run: bool,
    use_keyring: bool,
    is_interactive: bool,
    vault_key_override: Option<&VaultKey>,
    cwd_override: Option<&Path>,
    observer: &mut dyn CommandObserver,
) -> Result<InstallReport, EngineError> {
    let temp_dir = TempDirGuard::new().map_err(EngineError::Io)?;
    GitRunner::clone_shallow(&url.clone_url, branch, temp_dir.path())?;
    let discovered = discover_manifests_in_tree(temp_dir.path(), url.subpath.as_deref(), &url.raw)?;
    let primary = &discovered[0];
    let repo_config = &primary.config;
    let manifest_dir = &primary.manifest_dir;

    let target_groups: Vec<String> = repo_config
        .matching_groups(groups)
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
    let cwd = match cwd_override {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let mut unlocked_vault_key: Option<VaultKey> = None;
    let mut planned = Vec::new();
    let mut preview_entries = Vec::new();

    for g_name in &target_groups {
        let group = &repo_config.groups[g_name];
        let matched_selector = groups
            .iter()
            .filter(|sel| group_matches_filter(g_name, sel))
            .max_by_key(|sel| sel.len());
        let effective_override = path_override.map(|ov| {
            if let Some(sel) = matched_selector
                && let Some(rest) = g_name
                    .strip_prefix(sel.as_str())
                    .and_then(|r| r.strip_prefix('.'))
            {
                ov.join(group_repo_rel_path(rest))
            } else {
                ov.to_path_buf()
            }
        });
        let (target_base, boundary_dir) = resolve_install_target_base(
            g_name,
            repo_config,
            effective_override.as_deref(),
            devices,
            &os_info,
            &home,
            &cwd,
        )?;
        validate_os_dir_path_with_home(&target_base, &boundary_dir, &home)?;

        let group_dir = group_repo_dir(manifest_dir, g_name);
        if !group_dir.is_dir() {
            continue;
        }
        let rules = parse_selection_rules(&group.files).unwrap_or_default();
        let delegated_subpaths = repo_config.descendant_subpaths(g_name);

        for entry in WalkDir::new(&group_dir).min_depth(1).filter_entry(|e| {
            !e.path().strip_prefix(&group_dir).is_ok_and(|rel| {
                is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated_subpaths)
            })
        }) {
            let entry = entry?;
            if entry.file_type().is_symlink() || is_symlink(entry.path()) {
                return Err(EngineError::HardBlockedPath {
                    path: entry.path().to_path_buf(),
                    reason: "symbolic links are prohibited inside a dotler repository".to_string(),
                });
            }
            if entry.file_type().is_dir() {
                continue;
            }
            let rel_path_str = entry
                .path()
                .strip_prefix(&group_dir)
                .unwrap()
                .to_string_lossy()
                .to_string();
            let raw_content = fs::read(entry.path())?;
            let is_fenc = is_full_enc_name(&rel_path_str);
            let is_enc = is_content_enc_name(&rel_path_str);

            let (clean_rel, mode, plaintext_bytes) = if is_fenc {
                let key = if let Some(override_key) = vault_key_override {
                    override_key
                } else {
                    if unlocked_vault_key.is_none() {
                        unlocked_vault_key =
                            unlock_vault_if_needed(repo_config, use_keyring, is_interactive, true)?;
                    }
                    unlocked_vault_key.as_ref().ok_or(EngineError::Config(
                        crate::config::ConfigError::MissingVaultConfig,
                    ))?
                };
                let fname = entry.file_name().to_string_lossy();
                let fenc_file = FullEncryptedFile::from_bytes(&raw_content)?;
                let (dec_rel, plain_sec) = key.decrypt_full_file(&fname, &fenc_file)?;
                validate_rule_pattern(&dec_rel)?;
                let mode = evaluate_selection(&rules, &dec_rel);
                if !rules.is_empty() && matches!(mode, None | Some(SelectionMode::Exclude)) {
                    continue;
                }
                if let Some(m) = mode
                    && !m.is_full_encrypted()
                {
                    return Err(EngineError::EncryptionMismatch {
                        path: entry.path().to_path_buf(),
                        reason: format!(
                            "Remote repository file '{rel_path_str}' (.dotler.fenc) conflicts with selection rule in dotler.toml."
                        ),
                    });
                }
                (dec_rel, mode, plain_sec.expose_secret().clone())
            } else {
                let clean_rel = strip_content_enc_suffix(&rel_path_str)
                    .map(str::to_string)
                    .unwrap_or_else(|| rel_path_str.clone());
                let mode = evaluate_selection(&rules, &clean_rel)
                    .or_else(|| evaluate_selection(&rules, &rel_path_str));
                if !rules.is_empty() && matches!(mode, None | Some(SelectionMode::Exclude)) {
                    continue;
                }
                if let Some(m) = mode {
                    let enc_conflict = (is_enc && m.is_included() && !m.is_content_encrypted())
                        || (!is_enc && m.is_encrypted());
                    if enc_conflict {
                        return Err(EngineError::EncryptionMismatch {
                            path: entry.path().to_path_buf(),
                            reason: format!(
                                "Remote repository file '{rel_path_str}' conflicts with encryption rule in dotler.toml."
                            ),
                        });
                    }
                }
                let plain = if is_enc {
                    let key = if let Some(override_key) = vault_key_override {
                        override_key
                    } else {
                        if unlocked_vault_key.is_none() {
                            unlocked_vault_key = unlock_vault_if_needed(
                                repo_config,
                                use_keyring,
                                is_interactive,
                                true,
                            )?;
                        }
                        unlocked_vault_key.as_ref().ok_or(EngineError::Config(
                            crate::config::ConfigError::MissingVaultConfig,
                        ))?
                    };
                    let enc_file = EncryptedFile::from_bytes(&raw_content)?;
                    key.decrypt_file(&enc_file)?.expose_secret().clone()
                } else {
                    raw_content
                };
                (clean_rel, mode, plain)
            };

            let target_file_path = target_base.join(&clean_rel);
            validate_os_target_path_with_home(&target_file_path, &boundary_dir, &home)?;

            let is_template = mode.is_some_and(|m| m.is_template());
            let file_content = if is_template {
                render_home_template(&plaintext_bytes, &home, &clean_rel)?
            } else {
                plaintext_bytes
            };

            let os_action = if target_file_path.is_file() {
                PlanActionKind::Overwrite
            } else {
                PlanActionKind::Create
            };

            preview_entries.push(PlanPreviewEntry {
                group_name: g_name.clone(),
                os_path: target_file_path.clone(),
                os_action,
                repo_path: PathBuf::from(format!("{}/{}/{}", url.raw, g_name, rel_path_str)),
                repo_action: PlanActionKind::Okay,
                direction: if is_enc || is_fenc {
                    PlanDirection::DecryptToOs
                } else {
                    PlanDirection::PlainToOs
                },
            });

            planned.push(PlannedInstallFile {
                group_name: g_name.clone(),
                target_base: target_base.clone(),
                source_path: entry.path().to_path_buf(),
                clean_rel,
                target_file_path,
                file_content,
            });
        }
    }

    let approved = observer.confirm_plan(&preview_entries, dry_run)?;
    if dry_run {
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

    execute_install_wal(planned, url, state, observer)
}

fn resolve_install_target_base(
    group_name: &str,
    repo_config: &RepoConfig,
    path_override: Option<&Path>,
    devices: &[String],
    os_info: &OsInfo,
    home: &Path,
    cwd: &Path,
) -> Result<(PathBuf, PathBuf), EngineError> {
    if let Some(override_path) = path_override {
        let path_str = override_path.to_string_lossy();
        if is_home_group_path(&path_str) {
            validate_path_security(&path_str)?;
            return Ok((
                expand_with_home(&path_str, home, override_path),
                home.to_path_buf(),
            ));
        }
        if is_cwd_group_path(&path_str) {
            validate_path_security(&path_str)?;
            return Ok((expand_with_cwd(&path_str, cwd), cwd.to_path_buf()));
        }
        if override_path == home {
            validate_path_security("~")?;
            return Ok((home.to_path_buf(), home.to_path_buf()));
        }
        if let Ok(rel) = override_path.strip_prefix(home) {
            let check_path = format!("~/{}", rel.to_string_lossy().trim_start_matches('/'));
            validate_path_security(&check_path)?;
            return Ok((override_path.to_path_buf(), home.to_path_buf()));
        }
        if override_path == cwd {
            validate_path_security(".")?;
            return Ok((cwd.to_path_buf(), cwd.to_path_buf()));
        }
        if let Ok(rel) = override_path.strip_prefix(cwd) {
            let check_path = format!("./{}", rel.to_string_lossy().trim_start_matches('/'));
            validate_path_security(&check_path)?;
            return Ok((override_path.to_path_buf(), cwd.to_path_buf()));
        }
        validate_path_security(&path_str)?;
        return Ok((
            expand_with_home(&path_str, home, override_path),
            home.to_path_buf(),
        ));
    }

    let path_str = repo_config
        .resolve_target_path(group_name, devices, os_info)
        .ok_or_else(|| EngineError::GroupNotFound {
            group: group_name.to_string(),
            available: repo_config.groups.keys().cloned().collect(),
        })?;
    validate_path_security(&path_str)?;
    if is_cwd_group_path(&path_str) {
        return Ok((expand_with_cwd(&path_str, cwd), cwd.to_path_buf()));
    }
    Ok((
        expand_with_home(&path_str, home, Path::new(&path_str)),
        home.to_path_buf(),
    ))
}

fn expand_with_home(raw: &str, home: &Path, fallback: &Path) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(stripped) = raw.strip_prefix("~/") {
        let rel = stripped.trim_matches('/');
        if rel.is_empty() {
            home.to_path_buf()
        } else {
            home.join(rel)
        }
    } else {
        fallback.to_path_buf()
    }
}

fn expand_with_cwd(raw: &str, cwd: &Path) -> PathBuf {
    let mut rel = raw.strip_prefix('.').unwrap_or(raw).trim_start_matches('/');
    while let Some(next) = rel.strip_prefix("./") {
        rel = next.trim_start_matches('/');
    }
    let rel = rel.trim_end_matches('/');
    if rel.is_empty() || rel == "." {
        cwd.to_path_buf()
    } else {
        cwd.join(rel)
    }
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
    install_remote_with_cwd(
        &url,
        groups,
        path_override,
        branch,
        &devices,
        state,
        lock,
        dry_run,
        local_cfg.use_keyring,
        ctx.is_interactive,
        None,
        Some(&effective_cwd),
        observer,
    )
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
