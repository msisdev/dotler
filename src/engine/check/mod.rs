//! Workspace initialization and unified static/format validation.

mod artifacts;
#[cfg(test)]
mod tests;
mod verify;

use std::fs;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::agent::briefing::{DEFAULT_DOTLER_TOML, INIT_AI_HINT};
use crate::config::local::{expand_tilde, format_home_repo_path, resolve_home_for_config_path};
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    RepoConfig, group_matches_filter, parse_selection_rules, validate_path_security,
};
use crate::config::state::{DotlerLockGuard, write_file_safe};
use crate::core::context::CoreContext;
use crate::core::vault_loader::unlock_vault_if_needed;
use crate::engine::EngineError;

use verify::{CheckContext, check_group};

pub use crate::engine::status::{FileActionPlan, FileSyncStatus, plan, run_status};

/// Result summary returned by [`run_check`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckReport {
    pub status: String,
    pub groups_checked: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
}

/// Parameters for [`run_init`].
#[derive(Debug, Clone, Default)]
pub struct InitParams {
    pub label: Option<String>,
    pub device: Option<String>,
    pub repo_path: Option<PathBuf>,
}

/// Result summary returned by [`run_init`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InitReport {
    pub label: String,
    pub device: String,
    pub repo_path: PathBuf,
    pub hint: String,
}

/// Scaffolds a new dotler repository (`dotler.toml` with top AI hint comment) and registers it in `config.toml`.
pub fn run_init(
    ctx: &mut CoreContext,
    params: InitParams,
    _lock: &DotlerLockGuard,
) -> Result<InitReport, EngineError> {
    let repo_dir = match params.repo_path {
        Some(p) => p,
        None => std::env::current_dir()?,
    };

    let home = ctx
        .state_db
        .get()
        .map(|db| resolve_home_for_config_path(db.path()))
        .unwrap_or_else(|_| expand_tilde("~"));
    let repo_path_entry = format_home_repo_path(&repo_dir, &home)?;

    fs::create_dir_all(&repo_dir)?;

    let dotler_toml_path = repo_dir.join("dotler.toml");
    if !dotler_toml_path.exists() {
        write_file_safe(&dotler_toml_path, DEFAULT_DOTLER_TOML.as_bytes())?;
    }

    let mut local_cfg = ctx.local_config.get().cloned().unwrap_or_default();

    let label = params
        .label
        .or_else(|| ctx.repo_override.clone())
        .unwrap_or_else(|| {
            repo_dir
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "default".to_string())
        });

    let device = params
        .device
        .or_else(|| ctx.device_override.clone())
        .unwrap_or_else(|| "default".to_string());

    if local_cfg.default_repo.is_none() {
        local_cfg.default_repo = Some(label.clone());
    }
    local_cfg.repos.insert(label.clone(), repo_path_entry);

    if !local_cfg.default_devices.contains(&device) {
        local_cfg.default_devices.push(device.clone());
    }

    ctx.local_config.set(local_cfg)?;

    Ok(InitReport {
        label,
        device,
        repo_path: repo_dir,
        hint: INIT_AI_HINT.to_string(),
    })
}

/// Runs the 4-stage unified validation pipeline shared by CLI (`dotler check`) and MCP (`dotler_check`).
pub fn run_check(
    ctx: &CoreContext,
    group_filter: Option<&str>,
    _lock: &DotlerLockGuard,
) -> Result<CheckReport, EngineError> {
    let resolved = ctx.resolve_repo()?;
    let repo_cfg = &resolved.repo_config;
    let repo_path = &resolved.repo_path;

    // 1 & 2. Validate group filter existence, path security, and 3-state selection rules
    validate_group_filter_and_rules(repo_cfg, group_filter)?;

    let home_dir = ctx
        .state_db
        .get()
        .map(|db| resolve_home_for_config_path(db.path()))
        .unwrap_or_else(|_| expand_tilde("~"));
    let cwd = ctx.effective_cwd()?;

    // 3. Detect cross-group target file collisions (static manifest + expanded roots)
    repo_cfg.detect_cross_group_collisions(&resolved.devices, &resolved.os_info)?;
    repo_cfg.detect_cross_group_collisions_with_roots(
        &resolved.devices,
        &resolved.os_info,
        &home_dir,
        &cwd,
    )?;

    // 4. Reject symlinks in repository, collect literal enc=full warnings, and verify artifact formats
    let use_keyring = ctx
        .local_config
        .get()
        .map(|c| c.use_keyring)
        .unwrap_or(false);
    let optional_vault_key = if repo_cfg.vault.is_some() {
        unlock_vault_if_needed(repo_cfg, use_keyring, false, false)
            .ok()
            .flatten()
    } else {
        None
    };
    let canon_repo = resolve_with_existing_ancestors(repo_path);
    let check_ctx = CheckContext {
        repo_cfg,
        repo_path,
        canon_repo: &canon_repo,
        devices: &resolved.devices,
        os_info: &resolved.os_info,
        home_dir: &home_dir,
        cwd: &cwd,
        expected_vid: repo_cfg.vault.as_ref().map(|v| v.vault_id.as_str()),
        optional_vault_key: optional_vault_key.as_ref(),
    };

    let mut warnings = Vec::new();
    let mut checked_count = 0usize;
    for (g_name, g_cfg) in &repo_cfg.groups {
        if let Some(filter) = group_filter
            && !group_matches_filter(g_name, filter)
        {
            continue;
        }
        checked_count += 1;
        check_group(&check_ctx, g_name, g_cfg, &mut warnings)?;
    }

    Ok(CheckReport {
        status: "valid".to_string(),
        groups_checked: checked_count,
        warnings,
    })
}

fn validate_group_filter_and_rules(
    repo_cfg: &RepoConfig,
    group_filter: Option<&str>,
) -> Result<(), EngineError> {
    if let Some(filter_grp) = group_filter
        && !repo_cfg
            .groups
            .keys()
            .any(|g| group_matches_filter(g, filter_grp))
    {
        return Err(EngineError::GroupNotFound {
            group: filter_grp.to_string(),
            available: repo_cfg.groups.keys().cloned().collect(),
        });
    }

    for (g_name, g_cfg) in &repo_cfg.groups {
        if let Some(filter) = group_filter
            && !group_matches_filter(g_name, filter)
        {
            continue;
        }
        for p in repo_cfg.effective_group_paths(g_name).values() {
            validate_path_security(p)?;
        }
        parse_selection_rules(&g_cfg.files)?;
    }
    Ok(())
}
