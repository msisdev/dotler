//! Remote group file scanning, template expansion, and plan construction for `git install`.

use std::path::{Path, PathBuf};

use crate::config::local::{WalkDir, resolve_home_for_config_path};
use crate::config::repo::{
    OsInfo, RepoConfig, group_repo_dir, is_delegated_to_subgroup, is_symlink,
    parse_selection_rules, render_home_template, validate_os_dir_path_with_home,
    validate_os_target_path_with_home,
};
use crate::engine::EngineError;
use crate::engine::observer::{PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::remote::RemoteRepoUrl;

use super::decode::{DecodedInstallEntry, InstallVaultResolver, decode_install_entry};
use super::target_path::{compute_effective_override, resolve_install_target_base};
use super::{InstallRequest, PlannedInstallFile};

struct InstallScanContext<'a> {
    url: &'a RemoteRepoUrl,
    repo_config: &'a RepoConfig,
    manifest_dir: &'a Path,
    groups: &'a [String],
    path_override: Option<&'a Path>,
    devices: &'a [String],
    os_info: &'a OsInfo,
    home: &'a Path,
    cwd: &'a Path,
}

pub(super) fn plan_remote_install(
    req: &InstallRequest<'_>,
    repo_config: &RepoConfig,
    manifest_dir: &Path,
    state_path: &Path,
) -> Result<(Vec<PlannedInstallFile>, Vec<PlanPreviewEntry>), EngineError> {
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
    let home = resolve_home_for_config_path(state_path);
    let cwd = match req.cwd_override {
        Some(dir) => dir.to_path_buf(),
        None => std::env::current_dir()?,
    };
    let scan_ctx = InstallScanContext {
        url: req.url,
        repo_config,
        manifest_dir,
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

    Ok((planned, preview_entries))
}

fn collect_group_install_files(
    ctx: &InstallScanContext<'_>,
    g_name: &str,
    vault_resolver: &mut InstallVaultResolver<'_>,
    planned: &mut Vec<PlannedInstallFile>,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<(), EngineError> {
    let group = &ctx.repo_config.groups[g_name];
    let effective_override = compute_effective_override(g_name, ctx.groups, ctx.path_override);
    let (target_base, boundary_dir) = resolve_install_target_base(
        g_name,
        ctx.repo_config,
        effective_override.as_deref(),
        ctx.devices,
        ctx.os_info,
        ctx.home,
        ctx.cwd,
    )?;
    validate_os_dir_path_with_home(&target_base, &boundary_dir, ctx.home)?;

    let group_dir = group_repo_dir(ctx.manifest_dir, g_name);
    if !group_dir.is_dir() {
        return Ok(());
    }
    let rules = parse_selection_rules(&group.files).unwrap_or_default();
    let delegated_subpaths = ctx.repo_config.descendant_subpaths(g_name);

    for entry in WalkDir::new(&group_dir).min_depth(1).filter_entry(|e| {
        !e.path()
            .strip_prefix(&group_dir)
            .is_ok_and(|rel| is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated_subpaths))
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
        let file_name = entry.file_name().to_string_lossy();
        let Some(decoded) = decode_install_entry(
            entry.path(),
            &file_name,
            &rel_path_str,
            &rules,
            vault_resolver,
        )?
        else {
            continue;
        };

        record_planned_entry(
            ctx,
            g_name,
            &target_base,
            &boundary_dir,
            &rel_path_str,
            decoded,
            planned,
            preview_entries,
        )?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn record_planned_entry(
    ctx: &InstallScanContext<'_>,
    g_name: &str,
    target_base: &Path,
    boundary_dir: &Path,
    rel_path_str: &str,
    decoded: DecodedInstallEntry,
    planned: &mut Vec<PlannedInstallFile>,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<(), EngineError> {
    let target_file_path = target_base.join(&decoded.clean_rel);
    validate_os_target_path_with_home(&target_file_path, boundary_dir, ctx.home)?;

    let is_template = decoded.mode.is_some_and(|m| m.is_template());
    let file_content = if is_template {
        render_home_template(&decoded.plaintext_bytes, ctx.home, &decoded.clean_rel)?
    } else {
        decoded.plaintext_bytes
    };

    let os_action = if target_file_path.is_file() {
        PlanActionKind::Overwrite
    } else {
        PlanActionKind::Create
    };
    preview_entries.push(PlanPreviewEntry {
        group_name: g_name.to_string(),
        os_path: target_file_path.clone(),
        os_action,
        repo_path: PathBuf::from(format!("{}/{}/{}", ctx.url.raw, g_name, rel_path_str)),
        repo_action: PlanActionKind::Okay,
        direction: if decoded.is_encrypted {
            PlanDirection::DecryptToOs
        } else {
            PlanDirection::PlainToOs
        },
    });
    planned.push(PlannedInstallFile {
        group_name: g_name.to_string(),
        target_base: target_base.to_path_buf(),
        clean_rel: decoded.clean_rel,
        target_file_path,
        file_content,
    });
    Ok(())
}
