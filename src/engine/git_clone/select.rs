//! Group selection, alias validation, and preview construction for `git clone`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{
    RepoConfig, group_matches_filter, group_repo_dir, group_repo_rel_path, is_delegated_to_subgroup,
};
use crate::core::vault_loader::is_encrypted_repo_extension;
use crate::engine::EngineError;
use crate::engine::observer::{PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::remote::RemoteRepoUrl;

use super::GroupSelector;

pub(super) type CloneFileItem = (String, PathBuf, String, u64);

struct ClonePreviewContext<'a> {
    url: &'a RemoteRepoUrl,
    manifest_dir: &'a Path,
    repo_config: &'a RepoConfig,
    target_dir: &'a Path,
}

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
    let mut seen_remote = BTreeSet::new();
    let mut seen_effective = BTreeSet::new();
    for sel in selectors {
        if let Some(ref alias) = sel.local_alias {
            validate_local_alias(alias)?;
        }
        let matched: Vec<&String> = repo_config
            .groups
            .keys()
            .filter(|k| group_matches_filter(k, &sel.remote_group))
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

fn collect_group_preview(
    ctx: &ClonePreviewContext<'_>,
    remote_name: &str,
    effective_name: &str,
    preview_entries: &mut Vec<PlanPreviewEntry>,
    clone_files: &mut Vec<CloneFileItem>,
) -> Result<(), EngineError> {
    let g_dir = group_repo_dir(ctx.manifest_dir, remote_name);
    if !g_dir.is_dir() {
        return Ok(());
    }
    let delegated = ctx.repo_config.descendant_subpaths(remote_name);
    let eff_target_dir = group_repo_dir(ctx.target_dir, effective_name);
    let remote_rel_dir = group_repo_rel_path(remote_name);

    for entry in WalkDir::new(&g_dir).min_depth(1).filter_entry(|e| {
        !e.path()
            .strip_prefix(&g_dir)
            .is_ok_and(|rel| is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated))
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
            .replace('\\', "/");
        let is_enc = is_encrypted_repo_extension(entry.path());
        let size = fs::metadata(entry.path()).map(|m| m.len()).unwrap_or(0);
        preview_entries.push(PlanPreviewEntry {
            group_name: effective_name.to_string(),
            os_path: PathBuf::from(format!(
                "{}/{}/{}",
                ctx.url.raw,
                remote_rel_dir.to_string_lossy().replace('\\', "/"),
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
        clone_files.push((
            effective_name.to_string(),
            eff_target_dir.clone(),
            rel,
            size,
        ));
    }
    Ok(())
}

pub(super) fn build_clone_preview(
    url: &RemoteRepoUrl,
    manifest_dir: &Path,
    repo_config: &RepoConfig,
    target_dir: &Path,
    selected_pairs: &[(String, String)],
    selected_groups: &[String],
) -> Result<(Vec<PlanPreviewEntry>, Vec<CloneFileItem>), EngineError> {
    let ctx = ClonePreviewContext {
        url,
        manifest_dir,
        repo_config,
        target_dir,
    };
    let mut preview_entries = Vec::new();
    let mut clone_files = Vec::new();

    for (remote_name, effective_name) in selected_pairs {
        collect_group_preview(
            &ctx,
            remote_name,
            effective_name,
            &mut preview_entries,
            &mut clone_files,
        )?;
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
