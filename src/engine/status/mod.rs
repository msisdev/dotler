//! 3-way synchronization status reconciliation across OS files, repository files, and `state.db`.

mod reconcile;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::local::WalkDir;
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    GroupConfig, group_matches_filter, group_repo_dir, is_cwd_group_path, is_delegated_to_subgroup,
    parse_selection_rules, validate_repo_target_disjointness, validate_rule_pattern,
};
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::core::vault_loader::{
    has_encrypted_repo_files_for_groups, has_encrypted_rules_for_groups, unlock_vault_if_needed,
};
use crate::crypto::vault::{
    FullEncryptedFile, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem,
};
use crate::engine::EngineError;
use crate::engine::sync::SyncEngine;

use reconcile::{
    build_file_plan, collect_os_candidates, collect_repo_and_db_candidates,
    collect_single_file_rule_candidates, is_reserved_dotler_or_git,
};

/// 3-way synchronization status classification for an individual file.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum FileSyncStatus {
    Synced,
    ModifiedLocally,
    ModifiedInRepo,
    Conflict,
    MissingLocally,
    MissingInRepo,
    EncryptionMismatch,
    Orphaned,
}

/// Planned action and 3-way hash state for a single dotfile.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileActionPlan {
    pub repo_label: String,
    pub group_name: String,
    pub relative_path: String,
    pub target_os_path: PathBuf,
    pub repo_file_path: PathBuf,
    pub status: FileSyncStatus,
    pub is_encrypted: bool,
    #[serde(default)]
    pub is_full_encrypted: bool,
    #[serde(default)]
    pub is_template: bool,
    pub os_hash: Option<String>,
    pub repo_hash: Option<String>,
    pub db_hash: Option<String>,
}

/// Computes the 3-way synchronization status across OS files, repository files, and `state.db`.
pub fn run_status(
    ctx: &CoreContext,
    group_filter: Option<&str>,
    lock: &DotlerLockGuard,
) -> Result<Vec<FileActionPlan>, EngineError> {
    let local_cfg = ctx.local_config.get()?;
    let resolved = ctx.resolve_repo()?;
    let state_db = ctx.state_db.get()?;

    let group_slice: Vec<String> = group_filter
        .map(|g| vec![g.to_string()])
        .unwrap_or_default();
    let has_enc = !ctx.skip_encrypted
        && (has_encrypted_rules_for_groups(&resolved.repo_config, &group_slice)
            || has_encrypted_repo_files_for_groups(
                &resolved.repo_path,
                &resolved.repo_config,
                &group_slice,
            ));
    let vault_key = if has_enc {
        unlock_vault_if_needed(
            &resolved.repo_config,
            local_cfg.use_keyring,
            ctx.is_interactive,
            ctx.is_interactive,
        )?
    } else {
        None
    };

    let mut sync_engine = SyncEngine::new(
        &resolved.label,
        &resolved.repo_path,
        &resolved.repo_config,
        state_db,
        resolved.devices,
        resolved.os_info,
        vault_key.as_ref(),
    )
    .with_skip_encrypted(ctx.skip_encrypted);
    if let Some(ref cwd) = ctx.cwd_override {
        sync_engine = sync_engine.with_cwd(cwd);
    }

    let mut plans = plan(&sync_engine, group_filter, lock)?;
    if ctx.skip_encrypted {
        plans.retain(|p| !p.is_encrypted);
    }
    Ok(plans)
}

/// Evaluates 3-way hash reconciliation for a [`SyncEngine`].
pub fn plan(
    engine: &SyncEngine,
    group_filter: Option<&str>,
    _lock: &DotlerLockGuard,
) -> Result<Vec<FileActionPlan>, EngineError> {
    if let Some(filter) = group_filter
        && !engine
            .repo_config
            .groups
            .keys()
            .any(|g| group_matches_filter(g, filter))
    {
        return Err(EngineError::GroupNotFound {
            group: filter.to_string(),
            available: engine.repo_config.groups.keys().cloned().collect(),
        });
    }

    let misplaced_targets = collect_misplaced_ancestor_targets(engine)?;
    let mut plans = Vec::new();
    let home_dir = engine.effective_home_dir();

    for (group_name, group_cfg) in &engine.repo_config.groups {
        if let Some(filter) = group_filter
            && !group_matches_filter(group_name, filter)
        {
            continue;
        }
        plan_group(
            engine,
            group_name,
            group_cfg,
            &home_dir,
            &misplaced_targets,
            &mut plans,
        )?;
    }

    let mut seen_targets: BTreeMap<PathBuf, &str> = BTreeMap::new();
    for p in &plans {
        let resolved_target = resolve_with_existing_ancestors(&p.target_os_path);
        if let Some(prev_group) = seen_targets.insert(resolved_target, p.group_name.as_str())
            && prev_group != p.group_name
        {
            return Err(EngineError::Config(
                crate::config::ConfigError::CrossGroupFileCollision {
                    path: p.target_os_path.display().to_string(),
                    group1: prev_group.to_string(),
                    group2: p.group_name.clone(),
                },
            ));
        }
    }

    plans.sort_by(|a, b| a.target_os_path.cmp(&b.target_os_path));
    Ok(plans)
}

fn collect_misplaced_ancestor_targets(
    engine: &SyncEngine,
) -> Result<BTreeSet<PathBuf>, EngineError> {
    let mut misplaced = BTreeSet::new();
    let Some(key) = engine.vault_key else {
        return Ok(misplaced);
    };
    let expected_vid = engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());

    for group_name in engine.repo_config.groups.keys() {
        let delegated_subpaths = engine.repo_config.descendant_subpaths(group_name);
        if delegated_subpaths.is_empty() {
            continue;
        }
        let Some(base_str) =
            engine
                .repo_config
                .resolve_target_path(group_name, &engine.devices, &engine.os_info)
        else {
            continue;
        };
        let (target_base_path, _) = engine.expand_target_base_checked(&base_str)?;
        let g_repo_dir = group_repo_dir(&engine.repo_dir, group_name);
        if !g_repo_dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&g_repo_dir)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                !e.path().strip_prefix(&g_repo_dir).is_ok_and(|rel| {
                    is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated_subpaths)
                })
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            let is_fenc = is_full_enc_name(&fname)
                || (parse_legacy_fenc_filename_stem(&fname).is_some()
                    && fs::read(entry.path())
                        .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
                        .unwrap_or(false));
            if !is_fenc {
                continue;
            }
            if let Ok(bytes) = fs::read(entry.path())
                && let Ok(fenc) = FullEncryptedFile::from_bytes(&bytes)
                && let Ok((dec_rel, _)) = key.decrypt_full_file(&fname, &fenc)
            {
                validate_rule_pattern(&dec_rel)?;
                if is_delegated_to_subgroup(&dec_rel, &delegated_subpaths) {
                    misplaced.insert(target_base_path.join(dec_rel));
                }
            }
        }
    }
    Ok(misplaced)
}

fn plan_group(
    engine: &SyncEngine,
    group_name: &str,
    group_cfg: &GroupConfig,
    home_dir: &Path,
    misplaced_ancestor_targets: &BTreeSet<PathBuf>,
    plans: &mut Vec<FileActionPlan>,
) -> Result<(), EngineError> {
    let target_base_str =
        match engine
            .repo_config
            .resolve_target_path(group_name, &engine.devices, &engine.os_info)
        {
            Some(base) => base,
            None => return Ok(()),
        };
    let (target_base_path, boundary_dir) = engine.expand_target_base_checked(&target_base_str)?;
    validate_repo_target_disjointness(
        &engine.repo_dir,
        engine.repo_config.groups.keys().map(String::as_str),
        &target_base_path,
    )?;
    let is_cwd_group = is_cwd_group_path(&target_base_str);
    let canon_repo = resolve_with_existing_ancestors(&engine.repo_dir);
    let canon_target_base = resolve_with_existing_ancestors(&target_base_path);
    let in_project_repo = canon_target_base.starts_with(&canon_repo);
    let rules = parse_selection_rules(&group_cfg.files)?;
    let delegated_subpaths = engine.repo_config.descendant_subpaths(group_name);

    let group_repo_dir = group_repo_dir(&engine.repo_dir, group_name);
    let mut candidates = BTreeSet::new();
    let mut misplaced_rels = BTreeSet::new();
    let cwd_scope = if is_cwd_group {
        Some((target_base_path.as_path(), canon_target_base.as_path()))
    } else {
        None
    };
    collect_repo_and_db_candidates(
        engine,
        group_name,
        &group_repo_dir,
        &delegated_subpaths,
        cwd_scope,
        &mut candidates,
        &mut misplaced_rels,
    )?;
    for misplaced_target in misplaced_ancestor_targets {
        if let Ok(rel) = misplaced_target.strip_prefix(&target_base_path) {
            let rel_str = rel.to_string_lossy().to_string();
            if !rel_str.is_empty() && !is_delegated_to_subgroup(&rel_str, &delegated_subpaths) {
                candidates.insert(rel_str.clone());
                misplaced_rels.insert(rel_str);
            }
        }
    }
    collect_os_candidates(
        engine,
        &target_base_path,
        &boundary_dir,
        home_dir,
        in_project_repo,
        &delegated_subpaths,
        &rules,
        &mut candidates,
    )?;
    collect_single_file_rule_candidates(
        &target_base_path,
        &group_repo_dir,
        &delegated_subpaths,
        &rules,
        &mut candidates,
    );

    for rel_path in candidates {
        if is_reserved_dotler_or_git(&rel_path)
            || is_delegated_to_subgroup(&rel_path, &delegated_subpaths)
        {
            continue;
        }
        let target_os_path = target_base_path.join(&rel_path);
        if in_project_repo {
            validate_repo_target_disjointness(
                &engine.repo_dir,
                engine.repo_config.groups.keys().map(String::as_str),
                &target_os_path,
            )?;
        } else if target_os_path.starts_with(&engine.repo_dir) {
            continue;
        }
        let has_misplaced = misplaced_rels.contains(&rel_path);
        if let Some(entry) = build_file_plan(
            engine,
            group_name,
            &group_repo_dir,
            &boundary_dir,
            home_dir,
            &rules,
            rel_path,
            target_os_path,
            has_misplaced,
        )? {
            plans.push(entry);
        }
    }

    Ok(())
}
