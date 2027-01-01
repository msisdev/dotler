//! 3-way synchronization status reconciliation across OS files, repository files, and `state.db`.

mod hash;
mod os_candidates;
pub(crate) mod reconcile;
mod repo_candidates;
#[cfg(test)]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    GroupConfig, group_matches_filter, group_repo_dir, is_cwd_group_path, is_delegated_to_subgroup,
    join_posix_rel, parse_selection_rules, path_to_slash_string, validate_repo_target_disjointness,
};
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::engine::EngineError;
use crate::engine::sync::{SyncEngine, unlock_vault_for_groups};

use os_candidates::{
    collect_os_candidates, collect_single_file_rule_candidates, is_reserved_dotler_or_git,
};
use reconcile::{GroupPlanContext, build_file_plan};
use repo_candidates::{collect_misplaced_ancestor_targets, collect_repo_and_db_candidates};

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
    let vault_key = unlock_vault_for_groups(
        ctx,
        &resolved,
        &group_slice,
        local_cfg.use_keyring,
        ctx.is_interactive,
        false,
    )?;

    let sync_engine = SyncEngine::from_resolved(ctx, &resolved, state_db, vault_key.as_ref());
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

    detect_cross_group_target_collisions(&plans)?;
    plans.sort_by(|a, b| a.target_os_path.cmp(&b.target_os_path));
    Ok(plans)
}

fn detect_cross_group_target_collisions(plans: &[FileActionPlan]) -> Result<(), EngineError> {
    let mut seen_targets: BTreeMap<PathBuf, &str> = BTreeMap::new();
    for p in plans {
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
    Ok(())
}

fn plan_group(
    engine: &SyncEngine,
    group_name: &str,
    group_cfg: &GroupConfig,
    home_dir: &Path,
    misplaced_ancestor_targets: &BTreeSet<PathBuf>,
    plans: &mut Vec<FileActionPlan>,
) -> Result<(), EngineError> {
    let Some(target_base_str) =
        engine
            .repo_config
            .resolve_target_path(group_name, &engine.devices, &engine.os_info)
    else {
        return Ok(());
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

    let plan_ctx = GroupPlanContext {
        engine,
        group_name,
        group_repo_dir: &group_repo_dir,
        target_base_path: &target_base_path,
        boundary_dir: &boundary_dir,
        home_dir,
        in_project_repo,
        delegated_subpaths: &delegated_subpaths,
        rules: &rules,
    };
    let cwd_scope =
        is_cwd_group.then_some((target_base_path.as_path(), canon_target_base.as_path()));
    let (candidates, misplaced_rels) =
        gather_group_candidates(&plan_ctx, cwd_scope, misplaced_ancestor_targets)?;

    for rel_path in candidates {
        if is_reserved_dotler_or_git(&rel_path)
            || is_delegated_to_subgroup(&rel_path, &delegated_subpaths)
        {
            continue;
        }
        let target_os_path = join_posix_rel(&target_base_path, &rel_path);
        if in_project_repo {
            validate_repo_target_disjointness(
                &engine.repo_dir,
                engine.repo_config.groups.keys().map(String::as_str),
                &target_os_path,
            )?;
        } else if target_os_path.starts_with(&engine.repo_dir)
            || resolve_with_existing_ancestors(&target_os_path).starts_with(&canon_repo)
        {
            continue;
        }
        let has_misplaced = misplaced_rels.contains(&rel_path);
        if let Some(entry) = build_file_plan(&plan_ctx, rel_path, target_os_path, has_misplaced)? {
            plans.push(entry);
        }
    }

    Ok(())
}

fn gather_group_candidates(
    plan_ctx: &GroupPlanContext<'_>,
    cwd_scope: Option<(&Path, &Path)>,
    misplaced_ancestor_targets: &BTreeSet<PathBuf>,
) -> Result<(BTreeSet<String>, BTreeSet<String>), EngineError> {
    let mut candidates = BTreeSet::new();
    let mut misplaced_rels = BTreeSet::new();
    collect_repo_and_db_candidates(plan_ctx, cwd_scope, &mut candidates, &mut misplaced_rels)?;
    for misplaced_target in misplaced_ancestor_targets {
        if let Ok(rel) = misplaced_target.strip_prefix(plan_ctx.target_base_path) {
            let rel_str = path_to_slash_string(rel);
            if !rel_str.is_empty()
                && !is_delegated_to_subgroup(&rel_str, plan_ctx.delegated_subpaths)
            {
                candidates.insert(rel_str.clone());
                misplaced_rels.insert(rel_str);
            }
        }
    }
    collect_os_candidates(plan_ctx, &mut candidates)?;
    collect_single_file_rule_candidates(plan_ctx, &mut candidates);
    Ok((candidates, misplaced_rels))
}
