//! Repository in-place format reconciliation (`foo` <-> `foo.e.dotler` / `<token>.ee.dotler`) and orphan cleanup (`tidy`).

mod execute;
#[cfg(test)]
mod orphan_tests;
mod orphans;
mod planner;
mod reconcile;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::repo::group_matches_filter;
use crate::config::state::{DotlerLockGuard, SyncedFileRecord};
use crate::core::context::CoreContext;
use crate::crypto::vault::VaultKey;
use crate::engine::EngineError;
use crate::engine::observer::{CommandObserver, NoopObserver, PlanPreviewEntry};
use crate::engine::sync::{SyncEngine, unlock_vault_for_groups};

use execute::execute_repo_tidy_op;
use orphans::{execute_orphan_ops, plan_orphan_ops};
use planner::{plan_repo_tidy_ops, summarize_tidy_dry_run};

/// Policy governing how `dotler tidy` handles orphaned files on the OS filesystem.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum TidyOrphanPolicy {
    #[default]
    KeepOnOs,
    PurgeFromOs,
}

/// Summary report returned by `tidy` operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct TidyReport {
    pub encrypted_in_repo: usize,
    pub decrypted_in_repo: usize,
    pub removed_from_repo: usize,
    pub removed_os_orphans: Vec<PathBuf>,
    pub untracked_kept_orphans: Vec<PathBuf>,
}

/// Unified `tidy` command entry point shared by CLI (`dotler tidy`) and MCP (`dotler_tidy`).
pub fn run_tidy(
    ctx: &CoreContext,
    groups: &[String],
    policy: TidyOrphanPolicy,
    dry_run: bool,
    lock: &DotlerLockGuard,
    observer: &mut dyn CommandObserver,
) -> Result<TidyReport, EngineError> {
    let local_cfg = ctx.local_config.get()?;
    let resolved = ctx.resolve_repo()?;
    let state_db = ctx.state_db.get()?;
    let vault_key =
        unlock_vault_for_groups(ctx, &resolved, groups, local_cfg.use_keyring, true, true)?;
    let sync_engine = SyncEngine::from_resolved(ctx, &resolved, state_db, vault_key.as_ref());

    tidy_groups_with_observer(&sync_engine, groups, lock, policy, dry_run, observer)
}

/// Runs repository format reconciliation and orphan cleanup with a [`CommandObserver`].
pub fn tidy_groups_with_observer(
    engine: &SyncEngine,
    group_filters: &[String],
    lock: &DotlerLockGuard,
    policy: TidyOrphanPolicy,
    dry_run: bool,
    observer: &mut dyn CommandObserver,
) -> Result<TidyReport, EngineError> {
    let all_synced = engine
        .state_db
        .list_synced_files(Some(&engine.repo_label))?;

    validate_tidy_group_filters(engine, group_filters, &all_synced)?;

    let mut preview_entries: Vec<PlanPreviewEntry> = Vec::new();
    let synced_by_target: HashMap<String, SyncedFileRecord> = all_synced
        .iter()
        .map(|r| (r.target_path.clone(), r.clone()))
        .collect();

    // 1. Scan repository groups for format reconciliation, hierarchical relocation, and deleted files
    let plan_output = plan_repo_tidy_ops(
        engine,
        group_filters,
        &synced_by_target,
        dry_run,
        &mut preview_entries,
    )?;
    let repo_ops = plan_output.repo_ops;
    let pruned_repo_targets = plan_output.pruned_repo_targets;
    let deferred_ledger_syncs = plan_output.deferred_ledger_syncs;

    // 2. Plan orphan cleanup from `synced_files`
    let orphan_ops = plan_orphan_ops(
        engine,
        group_filters,
        lock,
        policy,
        all_synced,
        &pruned_repo_targets,
        &mut preview_entries,
    )?;

    let has_pending_file_ops = !repo_ops.is_empty() || !orphan_ops.is_empty();
    let approved = observer.confirm_plan(&preview_entries, dry_run)?;
    if dry_run {
        return Ok(summarize_tidy_dry_run(&repo_ops, orphan_ops, policy));
    }
    if !approved {
        if !has_pending_file_ops {
            for sync in &deferred_ledger_syncs {
                sync_ledger_group_if_needed(
                    engine,
                    &synced_by_target,
                    &sync.os_target_str,
                    &sync.owner_group,
                    &sync.clean_rel,
                    false,
                )?;
            }
        }
        return Ok(TidyReport::default());
    }

    for sync in &deferred_ledger_syncs {
        sync_ledger_group_if_needed(
            engine,
            &synced_by_target,
            &sync.os_target_str,
            &sync.owner_group,
            &sync.clean_rel,
            false,
        )?;
    }

    let mut report = TidyReport::default();
    for op in &repo_ops {
        let len = execute_repo_tidy_op(engine, op, &synced_by_target, &mut report)?;
        observer.on_file_progress(&op.group_name, &op.group_base, &op.rel_path, len);
    }
    execute_orphan_ops(engine, orphan_ops, policy, &mut report, observer)?;

    if has_tidy_changes(&report) {
        observer.finish_progress();
    }
    Ok(report)
}

/// Runs `tidy` for an optional single group filter using [`NoopObserver`].
pub fn tidy(
    engine: &SyncEngine,
    group_filter: Option<&str>,
    lock: &DotlerLockGuard,
    policy: TidyOrphanPolicy,
    dry_run: bool,
) -> Result<TidyReport, EngineError> {
    let filters: Vec<String> = group_filter.into_iter().map(str::to_string).collect();
    tidy_groups(engine, &filters, lock, policy, dry_run)
}

/// Runs `tidy` for zero, one, or multiple group filters using [`NoopObserver`].
pub fn tidy_groups(
    engine: &SyncEngine,
    group_filters: &[String],
    lock: &DotlerLockGuard,
    policy: TidyOrphanPolicy,
    dry_run: bool,
) -> Result<TidyReport, EngineError> {
    let mut obs = NoopObserver;
    tidy_groups_with_observer(engine, group_filters, lock, policy, dry_run, &mut obs)
}

fn validate_tidy_group_filters(
    engine: &SyncEngine,
    group_filters: &[String],
    all_synced: &[SyncedFileRecord],
) -> Result<(), EngineError> {
    for filter in group_filters {
        let exists_in_repo = engine
            .repo_config
            .groups
            .keys()
            .any(|g| group_matches_filter(g, filter));
        let exists_in_db = all_synced
            .iter()
            .any(|r| group_matches_filter(&r.group_name, filter));
        if !exists_in_repo && !exists_in_db {
            return Err(EngineError::GroupNotFound {
                group: filter.clone(),
                available: engine.repo_config.groups.keys().cloned().collect(),
            });
        }
    }
    Ok(())
}

fn has_tidy_changes(report: &TidyReport) -> bool {
    report.encrypted_in_repo > 0
        || report.decrypted_in_repo > 0
        || report.removed_from_repo > 0
        || !report.removed_os_orphans.is_empty()
        || !report.untracked_kept_orphans.is_empty()
}

pub(super) fn require_vault<'a>(
    engine: &SyncEngine<'a>,
    op: &str,
) -> Result<&'a VaultKey, EngineError> {
    engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
        reason: format!("vault key required for tidy in-repo {op}"),
    })
}

pub(super) fn sync_ledger_group_if_needed(
    engine: &SyncEngine,
    synced_by_target: &HashMap<String, SyncedFileRecord>,
    os_target_str: &str,
    owner_group: &str,
    clean_rel: &str,
    dry_run: bool,
) -> Result<(), EngineError> {
    if dry_run {
        return Ok(());
    }
    if let Some(rec) = synced_by_target.get(os_target_str)
        && (rec.group_name != owner_group || rec.relative_path != clean_rel)
    {
        let mut updated = rec.clone();
        updated.group_name = owner_group.to_string();
        updated.relative_path = clean_rel.to_string();
        engine.state_db.upsert_synced_file(&updated)?;
    }
    Ok(())
}
