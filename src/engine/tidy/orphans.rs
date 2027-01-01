//! Orphan detection, scope filtering, and OS/ledger cleanup for `tidy`.

use std::collections::{BTreeSet, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::path_security::{
    normalize_lexical_path, resolve_with_existing_ancestors, validate_os_target_path_with_home,
};
use crate::config::repo::{
    evaluate_selection, group_matches_filter, group_repo_dir, is_cwd_group_path, is_symlink,
    parse_selection_rules, prune_empty_parent_dirs, split_group_root_and_subpath,
};
use crate::config::state::{DotlerLockGuard, SyncedFileRecord};
use crate::engine::EngineError;
use crate::engine::check::{FileSyncStatus, plan};
use crate::engine::observer::{CommandObserver, PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::status::reconcile::detect_orphan_encrypted_artifact;
use crate::engine::sync::SyncEngine;

use super::planner::PlannedOrphanOp;
use super::{TidyOrphanPolicy, TidyReport};

pub(super) fn plan_orphan_ops(
    engine: &SyncEngine,
    group_filters: &[String],
    lock: &DotlerLockGuard,
    policy: TidyOrphanPolicy,
    all_synced: Vec<SyncedFileRecord>,
    pruned_repo_targets: &HashSet<String>,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<Vec<PlannedOrphanOp>, EngineError> {
    let active_target_paths = collect_active_target_paths(engine, group_filters, lock)?;
    let effective_cwd = engine.effective_cwd()?;
    let canon_cwd = resolve_with_existing_ancestors(&effective_cwd);

    let mut orphan_ops: Vec<PlannedOrphanOp> = Vec::new();
    for rec in all_synced {
        if !group_filters.is_empty()
            && !group_filters
                .iter()
                .any(|g| group_matches_filter(&rec.group_name, g))
        {
            continue;
        }
        if engine.skip_encrypted && should_skip_encrypted_orphan(engine, &rec) {
            continue;
        }
        if is_outside_cwd_orphan_scope(engine, &rec, &effective_cwd, &canon_cwd) {
            continue;
        }
        if pruned_repo_targets.contains(&rec.target_path)
            || active_target_paths.contains(&rec.target_path)
        {
            continue;
        }
        let orphan_path = PathBuf::from(&rec.target_path);
        let group_base =
            resolve_orphan_group_base(engine, &rec.group_name, &rec.relative_path, &orphan_path);
        if policy == TidyOrphanPolicy::PurgeFromOs {
            validate_orphan_purge_boundary(
                &orphan_path,
                &group_base,
                &engine.effective_home_dir(),
            )?;
        }
        let repo_path = group_repo_dir(&engine.repo_dir, &rec.group_name).join(&rec.relative_path);
        let os_action = match policy {
            TidyOrphanPolicy::PurgeFromOs => PlanActionKind::Delete,
            TidyOrphanPolicy::KeepOnOs => PlanActionKind::Untrack,
        };
        preview_entries.push(PlanPreviewEntry {
            group_name: rec.group_name.clone(),
            os_path: orphan_path.clone(),
            os_action,
            repo_path,
            repo_action: PlanActionKind::Okay,
            direction: PlanDirection::PlainToOs,
        });
        orphan_ops.push(PlannedOrphanOp {
            group_name: rec.group_name,
            group_base,
            rel_path: rec.relative_path,
            orphan_path_str: rec.target_path,
            orphan_path,
        });
    }

    Ok(orphan_ops)
}

pub(super) fn execute_orphan_ops(
    engine: &SyncEngine,
    orphan_ops: Vec<PlannedOrphanOp>,
    policy: TidyOrphanPolicy,
    report: &mut TidyReport,
    observer: &mut dyn CommandObserver,
) -> Result<(), EngineError> {
    let home_dir = engine.effective_home_dir();
    for op in orphan_ops {
        if policy == TidyOrphanPolicy::PurgeFromOs {
            validate_orphan_purge_boundary(&op.orphan_path, &op.group_base, &home_dir)?;
            if op.orphan_path.is_file() || is_symlink(&op.orphan_path) {
                remove_file_ignore_not_found(&op.orphan_path)?;
            }
            prune_empty_parent_dirs(&op.orphan_path, &op.group_base);
            engine.state_db.remove_synced_file(&op.orphan_path_str)?;
            report.removed_os_orphans.push(op.orphan_path);
        } else {
            engine.state_db.remove_synced_file(&op.orphan_path_str)?;
            report.untracked_kept_orphans.push(op.orphan_path);
        }
        observer.on_file_progress(&op.group_name, &op.group_base, &op.rel_path, None);
    }
    Ok(())
}

fn validate_orphan_purge_boundary(
    orphan_path: &Path,
    group_base: &Path,
    home_dir: &Path,
) -> Result<(), EngineError> {
    let norm_home = normalize_lexical_path(home_dir);
    let canon_home = fs::canonicalize(home_dir).unwrap_or_else(|_| norm_home.clone());
    let norm_base = normalize_lexical_path(group_base);
    let under_home = norm_base.starts_with(&norm_home) || norm_base.starts_with(&canon_home);

    if under_home {
        validate_os_target_path_with_home(orphan_path, home_dir, home_dir)?;
    } else {
        if is_symlink(group_base) {
            return Err(EngineError::HardBlockedPath {
                path: group_base.to_path_buf(),
                reason: "orphan group base directory cannot be a symbolic link".to_string(),
            });
        }
        if group_base.exists() {
            validate_os_target_path_with_home(orphan_path, group_base, home_dir)?;
        }
    }
    Ok(())
}

fn remove_file_ignore_not_found(path: &Path) -> Result<(), std::io::Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn collect_active_target_paths(
    engine: &SyncEngine,
    group_filters: &[String],
    lock: &DotlerLockGuard,
) -> Result<HashSet<String>, EngineError> {
    let plans = if group_filters.is_empty() {
        plan(engine, None, lock)?
    } else {
        let mut collected = Vec::new();
        let mut seen = BTreeSet::new();
        for g in group_filters {
            if engine
                .repo_config
                .groups
                .keys()
                .any(|k| group_matches_filter(k, g))
            {
                for p in plan(engine, Some(g.as_str()), lock)? {
                    if seen.insert((p.group_name.clone(), p.target_os_path.clone())) {
                        collected.push(p);
                    }
                }
            }
        }
        collected
    };

    Ok(plans
        .iter()
        .filter(|p| {
            p.status != FileSyncStatus::Orphaned
                && !(p.status == FileSyncStatus::MissingLocally && !p.repo_file_path.is_file())
        })
        .map(|p| p.target_os_path.to_string_lossy().to_string())
        .collect())
}

fn should_skip_encrypted_orphan(engine: &SyncEngine, rec: &SyncedFileRecord) -> bool {
    let (owner_group, owner_rel) = if engine.repo_config.groups.contains_key(&rec.group_name) {
        let (g, r) = engine
            .repo_config
            .resolve_owning_group(&rec.group_name, &rec.relative_path);
        (Some(g), r)
    } else {
        let (rec_root, rec_sub_opt) = split_group_root_and_subpath(&rec.group_name);
        if let Some(rec_sub) = rec_sub_opt
            && engine.repo_config.groups.contains_key(rec_root)
        {
            let combined = format!("{rec_sub}/{}", rec.relative_path);
            let (g, r) = engine.repo_config.resolve_owning_group(rec_root, &combined);
            (Some(g), r)
        } else {
            (None, rec.relative_path.clone())
        }
    };
    let expected_vid = engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());
    let (enc_repo_exists, _) = detect_orphan_encrypted_artifact(
        &group_repo_dir(&engine.repo_dir, &rec.group_name),
        &rec.relative_path,
        engine.vault_key,
        expected_vid,
    );
    let rule_is_encrypted = owner_group.is_some_and(|g_name| {
        engine
            .repo_config
            .groups
            .get(g_name)
            .and_then(|group_cfg| parse_selection_rules(&group_cfg.files).ok())
            .is_some_and(|rules| {
                evaluate_selection(&rules, &owner_rel).is_some_and(|m| m.is_encrypted())
            })
    });
    enc_repo_exists || rule_is_encrypted
}

fn is_outside_cwd_orphan_scope(
    engine: &SyncEngine,
    rec: &SyncedFileRecord,
    effective_cwd: &Path,
    canon_cwd: &Path,
) -> bool {
    let (rec_root, _) = split_group_root_and_subpath(&rec.group_name);
    let is_cwd_group = engine
        .repo_config
        .resolve_target_path(&rec.group_name, &engine.devices, &engine.os_info)
        .or_else(|| {
            engine
                .repo_config
                .resolve_target_path(rec_root, &engine.devices, &engine.os_info)
        })
        .is_some_and(|s| is_cwd_group_path(&s));
    if !is_cwd_group {
        return false;
    }
    let rec_path = Path::new(&rec.target_path);
    !rec_path.starts_with(effective_cwd)
        && !resolve_with_existing_ancestors(rec_path).starts_with(canon_cwd)
}

fn resolve_orphan_group_base(
    engine: &SyncEngine,
    group_name: &str,
    relative_path: &str,
    orphan_path: &Path,
) -> PathBuf {
    if let Some(base_str) =
        engine
            .repo_config
            .resolve_target_path(group_name, &engine.devices, &engine.os_info)
    {
        let cfg_base = engine.expand_target_base(&base_str);
        if orphan_path.starts_with(&cfg_base) {
            return cfg_base;
        }
    }

    let rel_comps: Vec<_> = Path::new(relative_path)
        .components()
        .filter(|c| matches!(c, Component::Normal(_)))
        .collect();
    if !rel_comps.is_empty() {
        let mut base = orphan_path.to_path_buf();
        let mut matched = true;
        for comp in rel_comps.into_iter().rev() {
            if base.file_name() == Some(comp.as_os_str()) {
                base.pop();
            } else {
                matched = false;
                break;
            }
        }
        if matched && !base.as_os_str().is_empty() && base.parent().is_some() {
            return base;
        }
    }

    engine.group_base_for(group_name)
}
