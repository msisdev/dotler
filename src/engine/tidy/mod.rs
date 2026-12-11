//! Repository in-place format reconciliation (`foo` <-> `foo.dotler.enc` / `<token>.dotler.fenc`) and orphan cleanup (`tidy`).

mod planner;
#[cfg(test)]
mod tests;

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs;
use std::path::{Component, Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    evaluate_selection, group_matches_filter, group_repo_dir, is_cwd_group_path, is_symlink,
    parse_selection_rules, prune_empty_parent_dirs, split_group_root_and_subpath,
};
use crate::config::state::{DotlerLockGuard, SyncedFileRecord, write_file_safe};
use crate::core::context::CoreContext;
use crate::core::vault_loader::{
    has_encrypted_repo_files_for_tidy_groups, has_encrypted_rules_for_groups,
    unlock_vault_if_needed,
};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{CONTENT_ENC_SUFFIX, EncryptedFile, FullEncryptedFile};
use crate::engine::EngineError;
use crate::engine::check::{FileSyncStatus, plan};
use crate::engine::observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};
use crate::engine::sync::SyncEngine;

use planner::{
    PlannedOrphanOp, PlannedRepoTidyOp, RepoArtifactKind, RepoTidyKind, plan_repo_tidy_ops,
    summarize_tidy_dry_run,
};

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

    let needs_vault = !ctx.skip_encrypted
        && (has_encrypted_rules_for_groups(&resolved.repo_config, groups)
            || has_encrypted_repo_files_for_tidy_groups(
                &resolved.repo_path,
                &resolved.repo_config,
                groups,
            ));
    let vault_key = if needs_vault {
        unlock_vault_if_needed(
            &resolved.repo_config,
            local_cfg.use_keyring,
            ctx.is_interactive,
            true,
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
    let (repo_ops, pruned_repo_targets) = plan_repo_tidy_ops(
        engine,
        group_filters,
        &synced_by_target,
        dry_run,
        &mut preview_entries,
    )?;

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

    let approved = observer.confirm_plan(&preview_entries, dry_run)?;
    if dry_run {
        return Ok(summarize_tidy_dry_run(&repo_ops, orphan_ops, policy));
    }
    if !approved {
        return Ok(TidyReport::default());
    }

    let mut report = TidyReport::default();
    for op in &repo_ops {
        let len = execute_repo_tidy_op(engine, op, &synced_by_target, &mut report)?;
        observer.on_file_progress(&op.group_name, &op.group_base, &op.rel_path, len);
    }
    execute_orphan_ops(engine, orphan_ops, policy, &mut report, observer);

    if has_tidy_changes(&report) {
        observer.finish_progress();
    }
    Ok(report)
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

fn execute_orphan_ops(
    engine: &SyncEngine,
    orphan_ops: Vec<PlannedOrphanOp>,
    policy: TidyOrphanPolicy,
    report: &mut TidyReport,
    observer: &mut dyn CommandObserver,
) {
    for op in orphan_ops {
        if policy == TidyOrphanPolicy::PurgeFromOs {
            if op.orphan_path.is_file() || is_symlink(&op.orphan_path) {
                let _ = fs::remove_file(&op.orphan_path);
            }
            prune_empty_parent_dirs(&op.orphan_path, &op.group_base);
            report.removed_os_orphans.push(op.orphan_path);
        } else {
            report.untracked_kept_orphans.push(op.orphan_path);
        }
        let _ = engine.state_db.remove_synced_file(&op.orphan_path_str);
        observer.on_file_progress(&op.group_name, &op.group_base, &op.rel_path, None);
    }
}

fn plan_orphan_ops(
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
    let enc_repo_exists = group_repo_dir(&engine.repo_dir, &rec.group_name)
        .join(format!("{}{CONTENT_ENC_SUFFIX}", rec.relative_path))
        .is_file();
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

pub(super) fn require_vault<'a>(
    engine: &SyncEngine<'a>,
    op: &str,
) -> Result<&'a crate::crypto::vault::VaultKey, EngineError> {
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

fn read_tidy_source_plaintext(
    engine: &SyncEngine,
    src_path: &Path,
    src_kind: RepoArtifactKind,
) -> Result<Vec<u8>, EngineError> {
    match src_kind {
        RepoArtifactKind::Plain => Ok(fs::read(src_path)?),
        RepoArtifactKind::ContentEnc => {
            let vault_key = require_vault(engine, "decryption")?;
            let raw = fs::read(src_path)?;
            let enc = EncryptedFile::from_bytes(&raw)?;
            Ok(vault_key.decrypt_file(&enc)?.expose_secret().clone())
        }
        RepoArtifactKind::FullEnc => {
            let vault_key = require_vault(engine, "decryption")?;
            let fname = src_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let raw = fs::read(src_path)?;
            let fenc = FullEncryptedFile::from_bytes(&raw)?;
            let (_, plain) = vault_key.decrypt_full_file(fname, &fenc)?;
            Ok(plain.expose_secret().clone())
        }
    }
}

fn finalize_repo_conversion(
    engine: &SyncEngine,
    op: &PlannedRepoTidyOp,
    src_path: &Path,
    dest_path: &Path,
    synced_by_target: &HashMap<String, SyncedFileRecord>,
) -> Result<(), EngineError> {
    if src_path != dest_path {
        let _ = fs::remove_file(src_path);
        prune_empty_parent_dirs(src_path, &op.prune_stop_dir);
    }
    sync_ledger_group_if_needed(
        engine,
        synced_by_target,
        &op.os_target_str,
        &op.group_name,
        &op.rel_path,
        false,
    )
}

fn execute_repo_tidy_op(
    engine: &SyncEngine,
    op: &PlannedRepoTidyOp,
    synced_by_target: &HashMap<String, SyncedFileRecord>,
    report: &mut TidyReport,
) -> Result<Option<u64>, EngineError> {
    match &op.kind {
        RepoTidyKind::ConvertToContentEnc {
            src_path,
            src_kind,
            enc_path,
        } => {
            let vault_key = require_vault(engine, "encryption")?;
            let plaintext = read_tidy_source_plaintext(engine, src_path, *src_kind)?;
            let len = plaintext.len() as u64;
            let enc = vault_key.encrypt_file(&plaintext)?;
            write_file_safe(enc_path, &enc.to_bytes())?;
            finalize_repo_conversion(engine, op, src_path, enc_path, synced_by_target)?;
            report.encrypted_in_repo += 1;
            Ok(Some(len))
        }
        RepoTidyKind::ConvertToFullEnc {
            src_path,
            src_kind,
            clean_rel,
            fenc_path,
        } => {
            let vault_key = require_vault(engine, "encryption")?;
            let plaintext = read_tidy_source_plaintext(engine, src_path, *src_kind)?;
            let len = plaintext.len() as u64;
            let (_, fenc) = vault_key.encrypt_full_file(clean_rel, &plaintext)?;
            write_file_safe(fenc_path, &fenc.to_bytes())?;
            finalize_repo_conversion(engine, op, src_path, fenc_path, synced_by_target)?;
            report.encrypted_in_repo += 1;
            Ok(Some(len))
        }
        RepoTidyKind::Decrypt {
            enc_path,
            src_kind,
            plain_path,
        } => {
            let decrypted = read_tidy_source_plaintext(engine, enc_path, *src_kind)?;
            let len = decrypted.len() as u64;
            write_file_safe(plain_path, &decrypted)?;
            finalize_repo_conversion(engine, op, enc_path, plain_path, synced_by_target)?;
            report.decrypted_in_repo += 1;
            Ok(Some(len))
        }
        RepoTidyKind::RemoveExcluded { repo_path } => {
            let _ = fs::remove_file(repo_path);
            prune_empty_parent_dirs(repo_path, &op.prune_stop_dir);
            report.removed_from_repo += 1;
            Ok(None)
        }
        RepoTidyKind::RemoveDeleted {
            repo_path,
            target_path_str,
        } => {
            if repo_path.is_file() {
                fs::remove_file(repo_path)?;
            }
            prune_empty_parent_dirs(repo_path, &op.prune_stop_dir);
            engine.state_db.remove_synced_file(target_path_str)?;
            report.removed_from_repo += 1;
            Ok(None)
        }
    }
}
