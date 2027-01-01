//! Per-file repository format reconciliation and preview generation for `tidy`.

use std::path::{Path, PathBuf};

use crate::config::repo::{
    SelectionMode, evaluate_selection, group_matches_filter, group_repo_dir, is_symlink,
    join_posix_rel, parse_selection_rules, split_group_root_and_subpath,
};
use crate::crypto::vault::CONTENT_ENC_SUFFIX;
use crate::engine::EngineError;
use crate::engine::observer::{PlanActionKind, PlanDirection, PlanPreviewEntry};

use super::planner::{
    DeferredLedgerSync, PlannedRepoTidyOp, RepoArtifactKind, RepoTidyKind, RepoTidyPlanState,
    classify_repo_artifact,
};
use super::require_vault;

struct ResolvedRepoEntry<'a> {
    path: &'a Path,
    scan_group_repo_dir: &'a Path,
    owner_group: &'a str,
    owner_repo_dir: PathBuf,
    group_base: PathBuf,
    clean_rel: String,
    os_path: PathBuf,
    os_path_str: String,
    src_kind: RepoArtifactKind,
}

pub(super) fn plan_repo_file_entry(
    state: &mut RepoTidyPlanState<'_>,
    scan_group_name: &str,
    scan_group_repo_dir: &Path,
    path: &Path,
    rel: &Path,
    file_name: &str,
    expected_vid: Option<&str>,
) -> Result<(), EngineError> {
    let Some((src_kind, scan_rel_owned)) =
        classify_repo_artifact(state.engine, path, rel, file_name, expected_vid)?
    else {
        return Ok(());
    };

    let (owner_group, clean_rel_owned) = state
        .engine
        .repo_config
        .resolve_owning_group(scan_group_name, &scan_rel_owned);
    if !state.group_filters.is_empty()
        && !state
            .group_filters
            .iter()
            .any(|f| group_matches_filter(owner_group, f))
    {
        return Ok(());
    }
    let owner_cfg = &state.engine.repo_config.groups[owner_group];
    let owner_repo_dir = group_repo_dir(&state.engine.repo_dir, owner_group);
    let resolved_target_base = state
        .engine
        .repo_config
        .resolve_target_path(owner_group, &state.engine.devices, &state.engine.os_info)
        .map(|s| state.engine.expand_target_base_checked(&s))
        .transpose()?;
    let group_base = resolved_target_base
        .as_ref()
        .map(|(b, _)| b.clone())
        .unwrap_or_else(|| state.engine.effective_home_dir());
    let rules = parse_selection_rules(&owner_cfg.files)?;

    let os_path = join_posix_rel(&group_base, &clean_rel_owned);
    let os_path_str = os_path.to_string_lossy().to_string();
    let has_matching_sync_record = state.synced_by_target.get(&os_path_str).is_some_and(|rec| {
        let (rec_root, _) = split_group_root_and_subpath(&rec.group_name);
        let (own_root, _) = split_group_root_and_subpath(owner_group);
        rec_root == own_root
    });
    let mode = evaluate_selection(&rules, &clean_rel_owned);
    if state.engine.skip_encrypted && mode.is_some_and(|m| m.is_encrypted()) {
        return Ok(());
    }

    let entry = ResolvedRepoEntry {
        path,
        scan_group_repo_dir,
        owner_group,
        owner_repo_dir,
        group_base,
        clean_rel: clean_rel_owned,
        os_path,
        os_path_str,
        src_kind,
    };

    if mode.is_some_and(|m| m.is_included())
        && resolved_target_base.is_some()
        && !entry.os_path.exists()
        && !is_symlink(&entry.os_path)
        && has_matching_sync_record
    {
        let direction = if entry.src_kind != RepoArtifactKind::Plain {
            PlanDirection::EncryptToRepo
        } else {
            PlanDirection::PlainToRepo
        };
        let target_path_str = entry.os_path_str.clone();
        let repo_path = entry.path.to_path_buf();
        state.pruned_repo_targets.insert(target_path_str.clone());
        queue_repo_op(
            state,
            entry,
            &repo_path,
            PlanActionKind::Delete,
            direction,
            RepoTidyKind::RemoveDeleted {
                repo_path: repo_path.clone(),
                target_path_str,
            },
        );
        return Ok(());
    }

    plan_mode_reconciliation(state, entry, mode)
}

fn plan_mode_reconciliation(
    state: &mut RepoTidyPlanState<'_>,
    entry: ResolvedRepoEntry<'_>,
    mode: Option<SelectionMode>,
) -> Result<(), EngineError> {
    let is_enc_artifact = entry.src_kind != RepoArtifactKind::Plain;
    match mode {
        Some(m) if m.is_full_encrypted() => {
            let vault_key = require_vault(state.engine, "encryption")?;
            let fenc_path = entry
                .owner_repo_dir
                .join(vault_key.derive_full_enc_filename(&entry.clean_rel));
            if entry.src_kind == RepoArtifactKind::FullEnc && entry.path == fenc_path {
                record_noop_repo_entry(state, entry, PlanDirection::EncryptToRepo)?;
            } else {
                let kind = RepoTidyKind::ConvertToFullEnc {
                    src_path: entry.path.to_path_buf(),
                    src_kind: entry.src_kind,
                    clean_rel: entry.clean_rel.clone(),
                    fenc_path: fenc_path.clone(),
                };
                queue_repo_op(
                    state,
                    entry,
                    &fenc_path,
                    PlanActionKind::Overwrite,
                    PlanDirection::EncryptToRepo,
                    kind,
                );
            }
        }
        Some(m) if m.is_content_encrypted() => {
            let enc_path = join_posix_rel(
                &entry.owner_repo_dir,
                &format!("{}{CONTENT_ENC_SUFFIX}", entry.clean_rel),
            );
            if entry.src_kind == RepoArtifactKind::ContentEnc && entry.path == enc_path {
                record_noop_repo_entry(state, entry, PlanDirection::EncryptToRepo)?;
            } else {
                require_vault(state.engine, "encryption")?;
                let kind = RepoTidyKind::ConvertToContentEnc {
                    src_path: entry.path.to_path_buf(),
                    src_kind: entry.src_kind,
                    enc_path: enc_path.clone(),
                };
                queue_repo_op(
                    state,
                    entry,
                    &enc_path,
                    PlanActionKind::Overwrite,
                    PlanDirection::EncryptToRepo,
                    kind,
                );
            }
        }
        Some(m) if m.is_included() => {
            let plain_path = join_posix_rel(&entry.owner_repo_dir, &entry.clean_rel);
            if is_enc_artifact || entry.path != plain_path {
                if is_enc_artifact {
                    require_vault(state.engine, "decryption")?;
                }
                let kind = RepoTidyKind::Decrypt {
                    enc_path: entry.path.to_path_buf(),
                    src_kind: entry.src_kind,
                    plain_path: plain_path.clone(),
                };
                queue_repo_op(
                    state,
                    entry,
                    &plain_path,
                    PlanActionKind::Overwrite,
                    PlanDirection::DecryptInRepo,
                    kind,
                );
            } else {
                record_noop_repo_entry(state, entry, PlanDirection::PlainToRepo)?;
            }
        }
        _ => {
            let repo_path = entry.path.to_path_buf();
            queue_repo_op(
                state,
                entry,
                &repo_path,
                PlanActionKind::Delete,
                PlanDirection::PlainToRepo,
                RepoTidyKind::RemoveExcluded {
                    repo_path: repo_path.clone(),
                },
            );
        }
    }
    Ok(())
}

fn queue_repo_op(
    state: &mut RepoTidyPlanState<'_>,
    entry: ResolvedRepoEntry<'_>,
    preview_repo_path: &Path,
    repo_action: PlanActionKind,
    direction: PlanDirection,
    kind: RepoTidyKind,
) {
    push_repo_preview(
        state.preview_entries,
        entry.owner_group,
        entry.os_path,
        preview_repo_path,
        repo_action,
        direction,
    );
    state.repo_ops.push(PlannedRepoTidyOp {
        group_name: entry.owner_group.to_string(),
        group_base: entry.group_base,
        prune_stop_dir: entry.scan_group_repo_dir.to_path_buf(),
        rel_path: entry.clean_rel,
        os_target_str: entry.os_path_str,
        kind,
    });
}

fn record_noop_repo_entry(
    state: &mut RepoTidyPlanState<'_>,
    entry: ResolvedRepoEntry<'_>,
    direction: PlanDirection,
) -> Result<(), EngineError> {
    if !state.dry_run {
        state.deferred_ledger_syncs.push(DeferredLedgerSync {
            os_target_str: entry.os_path_str,
            owner_group: entry.owner_group.to_string(),
            clean_rel: entry.clean_rel,
        });
    }
    push_repo_preview(
        state.preview_entries,
        entry.owner_group,
        entry.os_path,
        entry.path,
        PlanActionKind::Okay,
        direction,
    );
    Ok(())
}

fn push_repo_preview(
    entries: &mut Vec<PlanPreviewEntry>,
    group_name: &str,
    os_path: PathBuf,
    repo_path: &Path,
    repo_action: PlanActionKind,
    direction: PlanDirection,
) {
    entries.push(PlanPreviewEntry {
        group_name: group_name.to_string(),
        os_path,
        os_action: PlanActionKind::Okay,
        repo_path: repo_path.to_path_buf(),
        repo_action,
        direction,
    });
}
