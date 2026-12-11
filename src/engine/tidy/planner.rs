//! Repository scan, operation planning, preview generation, and dry-run summarization for `tidy`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{
    SelectionMode, evaluate_selection, group_matches_filter, group_repo_dir,
    is_delegated_to_subgroup, is_symlink, parse_selection_rules, split_group_root_and_subpath,
    validate_dir_no_symlinks, validate_rule_pattern,
};
use crate::config::state::{SyncedFileRecord, TMP_FILE_PREFIX};
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIX, is_full_enc_name,
    is_legacy_dotler_archive_bytes, parse_legacy_fenc_filename_stem, strip_content_enc_suffix,
};
use crate::engine::EngineError;
use crate::engine::observer::{PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::sync::SyncEngine;

use super::{TidyOrphanPolicy, TidyReport, require_vault, sync_ledger_group_if_needed};

pub(super) struct PlannedRepoTidyOp {
    pub(super) group_name: String,
    pub(super) group_base: PathBuf,
    pub(super) prune_stop_dir: PathBuf,
    pub(super) rel_path: String,
    pub(super) os_target_str: String,
    pub(super) kind: RepoTidyKind,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum RepoArtifactKind {
    Plain,
    ContentEnc,
    FullEnc,
}

pub(super) enum RepoTidyKind {
    ConvertToContentEnc {
        src_path: PathBuf,
        src_kind: RepoArtifactKind,
        enc_path: PathBuf,
    },
    ConvertToFullEnc {
        src_path: PathBuf,
        src_kind: RepoArtifactKind,
        clean_rel: String,
        fenc_path: PathBuf,
    },
    Decrypt {
        enc_path: PathBuf,
        src_kind: RepoArtifactKind,
        plain_path: PathBuf,
    },
    RemoveExcluded {
        repo_path: PathBuf,
    },
    RemoveDeleted {
        repo_path: PathBuf,
        target_path_str: String,
    },
}

pub(super) struct PlannedOrphanOp {
    pub(super) group_name: String,
    pub(super) group_base: PathBuf,
    pub(super) rel_path: String,
    pub(super) orphan_path_str: String,
    pub(super) orphan_path: PathBuf,
}

struct RepoTidyPlanState<'a> {
    engine: &'a SyncEngine<'a>,
    group_filters: &'a [String],
    synced_by_target: &'a HashMap<String, SyncedFileRecord>,
    dry_run: bool,
    preview_entries: &'a mut Vec<PlanPreviewEntry>,
    repo_ops: Vec<PlannedRepoTidyOp>,
    pruned_repo_targets: HashSet<String>,
}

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

/// Scans repository groups to plan format conversions, hierarchical relocations, and deleted/excluded pruning.
pub(super) fn plan_repo_tidy_ops(
    engine: &SyncEngine,
    group_filters: &[String],
    synced_by_target: &HashMap<String, SyncedFileRecord>,
    dry_run: bool,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<(Vec<PlannedRepoTidyOp>, HashSet<String>), EngineError> {
    let mut state = RepoTidyPlanState {
        engine,
        group_filters,
        synced_by_target,
        dry_run,
        preview_entries,
        repo_ops: Vec::new(),
        pruned_repo_targets: HashSet::new(),
    };
    let expected_vid = engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());

    for scan_group_name in engine.repo_config.groups.keys() {
        if !group_filters.is_empty()
            && !group_filters.iter().any(|f| {
                group_matches_filter(scan_group_name, f) || group_matches_filter(f, scan_group_name)
            })
        {
            continue;
        }

        let scan_group_repo_dir = group_repo_dir(&engine.repo_dir, scan_group_name);
        validate_dir_no_symlinks(&scan_group_repo_dir)?;
        if !scan_group_repo_dir.is_dir() {
            continue;
        }
        let delegated_subpaths = engine.repo_config.descendant_subpaths(scan_group_name);

        for entry in WalkDir::new(&scan_group_repo_dir)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                !e.path()
                    .strip_prefix(&scan_group_repo_dir)
                    .is_ok_and(|rel| {
                        is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated_subpaths)
                    })
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let file_name = entry.file_name().to_string_lossy();
            if file_name.starts_with(TMP_FILE_PREFIX) {
                continue;
            }
            let Ok(rel) = entry.path().strip_prefix(&scan_group_repo_dir) else {
                continue;
            };
            plan_repo_file_entry(
                &mut state,
                scan_group_name,
                &scan_group_repo_dir,
                entry.path(),
                rel,
                &file_name,
                expected_vid,
            )?;
        }
    }

    Ok((state.repo_ops, state.pruned_repo_targets))
}

fn classify_repo_artifact(
    engine: &SyncEngine,
    path: &Path,
    rel: &Path,
    file_name: &str,
    expected_vid: Option<&str>,
) -> Result<Option<(RepoArtifactKind, String)>, EngineError> {
    let rel_str = rel.to_string_lossy().to_string();
    let prepend_nested_parent = |dec_rel: String| -> String {
        match rel.parent() {
            Some(p) if !p.as_os_str().is_empty() => {
                format!("{}/{dec_rel}", p.to_string_lossy())
            }
            _ => dec_rel,
        }
    };

    if is_full_enc_name(&rel_str) {
        if engine.skip_encrypted {
            return Ok(None);
        }
        let vault_key = require_vault(engine, "decryption")?;
        let raw_bytes = fs::read(path)?;
        let fenc = FullEncryptedFile::from_bytes(&raw_bytes)?;
        let (dec_rel, _) = vault_key.decrypt_full_file(file_name, &fenc)?;
        validate_rule_pattern(&dec_rel)?;
        return Ok(Some((
            RepoArtifactKind::FullEnc,
            prepend_nested_parent(dec_rel),
        )));
    }
    if let Some(stripped) = strip_content_enc_suffix(&rel_str) {
        if engine.skip_encrypted {
            return Ok(None);
        }
        return Ok(Some((RepoArtifactKind::ContentEnc, stripped.to_string())));
    }
    if parse_legacy_fenc_filename_stem(file_name).is_some() {
        let raw_bytes = fs::read(path)?;
        if is_legacy_dotler_archive_bytes(&raw_bytes, expected_vid) {
            if engine.skip_encrypted {
                return Ok(None);
            }
            let vault_key = require_vault(engine, "decryption")?;
            let fenc = FullEncryptedFile::from_bytes(&raw_bytes)?;
            let (dec_rel, _) = vault_key.decrypt_full_file(file_name, &fenc)?;
            validate_rule_pattern(&dec_rel)?;
            return Ok(Some((
                RepoArtifactKind::FullEnc,
                prepend_nested_parent(dec_rel),
            )));
        }
        return Ok(Some((RepoArtifactKind::Plain, rel_str)));
    }
    if let Some(stripped) = rel_str.strip_suffix(LEGACY_CONTENT_ENC_SUFFIX) {
        let raw_bytes = fs::read(path)?;
        if is_legacy_dotler_archive_bytes(&raw_bytes, expected_vid) {
            if engine.skip_encrypted {
                return Ok(None);
            }
            return Ok(Some((RepoArtifactKind::ContentEnc, stripped.to_string())));
        }
        return Ok(Some((RepoArtifactKind::Plain, rel_str)));
    }
    Ok(Some((RepoArtifactKind::Plain, rel_str)))
}

fn plan_repo_file_entry(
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

    let os_path = group_base.join(&clean_rel_owned);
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
        push_repo_preview(
            state.preview_entries,
            entry.owner_group,
            entry.os_path,
            entry.path,
            PlanActionKind::Delete,
            direction,
        );
        state.repo_ops.push(PlannedRepoTidyOp {
            group_name: entry.owner_group.to_string(),
            group_base: entry.group_base,
            prune_stop_dir: entry.scan_group_repo_dir.to_path_buf(),
            rel_path: entry.clean_rel,
            os_target_str: entry.os_path_str.clone(),
            kind: RepoTidyKind::RemoveDeleted {
                repo_path: entry.path.to_path_buf(),
                target_path_str: entry.os_path_str.clone(),
            },
        });
        state.pruned_repo_targets.insert(entry.os_path_str);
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
                push_repo_preview(
                    state.preview_entries,
                    entry.owner_group,
                    entry.os_path,
                    &fenc_path,
                    PlanActionKind::Overwrite,
                    PlanDirection::EncryptToRepo,
                );
                state.repo_ops.push(PlannedRepoTidyOp {
                    group_name: entry.owner_group.to_string(),
                    group_base: entry.group_base,
                    prune_stop_dir: entry.scan_group_repo_dir.to_path_buf(),
                    rel_path: entry.clean_rel.clone(),
                    os_target_str: entry.os_path_str,
                    kind: RepoTidyKind::ConvertToFullEnc {
                        src_path: entry.path.to_path_buf(),
                        src_kind: entry.src_kind,
                        clean_rel: entry.clean_rel,
                        fenc_path,
                    },
                });
            }
        }
        Some(m) if m.is_content_encrypted() => {
            let enc_path = entry
                .owner_repo_dir
                .join(format!("{}{CONTENT_ENC_SUFFIX}", entry.clean_rel));
            if entry.src_kind == RepoArtifactKind::ContentEnc && entry.path == enc_path {
                record_noop_repo_entry(state, entry, PlanDirection::EncryptToRepo)?;
            } else {
                require_vault(state.engine, "encryption")?;
                push_repo_preview(
                    state.preview_entries,
                    entry.owner_group,
                    entry.os_path,
                    &enc_path,
                    PlanActionKind::Overwrite,
                    PlanDirection::EncryptToRepo,
                );
                state.repo_ops.push(PlannedRepoTidyOp {
                    group_name: entry.owner_group.to_string(),
                    group_base: entry.group_base,
                    prune_stop_dir: entry.scan_group_repo_dir.to_path_buf(),
                    rel_path: entry.clean_rel,
                    os_target_str: entry.os_path_str,
                    kind: RepoTidyKind::ConvertToContentEnc {
                        src_path: entry.path.to_path_buf(),
                        src_kind: entry.src_kind,
                        enc_path,
                    },
                });
            }
        }
        Some(m) if m.is_included() => {
            let plain_path = entry.owner_repo_dir.join(&entry.clean_rel);
            if is_enc_artifact || entry.path != plain_path {
                if is_enc_artifact {
                    require_vault(state.engine, "decryption")?;
                }
                push_repo_preview(
                    state.preview_entries,
                    entry.owner_group,
                    entry.os_path,
                    &plain_path,
                    PlanActionKind::Overwrite,
                    PlanDirection::DecryptInRepo,
                );
                state.repo_ops.push(PlannedRepoTidyOp {
                    group_name: entry.owner_group.to_string(),
                    group_base: entry.group_base,
                    prune_stop_dir: entry.scan_group_repo_dir.to_path_buf(),
                    rel_path: entry.clean_rel,
                    os_target_str: entry.os_path_str,
                    kind: RepoTidyKind::Decrypt {
                        enc_path: entry.path.to_path_buf(),
                        src_kind: entry.src_kind,
                        plain_path,
                    },
                });
            } else {
                record_noop_repo_entry(state, entry, PlanDirection::PlainToRepo)?;
            }
        }
        _ => {
            push_repo_preview(
                state.preview_entries,
                entry.owner_group,
                entry.os_path,
                entry.path,
                PlanActionKind::Delete,
                PlanDirection::PlainToRepo,
            );
            state.repo_ops.push(PlannedRepoTidyOp {
                group_name: entry.owner_group.to_string(),
                group_base: entry.group_base,
                prune_stop_dir: entry.scan_group_repo_dir.to_path_buf(),
                rel_path: entry.clean_rel,
                os_target_str: entry.os_path_str,
                kind: RepoTidyKind::RemoveExcluded {
                    repo_path: entry.path.to_path_buf(),
                },
            });
        }
    }
    Ok(())
}

fn record_noop_repo_entry(
    state: &mut RepoTidyPlanState<'_>,
    entry: ResolvedRepoEntry<'_>,
    direction: PlanDirection,
) -> Result<(), EngineError> {
    sync_ledger_group_if_needed(
        state.engine,
        state.synced_by_target,
        &entry.os_path_str,
        entry.owner_group,
        &entry.clean_rel,
        state.dry_run,
    )?;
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

pub(super) fn summarize_tidy_dry_run(
    repo_ops: &[PlannedRepoTidyOp],
    orphan_ops: Vec<PlannedOrphanOp>,
    policy: TidyOrphanPolicy,
) -> TidyReport {
    let mut sim = TidyReport::default();
    for op in repo_ops {
        match op.kind {
            RepoTidyKind::ConvertToContentEnc { .. } | RepoTidyKind::ConvertToFullEnc { .. } => {
                sim.encrypted_in_repo += 1
            }
            RepoTidyKind::Decrypt { .. } => sim.decrypted_in_repo += 1,
            RepoTidyKind::RemoveExcluded { .. } | RepoTidyKind::RemoveDeleted { .. } => {
                sim.removed_from_repo += 1
            }
        }
    }
    for op in orphan_ops {
        if policy == TidyOrphanPolicy::PurgeFromOs {
            sim.removed_os_orphans.push(op.orphan_path);
        } else {
            sim.untracked_kept_orphans.push(op.orphan_path);
        }
    }
    sim
}
