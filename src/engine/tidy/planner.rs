//! Repository walk, artifact classification, planning types, and dry-run summarization for `tidy`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{
    group_matches_filter, group_repo_dir, is_delegated_to_subgroup, path_to_slash_string,
    validate_dir_no_symlinks, validate_rule_pattern,
};
use crate::config::state::{SyncedFileRecord, TMP_FILE_PREFIX};
use crate::crypto::vault::{
    FullEncryptedFile, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem, strip_content_enc_suffix, strip_legacy_content_enc_suffix,
};
use crate::engine::EngineError;
use crate::engine::observer::PlanPreviewEntry;
use crate::engine::sync::SyncEngine;

use super::reconcile::plan_repo_file_entry;
use super::{TidyOrphanPolicy, TidyReport, require_vault};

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

pub(super) struct DeferredLedgerSync {
    pub(super) os_target_str: String,
    pub(super) owner_group: String,
    pub(super) clean_rel: String,
}

pub(super) struct RepoTidyPlanOutput {
    pub(super) repo_ops: Vec<PlannedRepoTidyOp>,
    pub(super) pruned_repo_targets: HashSet<String>,
    pub(super) deferred_ledger_syncs: Vec<DeferredLedgerSync>,
}

pub(super) struct RepoTidyPlanState<'a> {
    pub(super) engine: &'a SyncEngine<'a>,
    pub(super) group_filters: &'a [String],
    pub(super) synced_by_target: &'a HashMap<String, SyncedFileRecord>,
    pub(super) dry_run: bool,
    pub(super) preview_entries: &'a mut Vec<PlanPreviewEntry>,
    pub(super) repo_ops: Vec<PlannedRepoTidyOp>,
    pub(super) pruned_repo_targets: HashSet<String>,
    pub(super) deferred_ledger_syncs: Vec<DeferredLedgerSync>,
}

/// Scans repository groups to plan format conversions, hierarchical relocations, and deleted/excluded pruning.
pub(super) fn plan_repo_tidy_ops(
    engine: &SyncEngine,
    group_filters: &[String],
    synced_by_target: &HashMap<String, SyncedFileRecord>,
    dry_run: bool,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<RepoTidyPlanOutput, EngineError> {
    let mut state = RepoTidyPlanState {
        engine,
        group_filters,
        synced_by_target,
        dry_run,
        preview_entries,
        repo_ops: Vec::new(),
        pruned_repo_targets: HashSet::new(),
        deferred_ledger_syncs: Vec::new(),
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
                        is_delegated_to_subgroup(&path_to_slash_string(rel), &delegated_subpaths)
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

    Ok(RepoTidyPlanOutput {
        repo_ops: state.repo_ops,
        pruned_repo_targets: state.pruned_repo_targets,
        deferred_ledger_syncs: state.deferred_ledger_syncs,
    })
}

pub(super) fn classify_repo_artifact(
    engine: &SyncEngine,
    path: &Path,
    rel: &Path,
    file_name: &str,
    expected_vid: Option<&str>,
) -> Result<Option<(RepoArtifactKind, String)>, EngineError> {
    let rel_str = path_to_slash_string(rel);

    if is_full_enc_name(&rel_str) {
        return decrypt_fenc_rel(engine, path, rel, file_name, None);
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
            return decrypt_fenc_rel(engine, path, rel, file_name, Some(&raw_bytes));
        }
        return Ok(Some((RepoArtifactKind::Plain, rel_str)));
    }
    if let Some(stripped) = strip_legacy_content_enc_suffix(&rel_str) {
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

fn decrypt_fenc_rel(
    engine: &SyncEngine,
    path: &Path,
    rel: &Path,
    file_name: &str,
    preloaded: Option<&[u8]>,
) -> Result<Option<(RepoArtifactKind, String)>, EngineError> {
    if engine.skip_encrypted {
        return Ok(None);
    }
    let vault_key = require_vault(engine, "decryption")?;
    let owned_bytes;
    let raw_bytes = match preloaded {
        Some(bytes) => bytes,
        None => {
            owned_bytes = fs::read(path)?;
            &owned_bytes
        }
    };
    let fenc = FullEncryptedFile::from_bytes(raw_bytes)?;
    let (dec_rel, _) = vault_key.decrypt_full_file(file_name, &fenc)?;
    validate_rule_pattern(&dec_rel)?;
    let eff_rel = match rel.parent() {
        Some(p) if !p.as_os_str().is_empty() => format!("{}/{dec_rel}", path_to_slash_string(p)),
        _ => dec_rel,
    };
    Ok(Some((RepoArtifactKind::FullEnc, eff_rel)))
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
