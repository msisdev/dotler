//! Repository scan, operation planning, preview generation, and dry-run summarization for `tidy`.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{
    evaluate_selection, group_matches_filter, group_repo_dir, is_delegated_to_subgroup, is_symlink,
    parse_selection_rules, split_group_root_and_subpath, validate_dir_no_symlinks,
    validate_rule_pattern,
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

/// Scans repository groups to plan format conversions, hierarchical relocations, and deleted/excluded pruning.
pub(super) fn plan_repo_tidy_ops(
    engine: &SyncEngine,
    group_filters: &[String],
    synced_by_target: &HashMap<String, SyncedFileRecord>,
    dry_run: bool,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<(Vec<PlannedRepoTidyOp>, HashSet<String>), EngineError> {
    let mut repo_ops: Vec<PlannedRepoTidyOp> = Vec::new();
    let mut pruned_repo_targets: HashSet<String> = HashSet::new();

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
        let expected_vid = engine
            .repo_config
            .vault
            .as_ref()
            .map(|v| v.vault_id.as_str());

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

            let path = entry.path();
            let rel = match path.strip_prefix(&scan_group_repo_dir) {
                Ok(r) => r,
                Err(_) => continue,
            };
            let rel_str = rel.to_string_lossy().to_string();
            let prepend_nested_parent = |dec_rel: String| -> String {
                match rel.parent() {
                    Some(p) if !p.as_os_str().is_empty() => {
                        format!("{}/{dec_rel}", p.to_string_lossy())
                    }
                    _ => dec_rel,
                }
            };
            let (src_kind, scan_rel_owned) = if is_full_enc_name(&rel_str) {
                if engine.skip_encrypted {
                    continue;
                }
                let vault_key = require_vault(engine, "decryption")?;
                let raw_bytes = fs::read(path)?;
                let fenc = FullEncryptedFile::from_bytes(&raw_bytes)?;
                let (dec_rel, _) = vault_key.decrypt_full_file(&file_name, &fenc)?;
                validate_rule_pattern(&dec_rel)?;
                (RepoArtifactKind::FullEnc, prepend_nested_parent(dec_rel))
            } else if let Some(stripped) = strip_content_enc_suffix(&rel_str) {
                if engine.skip_encrypted {
                    continue;
                }
                (RepoArtifactKind::ContentEnc, stripped.to_string())
            } else if parse_legacy_fenc_filename_stem(&file_name).is_some() {
                let raw_bytes = fs::read(path)?;
                if is_legacy_dotler_archive_bytes(&raw_bytes, expected_vid) {
                    if engine.skip_encrypted {
                        continue;
                    }
                    let vault_key = require_vault(engine, "decryption")?;
                    let fenc = FullEncryptedFile::from_bytes(&raw_bytes)?;
                    let (dec_rel, _) = vault_key.decrypt_full_file(&file_name, &fenc)?;
                    validate_rule_pattern(&dec_rel)?;
                    (RepoArtifactKind::FullEnc, prepend_nested_parent(dec_rel))
                } else {
                    (RepoArtifactKind::Plain, rel_str.clone())
                }
            } else if let Some(stripped) = rel_str.strip_suffix(LEGACY_CONTENT_ENC_SUFFIX) {
                let raw_bytes = fs::read(path)?;
                if is_legacy_dotler_archive_bytes(&raw_bytes, expected_vid) {
                    if engine.skip_encrypted {
                        continue;
                    }
                    (RepoArtifactKind::ContentEnc, stripped.to_string())
                } else {
                    (RepoArtifactKind::Plain, rel_str.clone())
                }
            } else {
                (RepoArtifactKind::Plain, rel_str.clone())
            };

            let (owner_group, clean_rel_owned) = engine
                .repo_config
                .resolve_owning_group(scan_group_name, &scan_rel_owned);
            if !group_filters.is_empty()
                && !group_filters
                    .iter()
                    .any(|f| group_matches_filter(owner_group, f))
            {
                continue;
            }
            let owner_cfg = &engine.repo_config.groups[owner_group];
            let owner_repo_dir = group_repo_dir(&engine.repo_dir, owner_group);
            let resolved_target_base = engine
                .repo_config
                .resolve_target_path(owner_group, &engine.devices, &engine.os_info)
                .map(|s| engine.expand_target_base_checked(&s))
                .transpose()?;
            let group_base = resolved_target_base
                .as_ref()
                .map(|(b, _)| b.clone())
                .unwrap_or_else(|| engine.effective_home_dir());
            let rules = parse_selection_rules(&owner_cfg.files)?;

            let clean_rel = clean_rel_owned.as_str();
            let is_enc_artifact = src_kind != RepoArtifactKind::Plain;

            let os_path = group_base.join(clean_rel);
            let os_path_str = os_path.to_string_lossy().to_string();
            let has_matching_sync_record = synced_by_target.get(&os_path_str).is_some_and(|rec| {
                let (rec_root, _) = split_group_root_and_subpath(&rec.group_name);
                let (own_root, _) = split_group_root_and_subpath(owner_group);
                rec_root == own_root
            });
            let mode = evaluate_selection(&rules, clean_rel);
            if engine.skip_encrypted && mode.is_some_and(|m| m.is_encrypted()) {
                continue;
            }
            if mode.is_some_and(|m| m.is_included())
                && resolved_target_base.is_some()
                && !os_path.exists()
                && !is_symlink(&os_path)
                && has_matching_sync_record
            {
                let direction = if is_enc_artifact {
                    PlanDirection::EncryptToRepo
                } else {
                    PlanDirection::PlainToRepo
                };
                push_repo_preview(
                    preview_entries,
                    owner_group,
                    os_path,
                    path,
                    PlanActionKind::Delete,
                    direction,
                );
                repo_ops.push(PlannedRepoTidyOp {
                    group_name: owner_group.to_string(),
                    group_base: group_base.clone(),
                    prune_stop_dir: scan_group_repo_dir.clone(),
                    rel_path: clean_rel.to_string(),
                    os_target_str: os_path_str.clone(),
                    kind: RepoTidyKind::RemoveDeleted {
                        repo_path: path.to_path_buf(),
                        target_path_str: os_path_str.clone(),
                    },
                });
                pruned_repo_targets.insert(os_path_str);
                continue;
            }

            match mode {
                Some(m) if m.is_full_encrypted() => {
                    let vault_key = require_vault(engine, "encryption")?;
                    let fenc_path =
                        owner_repo_dir.join(vault_key.derive_full_enc_filename(clean_rel));
                    if src_kind == RepoArtifactKind::FullEnc && path == fenc_path {
                        sync_ledger_group_if_needed(
                            engine,
                            synced_by_target,
                            &os_path_str,
                            owner_group,
                            clean_rel,
                            dry_run,
                        )?;
                        push_repo_preview(
                            preview_entries,
                            owner_group,
                            os_path,
                            path,
                            PlanActionKind::Okay,
                            PlanDirection::EncryptToRepo,
                        );
                    } else {
                        push_repo_preview(
                            preview_entries,
                            owner_group,
                            os_path,
                            &fenc_path,
                            PlanActionKind::Overwrite,
                            PlanDirection::EncryptToRepo,
                        );
                        repo_ops.push(PlannedRepoTidyOp {
                            group_name: owner_group.to_string(),
                            group_base: group_base.clone(),
                            prune_stop_dir: scan_group_repo_dir.clone(),
                            rel_path: clean_rel.to_string(),
                            os_target_str: os_path_str,
                            kind: RepoTidyKind::ConvertToFullEnc {
                                src_path: path.to_path_buf(),
                                src_kind,
                                clean_rel: clean_rel.to_string(),
                                fenc_path,
                            },
                        });
                    }
                }
                Some(m) if m.is_content_encrypted() => {
                    let enc_path = owner_repo_dir.join(format!("{clean_rel}{CONTENT_ENC_SUFFIX}"));
                    if src_kind == RepoArtifactKind::ContentEnc && path == enc_path {
                        sync_ledger_group_if_needed(
                            engine,
                            synced_by_target,
                            &os_path_str,
                            owner_group,
                            clean_rel,
                            dry_run,
                        )?;
                        push_repo_preview(
                            preview_entries,
                            owner_group,
                            os_path,
                            path,
                            PlanActionKind::Okay,
                            PlanDirection::EncryptToRepo,
                        );
                    } else {
                        require_vault(engine, "encryption")?;
                        push_repo_preview(
                            preview_entries,
                            owner_group,
                            os_path,
                            &enc_path,
                            PlanActionKind::Overwrite,
                            PlanDirection::EncryptToRepo,
                        );
                        repo_ops.push(PlannedRepoTidyOp {
                            group_name: owner_group.to_string(),
                            group_base: group_base.clone(),
                            prune_stop_dir: scan_group_repo_dir.clone(),
                            rel_path: clean_rel.to_string(),
                            os_target_str: os_path_str,
                            kind: RepoTidyKind::ConvertToContentEnc {
                                src_path: path.to_path_buf(),
                                src_kind,
                                enc_path,
                            },
                        });
                    }
                }
                Some(m) if m.is_included() => {
                    let plain_path = owner_repo_dir.join(clean_rel);
                    if is_enc_artifact || path != plain_path {
                        if is_enc_artifact {
                            require_vault(engine, "decryption")?;
                        }
                        push_repo_preview(
                            preview_entries,
                            owner_group,
                            os_path,
                            &plain_path,
                            PlanActionKind::Overwrite,
                            PlanDirection::DecryptInRepo,
                        );
                        repo_ops.push(PlannedRepoTidyOp {
                            group_name: owner_group.to_string(),
                            group_base: group_base.clone(),
                            prune_stop_dir: scan_group_repo_dir.clone(),
                            rel_path: clean_rel.to_string(),
                            os_target_str: os_path_str,
                            kind: RepoTidyKind::Decrypt {
                                enc_path: path.to_path_buf(),
                                src_kind,
                                plain_path,
                            },
                        });
                    } else {
                        sync_ledger_group_if_needed(
                            engine,
                            synced_by_target,
                            &os_path_str,
                            owner_group,
                            clean_rel,
                            dry_run,
                        )?;
                        push_repo_preview(
                            preview_entries,
                            owner_group,
                            os_path,
                            path,
                            PlanActionKind::Okay,
                            PlanDirection::PlainToRepo,
                        );
                    }
                }
                _ => {
                    push_repo_preview(
                        preview_entries,
                        owner_group,
                        os_path,
                        path,
                        PlanActionKind::Delete,
                        PlanDirection::PlainToRepo,
                    );
                    repo_ops.push(PlannedRepoTidyOp {
                        group_name: owner_group.to_string(),
                        group_base: group_base.clone(),
                        prune_stop_dir: scan_group_repo_dir.clone(),
                        rel_path: clean_rel.to_string(),
                        os_target_str: os_path_str,
                        kind: RepoTidyKind::RemoveExcluded {
                            repo_path: path.to_path_buf(),
                        },
                    });
                }
            }
        }
    }

    Ok((repo_ops, pruned_repo_targets))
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
