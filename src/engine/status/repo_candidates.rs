//! Repository and state-ledger candidate path discovery for `status` reconciliation.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::{WalkDir, WalkEntry};
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    group_repo_dir, is_delegated_to_subgroup, path_to_slash_string, split_group_root_and_subpath,
    validate_dir_no_symlinks, validate_rule_pattern,
};
use crate::config::state::TMP_FILE_PREFIX;
use crate::crypto::vault::{
    FullEncryptedFile, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem, strip_content_enc_suffix, strip_legacy_content_enc_suffix,
};
use crate::engine::EngineError;
use crate::engine::sync::SyncEngine;

use super::reconcile::GroupPlanContext;

/// Scans ancestor groups for misplaced `.ee.dotler` (or legacy full-encrypted) archives belonging to a sub-group.
pub(super) fn collect_misplaced_ancestor_targets(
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
        for entry in walk_non_delegated_repo_dir(&g_repo_dir, &delegated_subpaths) {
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

pub(super) fn collect_repo_and_db_candidates(
    ctx: &GroupPlanContext<'_>,
    cwd_scope: Option<(&Path, &Path)>,
    candidates: &mut BTreeSet<String>,
    misplaced_rels: &mut BTreeSet<String>,
) -> Result<(), EngineError> {
    collect_repo_candidates(ctx, candidates, misplaced_rels)?;
    collect_db_candidates(ctx, cwd_scope, candidates)?;
    Ok(())
}

fn collect_repo_candidates(
    ctx: &GroupPlanContext<'_>,
    candidates: &mut BTreeSet<String>,
    misplaced_rels: &mut BTreeSet<String>,
) -> Result<(), EngineError> {
    validate_dir_no_symlinks(ctx.group_repo_dir)?;
    if !ctx.group_repo_dir.is_dir() {
        return Ok(());
    }

    let expected_vid = ctx
        .engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());

    for entry in walk_non_delegated_repo_dir(ctx.group_repo_dir, ctx.delegated_subpaths) {
        if !entry.file_type().is_file()
            || entry
                .file_name()
                .to_string_lossy()
                .starts_with(TMP_FILE_PREFIX)
        {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(ctx.group_repo_dir) else {
            continue;
        };
        let rel_str = path_to_slash_string(rel);
        let fname = entry.file_name().to_string_lossy().to_string();

        if is_full_enc_name(&rel_str) {
            if let Ok(bytes) = fs::read(entry.path()) {
                try_record_fenc_candidate(ctx, rel, &fname, &bytes, candidates, misplaced_rels)?;
            }
            continue;
        }
        if let Some(stripped) = strip_content_enc_suffix(&rel_str) {
            if !is_delegated_to_subgroup(stripped, ctx.delegated_subpaths) {
                candidates.insert(stripped.to_string());
            }
            continue;
        }
        if parse_legacy_fenc_filename_stem(&fname).is_some()
            && let Ok(bytes) = fs::read(entry.path())
            && is_legacy_dotler_archive_bytes(&bytes, expected_vid)
        {
            try_record_fenc_candidate(ctx, rel, &fname, &bytes, candidates, misplaced_rels)?;
            continue;
        }
        if let Some(stripped) = strip_legacy_content_enc_suffix(&rel_str)
            && let Ok(bytes) = fs::read(entry.path())
            && is_legacy_dotler_archive_bytes(&bytes, expected_vid)
        {
            if !is_delegated_to_subgroup(stripped, ctx.delegated_subpaths) {
                candidates.insert(stripped.to_string());
            }
            continue;
        }
        if !is_delegated_to_subgroup(&rel_str, ctx.delegated_subpaths) {
            candidates.insert(rel_str);
        }
    }
    Ok(())
}

fn collect_db_candidates(
    ctx: &GroupPlanContext<'_>,
    cwd_scope: Option<(&Path, &Path)>,
    candidates: &mut BTreeSet<String>,
) -> Result<(), EngineError> {
    let records = ctx
        .engine
        .state_db
        .list_synced_files(Some(&ctx.engine.repo_label))?;
    for r in records {
        if let Some((base_lex, base_canon)) = cwd_scope {
            let rec_path = Path::new(&r.target_path);
            if !rec_path.starts_with(base_lex)
                && !resolve_with_existing_ancestors(rec_path).starts_with(base_canon)
            {
                continue;
            }
        }
        let (mapped_group, mapped_rel) =
            if ctx.engine.repo_config.groups.contains_key(&r.group_name) {
                ctx.engine
                    .repo_config
                    .resolve_owning_group(&r.group_name, &r.relative_path)
            } else {
                let (rec_root, rec_sub_opt) = split_group_root_and_subpath(&r.group_name);
                if let Some(rec_sub) = rec_sub_opt
                    && ctx.engine.repo_config.groups.contains_key(rec_root)
                {
                    let combined = format!("{rec_sub}/{}", r.relative_path);
                    ctx.engine
                        .repo_config
                        .resolve_owning_group(rec_root, &combined)
                } else {
                    continue;
                }
            };
        if mapped_group == ctx.group_name
            && !is_delegated_to_subgroup(&mapped_rel, ctx.delegated_subpaths)
        {
            candidates.insert(mapped_rel);
        }
    }
    Ok(())
}

fn walk_non_delegated_repo_dir<'a>(
    repo_dir: &'a Path,
    delegated_subpaths: &'a [String],
) -> impl Iterator<Item = WalkEntry> + 'a {
    WalkDir::new(repo_dir)
        .filter_entry(move |e| {
            if e.depth() == 0 {
                return true;
            }
            !e.path().strip_prefix(repo_dir).is_ok_and(|rel| {
                is_delegated_to_subgroup(&path_to_slash_string(rel), delegated_subpaths)
            })
        })
        .filter_map(|e| e.ok())
}

fn combine_nested_fenc_rel(repo_rel: &Path, dec_rel: String) -> (String, bool) {
    match repo_rel.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let parent_str = path_to_slash_string(parent);
            (format!("{parent_str}/{dec_rel}"), true)
        }
        _ => (dec_rel, false),
    }
}

fn try_record_fenc_candidate(
    ctx: &GroupPlanContext<'_>,
    rel: &Path,
    fname: &str,
    bytes: &[u8],
    candidates: &mut BTreeSet<String>,
    misplaced_rels: &mut BTreeSet<String>,
) -> Result<(), EngineError> {
    if let Some(key) = ctx.engine.vault_key
        && let Ok(fenc) = FullEncryptedFile::from_bytes(bytes)
        && let Ok((dec_rel, _)) = key.decrypt_full_file(fname, &fenc)
    {
        validate_rule_pattern(&dec_rel)?;
        let (eff_rel, is_nested_fenc) = combine_nested_fenc_rel(rel, dec_rel);
        if !is_delegated_to_subgroup(&eff_rel, ctx.delegated_subpaths) {
            if is_nested_fenc {
                misplaced_rels.insert(eff_rel.clone());
            }
            candidates.insert(eff_rel);
        }
    }
    Ok(())
}
