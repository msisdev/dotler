//! OS, repository, and ledger candidate path discovery for `status` reconciliation.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::local::{WalkDir, expand_tilde};
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    SelectionMode, evaluate_selection, group_repo_dir, is_delegated_to_subgroup,
    split_group_root_and_subpath, validate_dir_no_symlinks, validate_os_dir_path_with_home,
    validate_rule_pattern,
};
use crate::config::state::TMP_FILE_PREFIX;
use crate::crypto::vault::{
    FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIX, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem, strip_content_enc_suffix,
};
use crate::engine::EngineError;

use super::reconcile::GroupPlanContext;

fn combine_nested_fenc_rel(repo_rel: &Path, dec_rel: String) -> (String, bool) {
    match repo_rel.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => {
            let parent_str = parent.to_string_lossy();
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

    for entry in WalkDir::new(ctx.group_repo_dir)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            !e.path().strip_prefix(ctx.group_repo_dir).is_ok_and(|rel| {
                is_delegated_to_subgroup(&rel.to_string_lossy(), ctx.delegated_subpaths)
            })
        })
        .filter_map(|e| e.ok())
    {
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
        let rel_str = rel.to_string_lossy().to_string();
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
        if let Some(stripped) = rel_str.strip_suffix(LEGACY_CONTENT_ENC_SUFFIX)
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

pub(super) fn collect_os_candidates(
    ctx: &GroupPlanContext<'_>,
    candidates: &mut BTreeSet<String>,
) -> Result<(), EngineError> {
    validate_os_dir_path_with_home(ctx.target_base_path, ctx.boundary_dir, ctx.home_dir)?;
    if !ctx.target_base_path.is_dir() {
        return Ok(());
    }

    let dotler_config_dir = ctx
        .engine
        .home_dir
        .as_ref()
        .map(|h| h.join(".config").join("dotler"))
        .unwrap_or_else(|| expand_tilde("~/.config/dotler"));
    let manifest_path = ctx.engine.repo_dir.join("dotler.toml");
    let canon_manifest = resolve_with_existing_ancestors(&manifest_path);
    let group_storage_dirs: Vec<(PathBuf, PathBuf)> = if ctx.in_project_repo {
        ctx.engine
            .repo_config
            .groups
            .keys()
            .map(|g| {
                let p = group_repo_dir(&ctx.engine.repo_dir, g);
                let c = resolve_with_existing_ancestors(&p);
                (p, c)
            })
            .collect()
    } else {
        Vec::new()
    };

    let is_repo_internal = |p: &Path| -> bool {
        if ctx.in_project_repo {
            let rp = resolve_with_existing_ancestors(p);
            p == manifest_path
                || rp == canon_manifest
                || group_storage_dirs
                    .iter()
                    .any(|(gp, gc)| p == gp || p.starts_with(gp) || rp == *gc || rp.starts_with(gc))
        } else {
            p == ctx.engine.repo_dir || p.starts_with(&ctx.engine.repo_dir)
        }
    };

    for entry in WalkDir::new(ctx.target_base_path)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            let p = e.path();
            if p.starts_with(&dotler_config_dir)
                || p == dotler_config_dir
                || is_repo_internal(p)
                || e.file_name() == ".git"
            {
                return false;
            }
            !p.strip_prefix(ctx.target_base_path).is_ok_and(|rel| {
                let rel_s = rel.to_string_lossy();
                is_reserved_dotler_or_git(&rel_s)
                    || is_delegated_to_subgroup(&rel_s, ctx.delegated_subpaths)
            })
        })
        .filter_map(|e| e.ok())
    {
        let ft = entry.file_type();
        if !(ft.is_file() || (ft.is_symlink() && !entry.path().is_dir()))
            || entry
                .file_name()
                .to_string_lossy()
                .starts_with(TMP_FILE_PREFIX)
        {
            continue;
        }
        if let Ok(rel) = entry.path().strip_prefix(ctx.target_base_path) {
            let rel_str = rel.to_string_lossy().to_string();
            if !is_reserved_dotler_or_git(&rel_str)
                && !is_delegated_to_subgroup(&rel_str, ctx.delegated_subpaths)
                && !is_repo_internal(entry.path())
                && evaluate_selection(ctx.rules, &rel_str).is_some()
            {
                candidates.insert(rel_str);
            }
        }
    }

    Ok(())
}

pub(super) fn collect_single_file_rule_candidates(
    ctx: &GroupPlanContext<'_>,
    candidates: &mut BTreeSet<String>,
) {
    for rule in ctx.rules {
        if rule.mode == SelectionMode::Exclude || rule.pattern.ends_with('/') {
            continue;
        }
        let trimmed = rule.pattern.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed.contains('*')
            || trimmed.contains('?')
            || trimmed.contains('[')
            || is_delegated_to_subgroup(trimmed, ctx.delegated_subpaths)
        {
            continue;
        }
        let dir_prefix = format!("{trimmed}/");
        if ctx.target_base_path.join(trimmed).is_dir()
            || ctx.group_repo_dir.join(trimmed).is_dir()
            || candidates.iter().any(|c| c.starts_with(&dir_prefix))
            || ctx
                .rules
                .iter()
                .any(|r| r.pattern.trim_start_matches("./").starts_with(&dir_prefix))
        {
            continue;
        }
        candidates.insert(trimmed.to_string());
    }
}

pub(super) fn is_reserved_dotler_or_git(rel: &str) -> bool {
    let mut parts = Vec::new();
    for comp in Path::new(rel).components() {
        if let Component::Normal(os) = comp {
            for seg in os.to_string_lossy().split(['/', '\\']) {
                if seg.is_empty() {
                    continue;
                }
                if seg == ".git" {
                    return true;
                }
                parts.push(seg.to_string());
            }
        }
    }
    parts.len() >= 2 && parts[0] == ".config" && parts[1] == "dotler"
}
