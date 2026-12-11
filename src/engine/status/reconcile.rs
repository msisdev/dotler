//! Candidate collection and per-file 3-way hash reconciliation helpers for `status`.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::{WalkDir, expand_tilde};
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    SelectionMode, SelectionRule, evaluate_selection, group_repo_dir, is_delegated_to_subgroup,
    render_home_template, split_group_root_and_subpath, unrender_home_template,
    validate_dir_no_symlinks, validate_os_dir_path_with_home, validate_os_target_path_with_home,
    validate_rule_pattern,
};
use crate::config::state::TMP_FILE_PREFIX;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, EncryptedFile, FULL_ENC_SUFFIX, FullEncryptedFile,
    LEGACY_CONTENT_ENC_SUFFIX, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem, strip_content_enc_suffix,
};
use crate::engine::EngineError;
use crate::engine::sync::SyncEngine;

use super::{FileActionPlan, FileSyncStatus};

pub(super) struct GroupPlanContext<'a> {
    pub(super) engine: &'a SyncEngine<'a>,
    pub(super) group_name: &'a str,
    pub(super) group_repo_dir: &'a Path,
    pub(super) target_base_path: &'a Path,
    pub(super) boundary_dir: &'a Path,
    pub(super) home_dir: &'a Path,
    pub(super) in_project_repo: bool,
    pub(super) delegated_subpaths: &'a [String],
    pub(super) rules: &'a [SelectionRule],
}

struct RepoCandidatePaths<'a> {
    plain: &'a Path,
    content_enc: &'a Path,
    full_enc: Option<&'a Path>,
}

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
    collect_db_candidates(ctx, cwd_scope, candidates);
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
) {
    let Ok(records) = ctx
        .engine
        .state_db
        .list_synced_files(Some(&ctx.engine.repo_label))
    else {
        return;
    };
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

pub(super) fn build_file_plan(
    ctx: &GroupPlanContext<'_>,
    rel_path: String,
    target_os_path: PathBuf,
    has_misplaced_archive: bool,
) -> Result<Option<FileActionPlan>, EngineError> {
    let mode = evaluate_selection(ctx.rules, &rel_path);
    let db_record = ctx
        .engine
        .state_db
        .get_synced_file(&target_os_path.to_string_lossy())?;
    let db_hash = db_record.as_ref().map(|r| r.file_hash.clone());

    if mode.is_none() || mode == Some(SelectionMode::Exclude) {
        let orphan_is_encrypted = ctx
            .group_repo_dir
            .join(format!("{rel_path}{CONTENT_ENC_SUFFIX}"))
            .is_file();
        return Ok(db_record.map(|_| FileActionPlan {
            repo_label: ctx.engine.repo_label.clone(),
            group_name: ctx.group_name.to_string(),
            repo_file_path: ctx.group_repo_dir.join(&rel_path),
            relative_path: rel_path,
            target_os_path,
            status: FileSyncStatus::Orphaned,
            is_encrypted: orphan_is_encrypted,
            is_full_encrypted: false,
            is_template: false,
            os_hash: None,
            repo_hash: None,
            db_hash,
        }));
    }

    let mode_val = mode.unwrap();
    validate_os_target_path_with_home(&target_os_path, ctx.boundary_dir, ctx.home_dir)?;
    let is_encrypted = mode_val.is_encrypted();
    let is_full_encrypted = mode_val.is_full_encrypted();
    let is_template = mode_val.is_template();
    let plain_repo_path = ctx.group_repo_dir.join(&rel_path);
    let enc_repo_path = ctx
        .group_repo_dir
        .join(format!("{rel_path}{CONTENT_ENC_SUFFIX}"));
    let full_enc_repo_path = ctx.engine.vault_key.map(|k| {
        ctx.group_repo_dir
            .join(k.derive_full_enc_filename(&rel_path))
    });
    let has_legacy = has_legacy_encrypted_archive(ctx, &rel_path);

    let os_bytes = fs::read(&target_os_path).ok();
    if is_template && let Some(ref bytes) = os_bytes {
        unrender_home_template(bytes, ctx.home_dir, &rel_path)?;
    }
    let os_hash = os_bytes
        .as_ref()
        .map(|b| blake3::hash(b).to_hex().to_string());

    let paths = RepoCandidatePaths {
        plain: &plain_repo_path,
        content_enc: &enc_repo_path,
        full_enc: full_enc_repo_path.as_deref(),
    };
    let (repo_hash, encryption_mismatch) = compute_repo_hash_and_mismatch(
        ctx,
        &rel_path,
        mode_val,
        &paths,
        has_legacy || has_misplaced_archive,
    )?;

    let chosen_repo_path = if is_full_encrypted {
        full_enc_repo_path.unwrap_or_else(|| {
            ctx.group_repo_dir
                .join(format!("<locked>{FULL_ENC_SUFFIX}"))
        })
    } else if is_encrypted {
        enc_repo_path
    } else {
        plain_repo_path
    };
    let status = classify_sync_status(&os_hash, &repo_hash, &db_hash, encryption_mismatch);

    Ok(Some(FileActionPlan {
        repo_label: ctx.engine.repo_label.clone(),
        group_name: ctx.group_name.to_string(),
        relative_path: rel_path,
        target_os_path,
        repo_file_path: chosen_repo_path,
        status,
        is_encrypted,
        is_full_encrypted,
        is_template,
        os_hash,
        repo_hash,
        db_hash,
    }))
}

fn has_legacy_encrypted_archive(ctx: &GroupPlanContext<'_>, rel_path: &str) -> bool {
    let expected_vid = ctx
        .engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());
    let is_legacy_file = |p: &Path| {
        p.is_file()
            && fs::read(p)
                .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
                .unwrap_or(false)
    };
    let legacy_enc = ctx
        .group_repo_dir
        .join(format!("{rel_path}{LEGACY_CONTENT_ENC_SUFFIX}"));
    if is_legacy_file(&legacy_enc) {
        return true;
    }
    ctx.engine.vault_key.is_some_and(|k| {
        let legacy_fenc = ctx.group_repo_dir.join(format!(
            "{}{}",
            k.derive_full_enc_token(rel_path),
            crate::crypto::LEGACY_FULL_ENC_SUFFIX
        ));
        is_legacy_file(&legacy_fenc)
    })
}

fn compute_repo_hash_and_mismatch(
    ctx: &GroupPlanContext<'_>,
    rel_path: &str,
    mode: SelectionMode,
    paths: &RepoCandidatePaths<'_>,
    has_legacy_archive: bool,
) -> Result<(Option<String>, bool), EngineError> {
    let is_template = mode.is_template();
    let fenc_exists = paths.full_enc.is_some_and(Path::is_file);
    if has_legacy_archive && !paths.plain.is_file() && !paths.content_enc.is_file() && !fenc_exists
    {
        return Ok((None, true));
    }

    if mode.is_full_encrypted() {
        if (paths.plain.is_file() || paths.content_enc.is_file()) && !fenc_exists {
            return Ok((None, true));
        }
        if let (Some(key), Some(fenc_path)) = (ctx.engine.vault_key, paths.full_enc)
            && fenc_path.is_file()
            && let Some(fname) = fenc_path.file_name().and_then(|s| s.to_str())
            && let Ok(bytes) = fs::read(fenc_path)
            && let Ok(fenc_file) = FullEncryptedFile::from_bytes(&bytes)
            && let Ok((dec_rel, plain)) = key.decrypt_full_file(fname, &fenc_file)
            && dec_rel == rel_path
        {
            return Ok((
                Some(hash_maybe_template(
                    plain.expose_secret(),
                    is_template,
                    ctx.home_dir,
                    rel_path,
                )?),
                false,
            ));
        }
        return Ok((None, false));
    }

    if mode.is_content_encrypted() {
        if (paths.plain.is_file() || fenc_exists) && !paths.content_enc.is_file() {
            return Ok((None, true));
        }
        if paths.content_enc.is_file()
            && let Ok(bytes) = fs::read(paths.content_enc)
            && let Ok(enc_file) = EncryptedFile::from_bytes(&bytes)
            && let Some(key) = ctx.engine.vault_key
            && let Ok(plain) = key.decrypt_file(&enc_file)
        {
            return Ok((
                Some(hash_maybe_template(
                    plain.expose_secret(),
                    is_template,
                    ctx.home_dir,
                    rel_path,
                )?),
                false,
            ));
        }
        return Ok((None, false));
    }

    if (paths.content_enc.is_file() || fenc_exists) && !paths.plain.is_file() {
        return Ok((None, true));
    }
    if paths.plain.is_file()
        && let Ok(bytes) = fs::read(paths.plain)
    {
        return Ok((
            Some(hash_maybe_template(
                &bytes,
                is_template,
                ctx.home_dir,
                rel_path,
            )?),
            false,
        ));
    }
    Ok((None, false))
}

fn hash_maybe_template(
    bytes: &[u8],
    is_template: bool,
    home_dir: &Path,
    rel_path: &str,
) -> Result<String, EngineError> {
    let rendered = if is_template {
        render_home_template(bytes, home_dir, rel_path)?
    } else {
        bytes.to_vec()
    };
    Ok(blake3::hash(&rendered).to_hex().to_string())
}

fn classify_sync_status(
    os_hash: &Option<String>,
    repo_hash: &Option<String>,
    db_hash: &Option<String>,
    encryption_mismatch: bool,
) -> FileSyncStatus {
    if encryption_mismatch {
        return FileSyncStatus::EncryptionMismatch;
    }
    match (os_hash, repo_hash, db_hash) {
        (Some(os_h), Some(repo_h), _) if os_h == repo_h => FileSyncStatus::Synced,
        (Some(os_h), Some(repo_h), Some(db_h)) => {
            if os_h == db_h {
                FileSyncStatus::ModifiedInRepo
            } else if repo_h == db_h {
                FileSyncStatus::ModifiedLocally
            } else {
                FileSyncStatus::Conflict
            }
        }
        (Some(_), Some(_), None) => FileSyncStatus::Conflict,
        (Some(_), None, Some(_)) | (None, None, None) => FileSyncStatus::MissingInRepo,
        (Some(_), None, None) => FileSyncStatus::ModifiedLocally,
        (None, Some(_), Some(_)) | (None, None, Some(_)) => FileSyncStatus::MissingLocally,
        (None, Some(_), None) => FileSyncStatus::ModifiedInRepo,
    }
}

pub(super) fn is_reserved_dotler_or_git(rel: &str) -> bool {
    rel == ".config/dotler"
        || rel.starts_with(".config/dotler/")
        || rel.split('/').any(|s| s == ".git")
}
