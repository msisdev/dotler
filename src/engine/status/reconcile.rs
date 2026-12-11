//! Per-file 3-way hash reconciliation and sync status classification for `status`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::repo::{
    SelectionMode, SelectionRule, evaluate_selection, render_home_template, unrender_home_template,
    validate_os_target_path_with_home,
};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, EncryptedFile, FULL_ENC_SUFFIX, FullEncryptedFile,
    LEGACY_CONTENT_ENC_SUFFIX, is_legacy_dotler_archive_bytes,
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
    if has_legacy_archive {
        return Ok((None, true));
    }

    if mode.is_full_encrypted() {
        if paths.plain.is_file() || paths.content_enc.is_file() {
            return Ok((None, true));
        }
        if let (Some(key), Some(fenc_path)) = (ctx.engine.vault_key, paths.full_enc)
            && fenc_path.is_file()
        {
            if let Some(fname) = fenc_path.file_name().and_then(|s| s.to_str())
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
            return Ok((None, true));
        }
        return Ok((None, false));
    }

    if mode.is_content_encrypted() {
        if paths.plain.is_file() || fenc_exists {
            return Ok((None, true));
        }
        if paths.content_enc.is_file()
            && let Some(key) = ctx.engine.vault_key
        {
            if let Ok(bytes) = fs::read(paths.content_enc)
                && let Ok(enc_file) = EncryptedFile::from_bytes(&bytes)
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
            return Ok((None, true));
        }
        return Ok((None, false));
    }

    if paths.content_enc.is_file() || fenc_exists {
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
