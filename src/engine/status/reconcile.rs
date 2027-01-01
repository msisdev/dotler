//! Per-file 3-way hash reconciliation and sync status classification for `status`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::repo::{
    SelectionMode, SelectionRule, evaluate_selection, join_posix_rel, unrender_home_template,
    validate_os_target_path_with_home,
};
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, FULL_ENC_SUFFIX, LEGACY_CONTENT_ENC_SUFFIXES, LEGACY_FULL_ENC_SUFFIXES,
    VaultKey, is_full_enc_name, is_legacy_dotler_archive_bytes, parse_legacy_fenc_filename_stem,
};
use crate::engine::EngineError;
use crate::engine::sync::SyncEngine;

use super::hash::{
    RepoCandidatePaths, compute_repo_hash_and_mismatch, has_legacy_encrypted_archive,
};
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

    let Some(mode_val) = mode.filter(|m| *m != SelectionMode::Exclude) else {
        return Ok(db_record.map(|_| build_orphan_plan(ctx, rel_path, target_os_path, db_hash)));
    };

    validate_os_target_path_with_home(&target_os_path, ctx.boundary_dir, ctx.home_dir)?;
    let is_encrypted = mode_val.is_encrypted();
    let is_full_encrypted = mode_val.is_full_encrypted();
    let is_template = mode_val.is_template();
    let plain_repo_path = join_posix_rel(ctx.group_repo_dir, &rel_path);
    let enc_repo_path = join_posix_rel(
        ctx.group_repo_dir,
        &format!("{rel_path}{CONTENT_ENC_SUFFIX}"),
    );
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

pub(crate) fn detect_orphan_encrypted_artifact(
    group_repo_dir: &Path,
    rel_path: &str,
    vault_key: Option<&VaultKey>,
    expected_vid: Option<&str>,
) -> (bool, bool) {
    if group_repo_dir
        .join(format!("{rel_path}{CONTENT_ENC_SUFFIX}"))
        .is_file()
    {
        return (true, false);
    }
    for suffix in LEGACY_CONTENT_ENC_SUFFIXES {
        let legacy_enc = group_repo_dir.join(format!("{rel_path}{suffix}"));
        if legacy_enc.is_file()
            && fs::read(&legacy_enc)
                .ok()
                .is_some_and(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
        {
            return (true, false);
        }
    }
    if let Some(vk) = vault_key {
        let token = vk.derive_full_enc_token(rel_path);
        if group_repo_dir
            .join(format!("{token}{FULL_ENC_SUFFIX}"))
            .is_file()
        {
            return (true, true);
        }
        for suffix in LEGACY_FULL_ENC_SUFFIXES {
            let legacy_fenc = group_repo_dir.join(format!("{token}{suffix}"));
            if legacy_fenc.is_file()
                && fs::read(&legacy_fenc)
                    .ok()
                    .is_some_and(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
            {
                return (true, true);
            }
        }
        return (false, false);
    }
    if !group_repo_dir.join(rel_path).is_file()
        && group_dir_has_fenc_archive(group_repo_dir, expected_vid)
    {
        return (true, true);
    }
    (false, false)
}

fn group_dir_has_fenc_archive(group_repo_dir: &Path, expected_vid: Option<&str>) -> bool {
    let Ok(entries) = fs::read_dir(group_repo_dir) else {
        return false;
    };
    for entry in entries.flatten() {
        if !entry.file_type().is_ok_and(|ft| ft.is_file()) {
            continue;
        }
        let name = entry.file_name();
        let name_str = name.to_string_lossy();
        if is_full_enc_name(&name_str) {
            return true;
        }
        if parse_legacy_fenc_filename_stem(&name_str).is_some()
            && fs::read(entry.path())
                .ok()
                .is_some_and(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
        {
            return true;
        }
    }
    false
}

fn build_orphan_plan(
    ctx: &GroupPlanContext<'_>,
    rel_path: String,
    target_os_path: PathBuf,
    db_hash: Option<String>,
) -> FileActionPlan {
    let expected_vid = ctx
        .engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());
    let (orphan_is_encrypted, orphan_is_full_encrypted) = detect_orphan_encrypted_artifact(
        ctx.group_repo_dir,
        &rel_path,
        ctx.engine.vault_key,
        expected_vid,
    );
    FileActionPlan {
        repo_label: ctx.engine.repo_label.clone(),
        group_name: ctx.group_name.to_string(),
        repo_file_path: ctx.group_repo_dir.join(&rel_path),
        relative_path: rel_path,
        target_os_path,
        status: FileSyncStatus::Orphaned,
        is_encrypted: orphan_is_encrypted,
        is_full_encrypted: orphan_is_full_encrypted,
        is_template: false,
        os_hash: None,
        repo_hash: None,
        db_hash,
    }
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
