//! Repository I/O, skip detection, and payload writing for `import`.

use std::fs;
use std::path::PathBuf;

use crate::config::repo::{group_repo_dir, prune_empty_parent_dirs};
use crate::config::state::write_file_safe;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, EncryptedFile, FULL_ENC_SUFFIX, FullEncryptedFile,
    LEGACY_CONTENT_ENC_SUFFIXES, LEGACY_FULL_ENC_SUFFIXES, VaultKey,
    is_legacy_dotler_archive_bytes,
};
use crate::engine::EngineError;
use crate::engine::check::FileActionPlan;
use crate::engine::observer::CommandObserver;

use super::import::{PreparedImport, PreparedImportOp};
use super::{SyncEngine, SyncReport};

pub(super) fn execute_prepared_import(
    engine: &SyncEngine,
    item: PreparedImport<'_>,
    report: &mut SyncReport,
    observer: &mut dyn CommandObserver,
) -> Result<(), EngineError> {
    let plan = item.plan;
    match item.op {
        PreparedImportOp::Write {
            repo_payload_bytes,
            os_hash,
            file_size,
            can_skip,
        } => {
            if can_skip {
                engine.record_synced_file(plan, os_hash)?;
                report.skipped += 1;
                return Ok(());
            }
            write_import_payload(engine, plan, &repo_payload_bytes)?;
            engine.record_synced_file(plan, os_hash)?;

            report.processed += 1;
            let group_base = engine.group_base_for(&plan.group_name);
            observer.on_file_progress(
                &plan.group_name,
                &group_base,
                &plan.relative_path,
                Some(file_size),
            );
        }
        PreparedImportOp::PruneDeleted {
            repo_paths_to_remove,
        } => {
            let has_repo_files = !repo_paths_to_remove.is_empty();
            let g_repo_dir = group_repo_dir(&engine.repo_dir, &plan.group_name);
            for repo_path in &repo_paths_to_remove {
                if repo_path.is_file() {
                    fs::remove_file(repo_path)?;
                }
                prune_empty_parent_dirs(repo_path, &g_repo_dir);
            }
            engine
                .state_db
                .remove_synced_file(&plan.target_os_path.to_string_lossy())?;

            if has_repo_files {
                report.processed += 1;
                let group_base = engine.group_base_for(&plan.group_name);
                observer.on_file_progress(&plan.group_name, &group_base, &plan.relative_path, None);
            }
        }
    }
    Ok(())
}

pub(super) fn all_repo_paths_for_plan(engine: &SyncEngine, plan: &FileActionPlan) -> Vec<PathBuf> {
    let g_repo_dir = group_repo_dir(&engine.repo_dir, &plan.group_name);
    let mut paths = vec![
        g_repo_dir.join(&plan.relative_path),
        g_repo_dir.join(format!("{}{CONTENT_ENC_SUFFIX}", plan.relative_path)),
    ];
    let expected_vid = engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());
    for suffix in LEGACY_CONTENT_ENC_SUFFIXES {
        let legacy_enc = g_repo_dir.join(format!("{}{suffix}", plan.relative_path));
        if legacy_enc != plan.repo_file_path
            && legacy_enc.is_file()
            && fs::read(&legacy_enc)
                .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
                .unwrap_or(false)
        {
            paths.push(legacy_enc);
        }
    }
    if let Some(key) = engine.vault_key {
        let fenc_name = key.derive_full_enc_filename(&plan.relative_path);
        paths.push(g_repo_dir.join(&fenc_name));
        if let Some(stem) = fenc_name.strip_suffix(FULL_ENC_SUFFIX) {
            for suffix in LEGACY_FULL_ENC_SUFFIXES {
                let legacy_fenc = g_repo_dir.join(format!("{stem}{suffix}"));
                if legacy_fenc.is_file()
                    && fs::read(&legacy_fenc)
                        .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
                        .unwrap_or(false)
                {
                    paths.push(legacy_fenc);
                }
            }
        }
    }
    paths
}

pub(super) fn can_skip_import(
    engine: &SyncEngine,
    plan: &FileActionPlan,
    os_hash: &str,
    repo_payload_hash: &str,
    force: bool,
) -> Result<bool, EngineError> {
    if plan.is_encrypted {
        let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
            reason: "encrypted files detected but no vault key was provided".into(),
        })?;
        return Ok(can_skip_encrypted_import(
            vault_key,
            plan,
            os_hash,
            repo_payload_hash,
            force,
        ));
    }
    if force {
        return Ok(false);
    }
    if plan.repo_file_path.is_file()
        && let Ok(existing_bytes) = fs::read(&plan.repo_file_path)
    {
        return Ok(blake3::hash(&existing_bytes).to_hex().to_string() == repo_payload_hash);
    }
    Ok(false)
}

fn can_skip_encrypted_import(
    vault_key: &VaultKey,
    plan: &FileActionPlan,
    os_hash: &str,
    repo_payload_hash: &str,
    force: bool,
) -> bool {
    if force || !plan.repo_file_path.is_file() {
        return false;
    }
    if plan.db_hash.as_deref() == Some(os_hash) {
        return true;
    }
    if plan.is_full_encrypted {
        if let Some(fname) = plan.repo_file_path.file_name().and_then(|s| s.to_str())
            && let Ok(fenc_bytes) = fs::read(&plan.repo_file_path)
            && let Ok(fenc_file) = FullEncryptedFile::from_bytes(&fenc_bytes)
            && let Ok((dec_rel, decrypted)) = vault_key.decrypt_full_file(fname, &fenc_file)
            && dec_rel == plan.relative_path
        {
            return blake3::hash(decrypted.expose_secret()).to_hex().to_string()
                == repo_payload_hash;
        }
        return false;
    }
    if let Ok(enc_bytes) = fs::read(&plan.repo_file_path)
        && let Ok(enc_file) = EncryptedFile::from_bytes(&enc_bytes)
        && let Ok(decrypted) = vault_key.decrypt_file(&enc_file)
    {
        return blake3::hash(decrypted.expose_secret()).to_hex().to_string() == repo_payload_hash;
    }
    false
}

fn write_import_payload(
    engine: &SyncEngine,
    plan: &FileActionPlan,
    repo_payload_bytes: &[u8],
) -> Result<(), EngineError> {
    let counterparts = all_repo_paths_for_plan(engine, plan);
    if plan.is_full_encrypted {
        let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
            reason: "encrypted files detected but no vault key was provided".into(),
        })?;
        let (_, fenc) = vault_key.encrypt_full_file(&plan.relative_path, repo_payload_bytes)?;
        write_file_safe(&plan.repo_file_path, &fenc.to_bytes())?;
    } else if plan.is_encrypted {
        let vault_key = engine.vault_key.ok_or_else(|| EngineError::VaultLocked {
            reason: "encrypted files detected but no vault key was provided".into(),
        })?;
        let enc = vault_key.encrypt_file(repo_payload_bytes)?;
        write_file_safe(&plan.repo_file_path, &enc.to_bytes())?;
    } else {
        write_file_safe(&plan.repo_file_path, repo_payload_bytes)?;
    }

    let g_repo_dir = group_repo_dir(&engine.repo_dir, &plan.group_name);
    for other in counterparts {
        if other != plan.repo_file_path && other.is_file() {
            let _ = fs::remove_file(&other);
            prune_empty_parent_dirs(&other, &g_repo_dir);
        }
    }
    Ok(())
}
