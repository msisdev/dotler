//! Execution of planned repository format conversions and removals for `tidy`.

use std::collections::HashMap;
use std::fs;
use std::path::Path;

use crate::config::repo::prune_empty_parent_dirs;
use crate::config::state::{SyncedFileRecord, write_file_safe};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{EncryptedFile, FullEncryptedFile};
use crate::engine::EngineError;
use crate::engine::sync::SyncEngine;

use super::planner::{PlannedRepoTidyOp, RepoArtifactKind, RepoTidyKind};
use super::{TidyReport, require_vault, sync_ledger_group_if_needed};

pub(super) fn execute_repo_tidy_op(
    engine: &SyncEngine,
    op: &PlannedRepoTidyOp,
    synced_by_target: &HashMap<String, SyncedFileRecord>,
    report: &mut TidyReport,
) -> Result<Option<u64>, EngineError> {
    match &op.kind {
        RepoTidyKind::ConvertToContentEnc {
            src_path,
            src_kind,
            enc_path,
        } => {
            let vault_key = require_vault(engine, "encryption")?;
            let plaintext = read_tidy_source_plaintext(engine, src_path, *src_kind)?;
            let len = plaintext.len() as u64;
            let enc = vault_key.encrypt_file(&plaintext)?;
            write_file_safe(enc_path, &enc.to_bytes())?;
            finalize_repo_conversion(engine, op, src_path, enc_path, synced_by_target)?;
            report.encrypted_in_repo += 1;
            Ok(Some(len))
        }
        RepoTidyKind::ConvertToFullEnc {
            src_path,
            src_kind,
            clean_rel,
            fenc_path,
        } => {
            let vault_key = require_vault(engine, "encryption")?;
            let plaintext = read_tidy_source_plaintext(engine, src_path, *src_kind)?;
            let len = plaintext.len() as u64;
            let (_, fenc) = vault_key.encrypt_full_file(clean_rel, &plaintext)?;
            write_file_safe(fenc_path, &fenc.to_bytes())?;
            finalize_repo_conversion(engine, op, src_path, fenc_path, synced_by_target)?;
            report.encrypted_in_repo += 1;
            Ok(Some(len))
        }
        RepoTidyKind::Decrypt {
            enc_path,
            src_kind,
            plain_path,
        } => {
            let decrypted = read_tidy_source_plaintext(engine, enc_path, *src_kind)?;
            let len = decrypted.len() as u64;
            write_file_safe(plain_path, &decrypted)?;
            finalize_repo_conversion(engine, op, enc_path, plain_path, synced_by_target)?;
            report.decrypted_in_repo += 1;
            Ok(Some(len))
        }
        RepoTidyKind::RemoveExcluded { repo_path } => {
            remove_file_ignore_not_found(repo_path)?;
            prune_empty_parent_dirs(repo_path, &op.prune_stop_dir);
            report.removed_from_repo += 1;
            Ok(None)
        }
        RepoTidyKind::RemoveDeleted {
            repo_path,
            target_path_str,
        } => {
            if repo_path.is_file() {
                remove_file_ignore_not_found(repo_path)?;
            }
            prune_empty_parent_dirs(repo_path, &op.prune_stop_dir);
            engine.state_db.remove_synced_file(target_path_str)?;
            report.removed_from_repo += 1;
            Ok(None)
        }
    }
}

fn read_tidy_source_plaintext(
    engine: &SyncEngine,
    src_path: &Path,
    src_kind: RepoArtifactKind,
) -> Result<Vec<u8>, EngineError> {
    match src_kind {
        RepoArtifactKind::Plain => Ok(fs::read(src_path)?),
        RepoArtifactKind::ContentEnc => {
            let vault_key = require_vault(engine, "decryption")?;
            let raw = fs::read(src_path)?;
            let enc = EncryptedFile::from_bytes(&raw)?;
            Ok(vault_key.decrypt_file(&enc)?.expose_secret().clone())
        }
        RepoArtifactKind::FullEnc => {
            let vault_key = require_vault(engine, "decryption")?;
            let fname = src_path.file_name().and_then(|s| s.to_str()).unwrap_or("");
            let raw = fs::read(src_path)?;
            let fenc = FullEncryptedFile::from_bytes(&raw)?;
            let (_, plain) = vault_key.decrypt_full_file(fname, &fenc)?;
            Ok(plain.expose_secret().clone())
        }
    }
}

fn finalize_repo_conversion(
    engine: &SyncEngine,
    op: &PlannedRepoTidyOp,
    src_path: &Path,
    dest_path: &Path,
    synced_by_target: &HashMap<String, SyncedFileRecord>,
) -> Result<(), EngineError> {
    if src_path != dest_path {
        remove_file_ignore_not_found(src_path)?;
        prune_empty_parent_dirs(src_path, &op.prune_stop_dir);
    }
    sync_ledger_group_if_needed(
        engine,
        synced_by_target,
        &op.os_target_str,
        &op.group_name,
        &op.rel_path,
        false,
    )
}

fn remove_file_ignore_not_found(path: &Path) -> Result<(), std::io::Error> {
    match fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}
