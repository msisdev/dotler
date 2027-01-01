//! Fail-fast in-memory encrypted artifact re-keying and atomic write commitment.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::StateError;
use crate::config::repo::RepoConfig;
use crate::config::state::write_file_safe;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, EncryptedFile, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIX, VaultKey,
    is_content_enc_name, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem,
};
use crate::engine::EngineError;

use super::reports::PendingRekeyWrite;
use super::targets::try_walk_group_files;

struct RekeyKeys<'a> {
    old_key: &'a VaultKey,
    new_key: &'a VaultKey,
    old_vid_hex: String,
    new_vid_bytes: [u8; 8],
}

impl<'a> RekeyKeys<'a> {
    fn new(old_key: &'a VaultKey, new_key: &'a VaultKey) -> Self {
        Self {
            old_key,
            new_key,
            old_vid_hex: old_key.vault_id(),
            new_vid_bytes: new_key.vault_id_bytes(),
        }
    }

    fn plan_artifact(
        &self,
        repo_path: &Path,
        entry_path: PathBuf,
        fname: &str,
    ) -> Result<Option<PendingRekeyWrite>, EngineError> {
        if is_content_enc_name(fname) {
            return self.rekey_content_enc(entry_path);
        }
        if is_full_enc_name(fname) {
            return self.rekey_full_enc(repo_path, entry_path, fname, false);
        }
        if let Some(stem) = fname.strip_suffix(LEGACY_CONTENT_ENC_SUFFIX) {
            return self.rekey_legacy_content_enc(repo_path, entry_path, stem);
        }
        if parse_legacy_fenc_filename_stem(fname).is_some() {
            return self.rekey_full_enc(repo_path, entry_path, fname, true);
        }
        Ok(None)
    }

    fn rekey_content_enc(
        &self,
        entry_path: PathBuf,
    ) -> Result<Option<PendingRekeyWrite>, EngineError> {
        let bytes = fs::read(&entry_path)?;
        let enc_file = EncryptedFile::from_bytes(&bytes)?;
        if enc_file.vault_id == self.new_vid_bytes {
            return Ok(None);
        }
        let plain = self.old_key.decrypt_file(&enc_file)?;
        let rekeyed = self.new_key.encrypt_file(plain.expose_secret())?;
        Ok(Some(PendingRekeyWrite {
            dest_path: entry_path,
            bytes: rekeyed.to_bytes(),
            stale_path: None,
        }))
    }

    fn rekey_legacy_content_enc(
        &self,
        repo_path: &Path,
        entry_path: PathBuf,
        stem: &str,
    ) -> Result<Option<PendingRekeyWrite>, EngineError> {
        let bytes = fs::read(&entry_path)?;
        if !is_legacy_dotler_archive_bytes(&bytes, Some(&self.old_vid_hex)) {
            return Ok(None);
        }
        let enc_file = EncryptedFile::from_bytes(&bytes)?;
        let plain = self.old_key.decrypt_file(&enc_file)?;
        let rekeyed = self.new_key.encrypt_file(plain.expose_secret())?;
        let parent = entry_path.parent().unwrap_or(repo_path);
        let new_path = parent.join(format!("{stem}{CONTENT_ENC_SUFFIX}"));
        let stale_path = (new_path != entry_path).then_some(entry_path);
        Ok(Some(PendingRekeyWrite {
            dest_path: new_path,
            bytes: rekeyed.to_bytes(),
            stale_path,
        }))
    }

    fn rekey_full_enc(
        &self,
        repo_path: &Path,
        entry_path: PathBuf,
        fname: &str,
        legacy: bool,
    ) -> Result<Option<PendingRekeyWrite>, EngineError> {
        let bytes = fs::read(&entry_path)?;
        if legacy && !is_legacy_dotler_archive_bytes(&bytes, Some(&self.old_vid_hex)) {
            return Ok(None);
        }
        let fenc_file = FullEncryptedFile::from_bytes(&bytes)?;
        if !legacy && fenc_file.vault_id == self.new_vid_bytes {
            return Ok(None);
        }
        let (rel_path, plain) = self.old_key.decrypt_full_file(fname, &fenc_file)?;
        let (new_fname, rekeyed) = self
            .new_key
            .encrypt_full_file(&rel_path, plain.expose_secret())?;
        let parent = entry_path.parent().unwrap_or(repo_path);
        let new_path = parent.join(new_fname);
        let stale_path = (new_path != entry_path).then_some(entry_path);
        Ok(Some(PendingRekeyWrite {
            dest_path: new_path,
            bytes: rekeyed.to_bytes(),
            stale_path,
        }))
    }
}

/// Prepares in-memory re-keying writes for all encrypted artifacts in `repo_path`
/// whose embedded `vault_id` differs from `new_vault_key`.
pub fn plan_repo_rekey_writes(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    old_vault_key: &VaultKey,
    new_vault_key: &VaultKey,
) -> Result<Vec<PendingRekeyWrite>, EngineError> {
    let keys = RekeyKeys::new(old_vault_key, new_vault_key);
    let mut writes = Vec::new();

    for g_name in repo_cfg.groups.keys() {
        for file_path in try_walk_group_files(repo_path, repo_cfg, g_name)? {
            let Some(fname) = file_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
            else {
                continue;
            };
            if let Some(pending) = keys.plan_artifact(repo_path, file_path, &fname)? {
                writes.push(pending);
            }
        }
    }

    Ok(writes)
}

fn rollback_rekey_commit(
    created_new_files: &[PathBuf],
    overwritten_files: &[(PathBuf, Vec<u8>)],
    overwritten_manifests: &[(PathBuf, Vec<u8>)],
) {
    for (manifest_path, orig_bytes) in overwritten_manifests.iter().rev() {
        let _ = write_file_safe(manifest_path, orig_bytes);
    }
    for (dest_path, orig_bytes) in overwritten_files.iter().rev() {
        let _ = write_file_safe(dest_path, orig_bytes);
    }
    for new_path in created_new_files.iter().rev() {
        let _ = fs::remove_file(new_path);
    }
}

/// Commits planned re-keying writes and updated manifests in three rollback-safe phases:
/// 1. Write non-colliding new files (such as newly derived `.dotler.fenc` paths) while preserving old files.
/// 2. Snapshot and replace existing files (such as `.dotler.enc`) and `dotler.toml` manifests,
///    rolling back all modified manifests/files and removing newly created files if any write fails.
/// 3. Delete superseded old paths only after every file and manifest has been persisted.
pub(super) fn commit_rekey_and_manifests_with_writer<F>(
    writes: Vec<PendingRekeyWrite>,
    manifests: Vec<(String, PathBuf, String)>,
    mut write_fn: F,
) -> Result<(usize, Vec<String>), EngineError>
where
    F: FnMut(&Path, &[u8]) -> Result<(), StateError>,
{
    let rekeyed_count = writes.len();
    let written_paths: HashSet<PathBuf> = writes.iter().map(|w| w.dest_path.clone()).collect();

    let mut new_only_writes = Vec::new();
    let mut overwrite_writes = Vec::new();
    let mut stale_to_remove = Vec::new();

    for item in writes {
        if let Some(ref old_path) = item.stale_path
            && !written_paths.contains(old_path)
        {
            stale_to_remove.push(old_path.clone());
        }
        if item.stale_path.is_some() && !item.dest_path.exists() {
            new_only_writes.push(item);
        } else {
            let orig_bytes = if item.dest_path.exists() {
                Some(fs::read(&item.dest_path)?)
            } else {
                None
            };
            overwrite_writes.push((item, orig_bytes));
        }
    }

    let mut manifest_snapshots = Vec::with_capacity(manifests.len());
    for (label, manifest_path, updated_manifest) in manifests {
        let orig_bytes = fs::read(&manifest_path)?;
        manifest_snapshots.push((label, manifest_path, updated_manifest, orig_bytes));
    }

    let mut created_new_files = Vec::new();
    let mut overwritten_files = Vec::new();
    let mut overwritten_manifests = Vec::new();

    // Phase 1: Non-destructive creation of newly derived encrypted files
    for item in new_only_writes {
        if let Err(err) = write_fn(&item.dest_path, &item.bytes) {
            rollback_rekey_commit(
                &created_new_files,
                &overwritten_files,
                &overwritten_manifests,
            );
            return Err(EngineError::State(err));
        }
        created_new_files.push(item.dest_path);
    }

    // Phase 2: Rollback-protected replacement of existing encrypted files and manifests
    for (item, orig_bytes) in overwrite_writes {
        if let Err(err) = write_fn(&item.dest_path, &item.bytes) {
            rollback_rekey_commit(
                &created_new_files,
                &overwritten_files,
                &overwritten_manifests,
            );
            return Err(EngineError::State(err));
        }
        match orig_bytes {
            Some(bytes) => overwritten_files.push((item.dest_path, bytes)),
            None => created_new_files.push(item.dest_path),
        }
    }

    let mut rotated_repos = Vec::with_capacity(manifest_snapshots.len());
    for (label, manifest_path, updated_manifest, orig_bytes) in manifest_snapshots {
        if let Err(err) = write_fn(&manifest_path, updated_manifest.as_bytes()) {
            rollback_rekey_commit(
                &created_new_files,
                &overwritten_files,
                &overwritten_manifests,
            );
            return Err(EngineError::State(err));
        }
        overwritten_manifests.push((manifest_path, orig_bytes));
        rotated_repos.push(label);
    }

    // Phase 3: Delete superseded old files only after all manifests have succeeded
    for old_path in stale_to_remove {
        match fs::remove_file(&old_path) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(EngineError::Io(e)),
        }
    }

    Ok((rekeyed_count, rotated_repos))
}

pub(super) fn commit_rekey_and_manifests(
    writes: Vec<PendingRekeyWrite>,
    manifests: Vec<(String, PathBuf, String)>,
) -> Result<(usize, Vec<String>), EngineError> {
    commit_rekey_and_manifests_with_writer(writes, manifests, write_file_safe)
}

/// Commits planned re-keying writes atomically with rollback on error and removes superseded paths.
pub fn apply_rekey_writes(writes: Vec<PendingRekeyWrite>) -> Result<usize, EngineError> {
    let (rekeyed_count, _) = commit_rekey_and_manifests(writes, Vec::new())?;
    Ok(rekeyed_count)
}
