//! Fail-fast in-memory encrypted artifact re-keying and atomic write commitment.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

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
use super::targets::walk_group_files;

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
        for file_path in walk_group_files(repo_path, repo_cfg, g_name) {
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

/// Commits planned re-keying writes atomically and removes superseded paths.
pub fn apply_rekey_writes(writes: Vec<PendingRekeyWrite>) -> Result<usize, EngineError> {
    let rekeyed_count = writes.len();
    let written_paths: HashSet<PathBuf> = writes.iter().map(|w| w.dest_path.clone()).collect();
    let mut stale_to_remove = Vec::new();
    for item in writes {
        write_file_safe(&item.dest_path, &item.bytes)?;
        if let Some(old_path) = item.stale_path
            && !written_paths.contains(&old_path)
        {
            stale_to_remove.push(old_path);
        }
    }
    for old_path in stale_to_remove {
        let _ = fs::remove_file(old_path);
    }
    Ok(rekeyed_count)
}
