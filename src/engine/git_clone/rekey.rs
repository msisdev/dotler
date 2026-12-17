//! In-memory vault file re-keying and manifest vault section updates for `git clone`.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{RepoConfig, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::core::vault_loader::{is_encrypted_repo_extension, unlock_vault_if_needed};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, is_content_enc_name, is_full_enc_name,
};
use crate::engine::EngineError;

use super::LocalVaultRekeyTarget;

struct PendingRekeyWrite {
    dst_path: PathBuf,
    bytes: Vec<u8>,
    stale_path: Option<PathBuf>,
}

pub(super) fn rekey_cloned_vault_files(
    manifest_dir: &Path,
    remote_key: &VaultKey,
    local_key: &VaultKey,
) -> Result<(), EngineError> {
    let entries: Vec<PathBuf> = WalkDir::new(manifest_dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file() && is_encrypted_repo_extension(e.path()))
        .map(|e| e.path().to_path_buf())
        .collect();

    let mut pending_writes = Vec::new();
    for path in entries {
        if let Some(write_item) =
            rekey_single_vault_file(manifest_dir, path, remote_key, local_key)?
        {
            pending_writes.push(write_item);
        }
    }

    let written_paths: HashSet<PathBuf> =
        pending_writes.iter().map(|w| w.dst_path.clone()).collect();
    let mut stale_to_remove = Vec::new();
    for write_item in pending_writes {
        write_file_safe(&write_item.dst_path, &write_item.bytes)?;
        if let Some(old_path) = write_item.stale_path
            && !written_paths.contains(&old_path)
        {
            stale_to_remove.push(old_path);
        }
    }
    for old_path in stale_to_remove {
        let _ = fs::remove_file(old_path);
    }
    Ok(())
}

fn rekey_single_vault_file(
    manifest_dir: &Path,
    path: PathBuf,
    remote_key: &VaultKey,
    local_key: &VaultKey,
) -> Result<Option<PendingRekeyWrite>, EngineError> {
    let fname = path.file_name().and_then(|s| s.to_str()).unwrap_or("");
    if is_content_enc_name(fname) {
        let enc_bytes = fs::read(&path)?;
        let enc_file = EncryptedFile::from_bytes(&enc_bytes)?;
        let decrypted = remote_key.decrypt_file(&enc_file)?;
        let re_encrypted = local_key.encrypt_file(decrypted.expose_secret())?;
        return Ok(Some(PendingRekeyWrite {
            dst_path: path,
            bytes: re_encrypted.to_bytes(),
            stale_path: None,
        }));
    }
    if is_full_enc_name(fname) {
        let fenc_bytes = fs::read(&path)?;
        let fenc_file = FullEncryptedFile::from_bytes(&fenc_bytes)?;
        let (rel_path, decrypted) = remote_key.decrypt_full_file(fname, &fenc_file)?;
        let (new_fname, re_encrypted) =
            local_key.encrypt_full_file(&rel_path, decrypted.expose_secret())?;
        let parent = path.parent().unwrap_or(manifest_dir);
        let new_path = parent.join(new_fname);
        let stale_path = (new_path != path).then_some(path);
        return Ok(Some(PendingRekeyWrite {
            dst_path: new_path,
            bytes: re_encrypted.to_bytes(),
            stale_path,
        }));
    }
    Ok(None)
}

fn has_any_enc_files(manifest_dir: &Path) -> bool {
    WalkDir::new(manifest_dir)
        .min_depth(1)
        .into_iter()
        .filter_map(|e| e.ok())
        .any(|e| e.file_type().is_file() && is_encrypted_repo_extension(e.path()))
}

pub(super) fn rekey_cloned_manifest_for_local_vault(
    manifest_dir: &Path,
    remote_cfg: &RepoConfig,
    local_target: LocalVaultRekeyTarget<'_>,
) -> Result<(), EngineError> {
    let remote_differs = remote_cfg
        .vault
        .as_ref()
        .is_some_and(|rv| rv.vault_id != local_target.config.vault_id);
    let has_enc = has_any_enc_files(manifest_dir);
    if !has_enc && !remote_differs {
        return Ok(());
    }
    if remote_cfg
        .vault
        .as_ref()
        .is_some_and(|rv| rv.vault_id == local_target.config.vault_id)
    {
        return Ok(());
    }

    if has_enc {
        let local_manifest_stub = RepoConfig {
            vault: Some(local_target.config.clone()),
            ..Default::default()
        };
        let local_key = unlock_vault_if_needed(
            &local_manifest_stub,
            local_target.use_keyring,
            local_target.is_interactive,
            true,
        )?
        .ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))?;
        let remote_key = unlock_vault_if_needed(
            remote_cfg,
            local_target.use_keyring,
            local_target.is_interactive,
            true,
        )?
        .ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))?;
        rekey_cloned_vault_files(manifest_dir, &remote_key, &local_key)?;
    }

    let manifest_path = manifest_dir.join("dotler.toml");
    if let Some(ref old_v) = remote_cfg.vault {
        let manifest_str = fs::read_to_string(&manifest_path)?;
        let updated = update_vault_manifest_section(&manifest_str, old_v, local_target.config);
        write_file_safe(&manifest_path, updated.as_bytes())?;
    } else {
        let mut updated_cfg = RepoConfig::load_without_vault_check(&manifest_path)?;
        updated_cfg.vault = Some(local_target.config.clone());
        updated_cfg.save_atomic(&manifest_path)?;
    }
    Ok(())
}
