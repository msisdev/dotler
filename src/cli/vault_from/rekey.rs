//! Encrypted file re-keying and manifest persistence helpers for `vault from`.

use std::path::Path;

use crate::config::local::{LocalConfig, WalkDir};
use crate::config::repo::{
    RepoConfig, VaultConfig, get_repo_config, update_vault_manifest_section,
};
use crate::config::state::write_file_safe;
use crate::core::vault_loader::{
    apply_rekey_writes, plan_repo_rekey_writes, unlock_vault_if_needed_with_prompt,
};
use crate::crypto::SecretString;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, VaultSlot, is_content_enc_name, is_full_enc_name,
    is_legacy_dotler_archive_bytes, parse_legacy_fenc_filename_stem,
    strip_legacy_content_enc_suffix,
};
use crate::engine::EngineError;

fn repo_has_rekey_candidates(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    new_vid_bytes: [u8; 8],
    old_vid_hex: Option<&str>,
) -> Result<bool, EngineError> {
    for g_name in repo_cfg.groups.keys() {
        let group_dir = crate::config::repo::group_repo_dir(repo_path, g_name);
        let delegated = repo_cfg.descendant_subpaths(g_name);
        if !group_dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&group_dir)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                !e.path().strip_prefix(&group_dir).is_ok_and(|rel| {
                    crate::config::repo::is_delegated_to_subgroup(
                        &rel.to_string_lossy(),
                        &delegated,
                    )
                })
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy();
            if is_content_enc_name(&fname) {
                let bytes = std::fs::read(entry.path())?;
                let enc_file = EncryptedFile::from_bytes(&bytes)?;
                if enc_file.vault_id != new_vid_bytes {
                    return Ok(true);
                }
            } else if is_full_enc_name(&fname) {
                let bytes = std::fs::read(entry.path())?;
                let fenc_file = FullEncryptedFile::from_bytes(&bytes)?;
                if fenc_file.vault_id != new_vid_bytes {
                    return Ok(true);
                }
            } else if strip_legacy_content_enc_suffix(&fname).is_some()
                || parse_legacy_fenc_filename_stem(&fname).is_some()
            {
                let bytes = std::fs::read(entry.path())?;
                if is_legacy_dotler_archive_bytes(&bytes, old_vid_hex) {
                    return Ok(true);
                }
            }
        }
    }
    Ok(false)
}

fn unlock_old_vault_for_rekey(
    repo_cfg: &RepoConfig,
    local_cfg: &LocalConfig,
    imported_pass: &SecretString,
    is_interactive: bool,
) -> Result<VaultKey, EngineError> {
    let old_vcfg = repo_cfg.vault.as_ref().ok_or(EngineError::Config(
        crate::config::ConfigError::MissingVaultConfig,
    ))?;
    let old_slot = VaultSlot::from_base64(&old_vcfg.password_slot)?;
    if let Ok(key) = old_slot.unwrap(imported_pass, Some(&old_vcfg.vault_id)) {
        return Ok(key);
    }
    unlock_vault_if_needed_with_prompt(
        repo_cfg,
        local_cfg.use_keyring,
        is_interactive,
        true,
        Some("Enter current vault passphrase to re-key existing files"),
    )?
    .ok_or(EngineError::Config(
        crate::config::ConfigError::MissingVaultConfig,
    ))
}

pub(super) fn rekey_repo_if_needed(
    repo_path: &Path,
    repo_cfg: &RepoConfig,
    local_cfg: &LocalConfig,
    new_vault_key: &VaultKey,
    imported_pass: &SecretString,
    is_interactive: bool,
) -> Result<usize, EngineError> {
    let old_vid_hex = repo_cfg
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str())
        .filter(|s| !s.is_empty());
    let rekeyed_writes = if repo_has_rekey_candidates(
        repo_path,
        repo_cfg,
        new_vault_key.vault_id_bytes(),
        old_vid_hex,
    )? {
        let old_vault_key =
            unlock_old_vault_for_rekey(repo_cfg, local_cfg, imported_pass, is_interactive)?;
        plan_repo_rekey_writes(repo_path, repo_cfg, &old_vault_key, new_vault_key)?
    } else {
        Vec::new()
    };
    apply_rekey_writes(rekeyed_writes)
}

pub(super) fn persist_imported_vault_manifest(
    manifest_path: &Path,
    mut repo_cfg: RepoConfig,
    imported_cfg: VaultConfig,
) -> Result<(), EngineError> {
    if let Some(ref old_vcfg) = repo_cfg.vault {
        let manifest_str = std::fs::read_to_string(manifest_path)?;
        let updated = update_vault_manifest_section(&manifest_str, old_vcfg, &imported_cfg);
        write_file_safe(manifest_path, updated.as_bytes())?;
    } else {
        repo_cfg.vault = Some(imported_cfg);
        let mut repo_cfg_res = get_repo_config(manifest_path.to_path_buf());
        repo_cfg_res.set(repo_cfg)?;
    }
    Ok(())
}
