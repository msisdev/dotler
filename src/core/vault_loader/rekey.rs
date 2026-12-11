//! Master vault key rotation and fail-fast in-memory artifact re-keying.

use std::collections::HashSet;
use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::{LocalConfig, WalkDir};
use crate::config::repo::{RepoConfig, VaultConfig, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::{
    CONTENT_ENC_SUFFIX, EncryptedFile, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIX, VaultKey,
    VaultSlot, init_vault, is_content_enc_name, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_legacy_fenc_filename_stem,
};
use crate::crypto::{ExposeSecret, SecretString};
use crate::engine::EngineError;

use super::unlock::{read_new_passphrase, resolve_old_passphrase_for_vaults};
use super::{
    PendingRekeyWrite, VaultIdTargetRepo, VaultRotateKeyReport, collect_repos_sharing_vault_id,
    should_update_default_keyring_slot,
};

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
            let fname = entry.file_name().to_string_lossy().to_string();
            if let Some(pending) =
                keys.plan_artifact(repo_path, entry.path().to_path_buf(), &fname)?
            {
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

struct KeyRotationPlan {
    rekey_writes: Vec<PendingRekeyWrite>,
    pending_manifests: Vec<(String, PathBuf, String)>,
}

fn plan_key_rotation_for_targets(
    targets: &[VaultIdTargetRepo],
    old_vault_key: &VaultKey,
    new_vault_key: &VaultKey,
    new_base_cfg: &VaultConfig,
    resolved_override_hint: &Option<Option<String>>,
) -> Result<KeyRotationPlan, EngineError> {
    let mut all_rekey_writes = Vec::new();
    let mut pending_manifests = Vec::with_capacity(targets.len());

    for target in targets {
        let repo_writes = plan_repo_rekey_writes(
            &target.repo_path,
            &target.repo_cfg,
            old_vault_key,
            new_vault_key,
        )?;
        all_rekey_writes.extend(repo_writes);

        let target_hint = match resolved_override_hint {
            Some(override_hint) => override_hint.clone(),
            None => target.vault_cfg.vault_hint.clone(),
        };
        let target_new_cfg = VaultConfig {
            vault_id: new_base_cfg.vault_id.clone(),
            password_slot: new_base_cfg.password_slot.clone(),
            recovery_slot: new_base_cfg.recovery_slot.clone(),
            vault_hint: target_hint,
        };
        let manifest_str = fs::read_to_string(&target.manifest_path)?;
        let updated_manifest =
            update_vault_manifest_section(&manifest_str, &target.vault_cfg, &target_new_cfg);
        pending_manifests.push((
            target.label.clone(),
            target.manifest_path.clone(),
            updated_manifest,
        ));
    }

    Ok(KeyRotationPlan {
        rekey_writes: all_rekey_writes,
        pending_manifests,
    })
}

fn sync_keyring_after_key_rotation(
    old_vault_id: &str,
    new_vault_id: &str,
    old_pass: &SecretString,
    new_pass: &SecretString,
    other_repo_uses_old_vid: bool,
) -> bool {
    let mut keyring_updated = false;
    if OsKeyring::set_for_vault(new_vault_id, new_pass).is_ok() {
        keyring_updated = true;
    }
    if should_update_default_keyring_slot(old_pass, new_pass) && OsKeyring::set(new_pass).is_ok() {
        keyring_updated = true;
    }
    if !other_repo_uses_old_vid && !old_vault_id.trim().is_empty() {
        let _ = OsKeyring::delete_for_vault(old_vault_id);
    }
    keyring_updated
}

/// Replaces the master `VaultKey` with a newly generated key, re-encrypts all encrypted
/// artifacts in memory before committing to disk, updates `dotler.toml` across all
/// target repositories sharing `old_vault_id`, and synchronizes the OS keyring.
pub fn rotate_vault_key(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
    password_stdin: bool,
    new_hint: Option<&str>,
    is_interactive: bool,
) -> Result<VaultRotateKeyReport, EngineError> {
    let (active, targets, skipped_repos, other_repo_uses_old_vid) =
        collect_repos_sharing_vault_id(local_cfg, requested_label)?;

    let old_vault_id = active.vault_cfg.vault_id.clone();
    let single_target = vec![(
        active.label.clone(),
        active.manifest_path.clone(),
        active.vault_cfg.clone(),
    )];
    let old_pass =
        resolve_old_passphrase_for_vaults(&single_target, local_cfg.use_keyring, is_interactive)?;
    let old_pw_slot = VaultSlot::from_base64(&active.vault_cfg.password_slot)?;
    let old_vault_key = old_pw_slot.unwrap(&old_pass, Some(&old_vault_id))?;

    let new_pass = read_new_passphrase(
        password_stdin,
        false,
        is_interactive,
        "Enter new vault passphrase: ",
    )?;
    let (new_base_cfg, new_vault_key, new_mnemonic) = init_vault(&new_pass)?;
    let new_vault_id = new_base_cfg.vault_id.clone();

    let resolved_override_hint: Option<Option<String>> = new_hint.map(|h| {
        let trimmed = h.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_string())
    });
    let active_final_hint = match &resolved_override_hint {
        Some(override_hint) => override_hint.clone(),
        None => active.vault_cfg.vault_hint.clone(),
    };

    // Fail-fast phase: decrypt and re-encrypt every artifact across all target repos in memory
    // before touching a single file or manifest on disk.
    let plan = plan_key_rotation_for_targets(
        &targets,
        &old_vault_key,
        &new_vault_key,
        &new_base_cfg,
        &resolved_override_hint,
    )?;

    let rekeyed_files = apply_rekey_writes(plan.rekey_writes)?;

    let mut rotated_repos = Vec::with_capacity(plan.pending_manifests.len());
    for (label, manifest_path, updated_manifest) in plan.pending_manifests {
        write_file_safe(&manifest_path, updated_manifest.as_bytes())?;
        rotated_repos.push(label);
    }

    let keyring_updated = if local_cfg.use_keyring {
        sync_keyring_after_key_rotation(
            &old_vault_id,
            &new_vault_id,
            &old_pass,
            &new_pass,
            other_repo_uses_old_vid,
        )
    } else {
        false
    };

    Ok(VaultRotateKeyReport {
        status: "key_rotated".to_string(),
        old_vault_id,
        vault_id: new_vault_id,
        rotated_repos,
        skipped_repos,
        rekeyed_files,
        keyring_updated,
        new_mnemonic: new_mnemonic.phrase().to_string(),
        hint: active_final_hint,
    })
}
