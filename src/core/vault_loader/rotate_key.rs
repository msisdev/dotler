//! Master vault key rotation across repositories sharing a `vault_id`.

use std::fs;
use std::path::PathBuf;

use crate::config::local::LocalConfig;
use crate::config::repo::{VaultConfig, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::crypto::SecretString;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::{VaultKey, VaultSlot, init_vault};
use crate::engine::EngineError;

use super::rekey::{apply_rekey_writes, plan_repo_rekey_writes};
use super::reports::{PendingRekeyWrite, VaultRotateKeyReport};
use super::targets::{
    VaultIdTargetRepo, collect_repos_sharing_vault_id, normalize_hint,
    should_update_default_keyring_slot,
};
use super::unlock::{read_new_passphrase, resolve_old_passphrase_for_vaults};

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

    let resolved_override_hint: Option<Option<String>> = new_hint.map(normalize_hint);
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
