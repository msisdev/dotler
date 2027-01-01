//! Multi-repository vault recovery mnemonic slot rotation.

use std::fs;
use std::path::PathBuf;

use crate::config::local::LocalConfig;
use crate::config::repo::{VaultConfig, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::rotate_recovery_slot;
use crate::engine::EngineError;

use super::reports::VaultRotateRecoveryReport;
use super::targets::{VaultIdTargetRepo, collect_repos_sharing_vault_id};
use super::unlock::{read_new_passphrase, resolve_old_passphrase_for_vaults};

fn plan_recovery_manifest_updates(
    targets: &[VaultIdTargetRepo],
    new_recovery_slot: &str,
) -> Result<Vec<(String, PathBuf, String)>, EngineError> {
    let mut pending_manifests = Vec::with_capacity(targets.len());
    for target in targets {
        let updated_vcfg = VaultConfig {
            vault_id: target.vault_cfg.vault_id.clone(),
            password_slot: target.vault_cfg.password_slot.clone(),
            recovery_slot: new_recovery_slot.to_string(),
            vault_hint: target.vault_cfg.vault_hint.clone(),
        };
        let manifest_str = fs::read_to_string(&target.manifest_path)?;
        let updated_manifest =
            update_vault_manifest_section(&manifest_str, &target.vault_cfg, &updated_vcfg);
        pending_manifests.push((
            target.label.clone(),
            target.manifest_path.clone(),
            updated_manifest,
        ));
    }
    Ok(pending_manifests)
}

/// Rotates the 12-word recovery mnemonic slot across the specified repository or all
/// locally registered repositories sharing the active repository's `vault_id`.
pub fn rotate_vault_recovery(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
    password_stdin: bool,
    is_interactive: bool,
) -> Result<VaultRotateRecoveryReport, EngineError> {
    let (active, targets, skipped_repos, _) =
        collect_repos_sharing_vault_id(local_cfg, requested_label)?;

    let current_pass = if password_stdin {
        read_new_passphrase(
            true,
            false,
            is_interactive,
            "Enter current vault passphrase: ",
        )?
    } else {
        let single_target = vec![(
            active.label.clone(),
            active.manifest_path.clone(),
            active.vault_cfg.clone(),
        )];
        resolve_old_passphrase_for_vaults(&single_target, local_cfg.use_keyring, is_interactive)?
    };

    let (rotated_active_cfg, new_mnemonic) =
        rotate_recovery_slot(&active.vault_cfg, &current_pass)?;
    let target_vid = active.vault_cfg.vault_id.clone();

    let pending_manifests =
        plan_recovery_manifest_updates(&targets, &rotated_active_cfg.recovery_slot)?;

    let mut rotated_repos = Vec::with_capacity(pending_manifests.len());
    for (label, manifest_path, updated_manifest) in pending_manifests {
        write_file_safe(&manifest_path, updated_manifest.as_bytes())?;
        rotated_repos.push(label);
    }

    if local_cfg.use_keyring
        && !target_vid.trim().is_empty()
        && OsKeyring::get_for_vault(&target_vid)
            .ok()
            .flatten()
            .is_none()
    {
        let _ = OsKeyring::set_with_fallback(Some(&target_vid), &current_pass);
    }

    Ok(VaultRotateRecoveryReport {
        status: "recovery_rotated".to_string(),
        vault_id: target_vid,
        rotated_repos,
        skipped_repos,
        new_mnemonic: new_mnemonic.phrase().to_string(),
        hint: active.vault_cfg.vault_hint.clone(),
    })
}
