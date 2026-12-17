//! Multi-repository vault passphrase rotation.

use std::fs;
use std::path::PathBuf;

use crate::config::local::LocalConfig;
use crate::config::repo::{RepoConfig, VaultConfig, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::crypto::SecretString;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::{VaultSlot, change_password};
use crate::engine::EngineError;

use super::reports::VaultRotateReport;
use super::targets::{normalize_hint, should_update_default_keyring_slot};
use super::unlock::{read_new_passphrase, resolve_old_passphrase_for_vaults};

type VaultTargetEntry = (String, PathBuf, VaultConfig);

struct PassphraseRotationTargets {
    vault_targets: Vec<VaultTargetEntry>,
    skipped_repos: Vec<String>,
}

#[derive(Default)]
struct PassphraseRotationPlan {
    pending_writes: Vec<(String, PathBuf, String, String)>,
    synced_hint_writes: Vec<(PathBuf, String)>,
    already_synced_repos: Vec<String>,
    synced_vault_ids: Vec<String>,
    skipped_repos: Vec<String>,
}

impl PassphraseRotationPlan {
    fn try_record_already_synced(
        &mut self,
        label: &str,
        manifest_path: PathBuf,
        vault_cfg: &VaultConfig,
        new_pass: &SecretString,
        new_hint: Option<&str>,
    ) -> Result<bool, EngineError> {
        let Ok(slot) = VaultSlot::from_base64(&vault_cfg.password_slot) else {
            return Ok(false);
        };
        if slot.unwrap(new_pass, Some(&vault_cfg.vault_id)).is_err() {
            return Ok(false);
        }

        if !vault_cfg.vault_id.trim().is_empty()
            && !self.synced_vault_ids.contains(&vault_cfg.vault_id)
        {
            self.synced_vault_ids.push(vault_cfg.vault_id.clone());
        }
        if let Some(h) = new_hint {
            let desired_hint = normalize_hint(h);
            if vault_cfg.vault_hint != desired_hint {
                let mut updated_cfg = vault_cfg.clone();
                updated_cfg.vault_hint = desired_hint;
                let manifest_str = fs::read_to_string(&manifest_path)?;
                let updated_manifest =
                    update_vault_manifest_section(&manifest_str, vault_cfg, &updated_cfg);
                self.synced_hint_writes
                    .push((manifest_path, updated_manifest));
            }
        }
        self.already_synced_repos.push(label.to_string());
        Ok(true)
    }
}

fn collect_passphrase_rotation_targets(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<PassphraseRotationTargets, EngineError> {
    let candidates: Vec<(String, PathBuf)> = if let Some(label) = requested_label {
        let (resolved_label, path) = local_cfg
            .resolve_repo(Some(label))
            .map_err(EngineError::Config)?;
        vec![(resolved_label, path)]
    } else {
        local_cfg.candidate_repos_with_cwd()
    };

    let explicit_repo = requested_label.is_some();
    if candidates.is_empty() {
        return Err(EngineError::Config(
            crate::config::ConfigError::NoReposConfigured,
        ));
    }

    let mut vault_targets = Vec::new();
    let mut skipped_repos = Vec::new();

    for (label, repo_path) in candidates {
        let manifest_path = repo_path.join("dotler.toml");
        if !manifest_path.is_file() {
            if explicit_repo {
                return Err(EngineError::Config(
                    crate::config::ConfigError::RepoPathNotFound(repo_path.display().to_string()),
                ));
            }
            skipped_repos.push(label);
            continue;
        }

        let repo_cfg = match RepoConfig::load(&manifest_path) {
            Ok(cfg) => cfg,
            Err(e) if explicit_repo => return Err(EngineError::Config(e)),
            Err(_) => {
                skipped_repos.push(label);
                continue;
            }
        };

        match repo_cfg.vault {
            Some(vault_cfg) => vault_targets.push((label, manifest_path, vault_cfg)),
            None if explicit_repo => {
                return Err(EngineError::VaultLocked {
                    reason: "Vault is not configured".to_string(),
                });
            }
            None => skipped_repos.push(label),
        }
    }

    if vault_targets.is_empty() {
        return Err(EngineError::VaultLocked {
            reason: "Vault is not configured in any registered repository".to_string(),
        });
    }

    Ok(PassphraseRotationTargets {
        vault_targets,
        skipped_repos,
    })
}

fn plan_passphrase_manifest_updates(
    vault_targets: Vec<VaultTargetEntry>,
    skipped_repos: Vec<String>,
    old_pass: &SecretString,
    new_pass: &SecretString,
    new_hint: Option<&str>,
    explicit_repo: bool,
) -> Result<PassphraseRotationPlan, EngineError> {
    let mut plan = PassphraseRotationPlan {
        skipped_repos,
        ..Default::default()
    };

    for (label, manifest_path, vault_cfg) in vault_targets {
        match change_password(&vault_cfg, old_pass, new_pass) {
            Ok(mut new_cfg) => {
                if let Some(h) = new_hint {
                    new_cfg.vault_hint = normalize_hint(h);
                }
                let manifest_str = fs::read_to_string(&manifest_path)?;
                let updated_manifest =
                    update_vault_manifest_section(&manifest_str, &vault_cfg, &new_cfg);
                plan.pending_writes.push((
                    label,
                    manifest_path,
                    updated_manifest,
                    new_cfg.vault_id,
                ));
            }
            Err(crate::crypto::vault::VaultError::WeakPassphrase(msg)) => {
                return Err(EngineError::Vault(
                    crate::crypto::vault::VaultError::WeakPassphrase(msg),
                ));
            }
            Err(crate::crypto::vault::VaultError::InvalidSecret) => {
                if plan.try_record_already_synced(
                    &label,
                    manifest_path,
                    &vault_cfg,
                    new_pass,
                    new_hint,
                )? {
                    continue;
                }
                if explicit_repo {
                    return Err(EngineError::Vault(
                        crate::crypto::vault::VaultError::InvalidSecret,
                    ));
                }
                plan.skipped_repos.push(label);
            }
            Err(other) => {
                if explicit_repo {
                    return Err(EngineError::Vault(other));
                }
                plan.skipped_repos.push(label);
            }
        }
    }

    if plan.pending_writes.is_empty() && plan.already_synced_repos.is_empty() {
        return Err(EngineError::Vault(
            crate::crypto::vault::VaultError::InvalidSecret,
        ));
    }

    Ok(plan)
}

fn sync_keyring_after_passphrase_rotation(
    target_vault_ids: &[String],
    old_pass: &SecretString,
    new_pass: &SecretString,
) -> bool {
    let mut keyring_updated = false;
    for vid in target_vault_ids {
        if OsKeyring::set_for_vault(vid, new_pass).is_ok() {
            keyring_updated = true;
        }
    }
    if should_update_default_keyring_slot(old_pass, new_pass) && OsKeyring::set(new_pass).is_ok() {
        keyring_updated = true;
    }
    keyring_updated
}

/// Rotates vault passphrases across the specified repository or all matching registered repositories.
pub fn rotate_vault_passphrases(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
    password_stdin: bool,
    new_hint: Option<&str>,
    is_interactive: bool,
) -> Result<VaultRotateReport, EngineError> {
    let targets = collect_passphrase_rotation_targets(local_cfg, requested_label)?;

    let old_pass = resolve_old_passphrase_for_vaults(
        &targets.vault_targets,
        local_cfg.use_keyring,
        is_interactive,
    )?;
    let new_pass = read_new_passphrase(
        password_stdin,
        false,
        is_interactive,
        "Enter new vault passphrase: ",
    )?;

    let mut plan = plan_passphrase_manifest_updates(
        targets.vault_targets,
        targets.skipped_repos,
        &old_pass,
        &new_pass,
        new_hint,
        requested_label.is_some(),
    )?;

    let mut rotated_repos = Vec::new();
    let mut primary_vault_id: Option<String> = None;
    let mut target_vault_ids = plan.synced_vault_ids;

    for (label, manifest_path, updated_manifest, vault_id) in plan.pending_writes {
        write_file_safe(&manifest_path, updated_manifest.as_bytes())?;
        if primary_vault_id.is_none() {
            primary_vault_id = Some(vault_id.clone());
        }
        if !vault_id.trim().is_empty() && !target_vault_ids.contains(&vault_id) {
            target_vault_ids.push(vault_id);
        }
        rotated_repos.push(label);
    }
    for (manifest_path, updated_manifest) in plan.synced_hint_writes {
        write_file_safe(&manifest_path, updated_manifest.as_bytes())?;
    }
    if primary_vault_id.is_none() {
        primary_vault_id = target_vault_ids.first().cloned();
    }

    let keyring_updated = if local_cfg.use_keyring {
        sync_keyring_after_passphrase_rotation(&target_vault_ids, &old_pass, &new_pass)
    } else {
        false
    };
    plan.skipped_repos.sort();

    Ok(VaultRotateReport {
        status: "password_rotated".to_string(),
        rotated_repos,
        skipped_repos: plan.skipped_repos,
        keyring_updated,
        already_synced_repos: plan.already_synced_repos,
        vault_id: primary_vault_id,
    })
}
