//! Multi-repository vault passphrase and recovery slot rotation.

use std::fs;
use std::path::PathBuf;

use crate::config::local::LocalConfig;
use crate::config::repo::{RepoConfig, VaultConfig, update_vault_manifest_section};
use crate::config::state::write_file_safe;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::{VaultSlot, change_password, rotate_recovery_slot};
use crate::engine::EngineError;

use super::unlock::{read_new_passphrase, resolve_old_passphrase_for_vaults};
use super::{VaultRotateRecoveryReport, VaultRotateReport, collect_repos_sharing_vault_id};

/// Rotates vault passphrases across the specified repository or all matching registered repositories.
pub fn rotate_vault_passphrases(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
    password_stdin: bool,
    new_hint: Option<&str>,
    is_interactive: bool,
) -> Result<VaultRotateReport, EngineError> {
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

    let mut vault_targets: Vec<(String, PathBuf, VaultConfig)> = Vec::new();
    let mut skipped_repos: Vec<String> = Vec::new();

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

    let old_pass =
        resolve_old_passphrase_for_vaults(&vault_targets, local_cfg.use_keyring, is_interactive)?;
    let new_pass = read_new_passphrase(
        password_stdin,
        false,
        is_interactive,
        "Enter new vault passphrase: ",
    )?;

    let mut pending_writes: Vec<(String, PathBuf, String, String)> = Vec::new();
    let mut already_synced_repos: Vec<String> = Vec::new();
    let mut synced_vault_ids: Vec<String> = Vec::new();

    for (label, manifest_path, vault_cfg) in vault_targets {
        match change_password(&vault_cfg, &old_pass, &new_pass) {
            Ok(mut new_cfg) => {
                if let Some(h) = new_hint {
                    let trimmed = h.trim();
                    new_cfg.vault_hint = if trimmed.is_empty() {
                        None
                    } else {
                        Some(trimmed.to_string())
                    };
                }
                let manifest_str = fs::read_to_string(&manifest_path)?;
                let updated_manifest =
                    update_vault_manifest_section(&manifest_str, &vault_cfg, &new_cfg);
                pending_writes.push((label, manifest_path, updated_manifest, new_cfg.vault_id));
            }
            Err(crate::crypto::vault::VaultError::WeakPassphrase(msg)) => {
                return Err(EngineError::Vault(
                    crate::crypto::vault::VaultError::WeakPassphrase(msg),
                ));
            }
            Err(crate::crypto::vault::VaultError::InvalidSecret) => {
                if let Ok(slot) = VaultSlot::from_base64(&vault_cfg.password_slot)
                    && slot.unwrap(&new_pass, Some(&vault_cfg.vault_id)).is_ok()
                {
                    if !vault_cfg.vault_id.trim().is_empty()
                        && !synced_vault_ids.contains(&vault_cfg.vault_id)
                    {
                        synced_vault_ids.push(vault_cfg.vault_id.clone());
                    }
                    already_synced_repos.push(label);
                    continue;
                }
                if explicit_repo {
                    return Err(EngineError::Vault(
                        crate::crypto::vault::VaultError::InvalidSecret,
                    ));
                }
                skipped_repos.push(label);
            }
            Err(other) => {
                if explicit_repo {
                    return Err(EngineError::Vault(other));
                }
                skipped_repos.push(label);
            }
        }
    }

    if pending_writes.is_empty() && already_synced_repos.is_empty() {
        return Err(EngineError::Vault(
            crate::crypto::vault::VaultError::InvalidSecret,
        ));
    }

    let mut rotated_repos = Vec::new();
    let mut primary_vault_id: Option<String> = None;
    let mut target_vault_ids: Vec<String> = synced_vault_ids;

    for (label, manifest_path, updated_manifest, vault_id) in pending_writes {
        write_file_safe(&manifest_path, updated_manifest.as_bytes())?;
        if primary_vault_id.is_none() {
            primary_vault_id = Some(vault_id.clone());
        }
        if !vault_id.trim().is_empty() && !target_vault_ids.contains(&vault_id) {
            target_vault_ids.push(vault_id);
        }
        rotated_repos.push(label);
    }
    if primary_vault_id.is_none() {
        primary_vault_id = target_vault_ids.first().cloned();
    }

    let mut keyring_updated = false;
    if local_cfg.use_keyring {
        use crate::crypto::ExposeSecret;
        for vid in &target_vault_ids {
            if OsKeyring::set_for_vault(vid, &new_pass).is_ok() {
                keyring_updated = true;
            }
        }
        let existing_default = OsKeyring::get().ok().flatten();
        let should_update_default = match existing_default {
            None => true,
            Some(ref sec) => {
                sec.expose_secret() == old_pass.expose_secret()
                    || sec.expose_secret() == new_pass.expose_secret()
            }
        };
        if should_update_default && OsKeyring::set(&new_pass).is_ok() {
            keyring_updated = true;
        }
    }
    skipped_repos.sort();

    Ok(VaultRotateReport {
        status: "password_rotated".to_string(),
        rotated_repos,
        skipped_repos,
        keyring_updated,
        already_synced_repos,
        vault_id: primary_vault_id,
    })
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
    let new_recovery_slot = rotated_active_cfg.recovery_slot;
    let target_vid = active.vault_cfg.vault_id.clone();

    let mut pending_manifests = Vec::with_capacity(targets.len());
    for target in &targets {
        let updated_vcfg = VaultConfig {
            vault_id: target.vault_cfg.vault_id.clone(),
            password_slot: target.vault_cfg.password_slot.clone(),
            recovery_slot: new_recovery_slot.clone(),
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
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use crate::crypto::SecretString;
    use crate::crypto::keyring::PASSPHRASE_ENV_VAR;
    use crate::crypto::vault::init_vault;

    #[test]
    fn test_rotate_vault_passphrases_updates_all_matching_repos_and_keyring() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        let tmp = tempfile::tempdir().unwrap();
        let (repo_a, repo_b, repo_other, repo_plain, repo_missing) = (
            tmp.path().join("repo_a"),
            tmp.path().join("repo_b"),
            tmp.path().join("repo_other"),
            tmp.path().join("repo_plain"),
            tmp.path().join("repo_missing"),
        );
        for dir in [&repo_a, &repo_b, &repo_other, &repo_plain] {
            fs::create_dir_all(dir.join("shell")).unwrap();
        }

        let old_pass = SecretString::new("shared-old-pass-111".to_string());
        let other_pass = SecretString::new("third-party-pass-222".to_string());
        let (vcfg_a, vkey_a, _) = init_vault(&old_pass).unwrap();
        let (vcfg_b, vkey_b, _) = init_vault(&old_pass).unwrap();
        let (vcfg_other, _, _) = init_vault(&other_pass).unwrap();

        let enc_a = vkey_a.encrypt_file(b"secret-a-payload").unwrap().to_bytes();
        let enc_b = vkey_b.encrypt_file(b"secret-b-payload").unwrap().to_bytes();
        write_file_safe(&repo_a.join("shell/token.dotler.enc"), &enc_a).unwrap();
        write_file_safe(&repo_b.join("shell/token.dotler.enc"), &enc_b).unwrap();

        let write_vault_manifest = |dir: &Path, vcfg: &VaultConfig| {
            let content = format!(
                "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"* enc\"\n",
                vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
            );
            write_file_safe(&dir.join("dotler.toml"), content.as_bytes()).unwrap();
        };
        write_vault_manifest(&repo_a, &vcfg_a);
        write_vault_manifest(&repo_b, &vcfg_b);
        write_vault_manifest(&repo_other, &vcfg_other);
        write_file_safe(
            &repo_plain.join("dotler.toml"),
            b"[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"*\"\n",
        )
        .unwrap();

        let mut local_cfg = LocalConfig::default();
        for (name, dir) in [
            ("repo_a", &repo_a),
            ("repo_b", &repo_b),
            ("repo_other", &repo_other),
            ("repo_plain", &repo_plain),
            ("repo_missing", &repo_missing),
        ] {
            local_cfg
                .repos
                .insert(name.to_string(), dir.to_string_lossy().to_string());
        }

        OsKeyring::push_mock_prompt_reply("wrong-old-pass-000");
        assert!(rotate_vault_passphrases(&local_cfg, None, false, None, true).is_err());
        assert!(OsKeyring::get().unwrap().is_none());

        OsKeyring::set(&old_pass).unwrap();
        OsKeyring::push_mock_prompt_reply("shared-new-pass-999");
        let report =
            rotate_vault_passphrases(&local_cfg, None, false, Some("updated-hint"), true).unwrap();
        assert_eq!(report.status, "password_rotated");
        assert_eq!(
            report.rotated_repos,
            vec!["repo_a".to_string(), "repo_b".to_string()]
        );
        assert_eq!(
            report.skipped_repos,
            vec!["repo_missing", "repo_other", "repo_plain"]
        );
        assert!(report.keyring_updated);

        let keyring_secret = OsKeyring::get().unwrap().unwrap();
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(&keyring_secret),
            "shared-new-pass-999"
        );
        for (repo_dir, orig_enc, expected) in [
            (&repo_a, &enc_a, b"secret-a-payload".as_slice()),
            (&repo_b, &enc_b, b"secret-b-payload".as_slice()),
        ] {
            let disk_enc = fs::read(repo_dir.join("shell/token.dotler.enc")).unwrap();
            assert_eq!(&disk_enc, orig_enc);
            let vcfg = RepoConfig::load(&repo_dir.join("dotler.toml"))
                .unwrap()
                .vault
                .unwrap();
            assert_eq!(vcfg.vault_hint.as_deref(), Some("updated-hint"));
            let slot = VaultSlot::from_base64(&vcfg.password_slot).unwrap();
            assert!(slot.unwrap(&old_pass, Some(&vcfg.vault_id)).is_err());
            let unlocked = slot.unwrap(&keyring_secret, Some(&vcfg.vault_id)).unwrap();
            let dec = unlocked
                .decrypt_file(&crate::crypto::vault::EncryptedFile::from_bytes(&disk_enc).unwrap())
                .unwrap();
            assert_eq!(
                crate::crypto::ExposeSecret::expose_secret(&dec).as_slice(),
                expected
            );
        }
        assert_eq!(
            RepoConfig::load(&repo_other.join("dotler.toml"))
                .unwrap()
                .vault
                .unwrap()
                .password_slot,
            vcfg_other.password_slot
        );
    }

    #[test]
    fn test_rotate_vault_passphrases_preserves_other_vault_slots_and_nonmatching_default() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        let tmp = tempfile::tempdir().unwrap();
        let repo_a = tmp.path().join("repo_a");
        let repo_b = tmp.path().join("repo_b");
        fs::create_dir_all(&repo_a).unwrap();
        fs::create_dir_all(&repo_b).unwrap();

        let pass_a = SecretString::new("vault-a-old-pass".to_string());
        let pass_b = SecretString::new("vault-b-stay-pass".to_string());
        let (vcfg_a, _, _) = init_vault(&pass_a).unwrap();
        let (vcfg_b, _, _) = init_vault(&pass_b).unwrap();

        let write_manifest = |dir: &Path, vcfg: &VaultConfig| {
            let content = format!(
                "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
                vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
            );
            write_file_safe(&dir.join("dotler.toml"), content.as_bytes()).unwrap();
        };
        write_manifest(&repo_a, &vcfg_a);
        write_manifest(&repo_b, &vcfg_b);

        let mut local_cfg = LocalConfig::default();
        local_cfg
            .repos
            .insert("a".to_string(), repo_a.to_string_lossy().to_string());
        local_cfg
            .repos
            .insert("b".to_string(), repo_b.to_string_lossy().to_string());

        // Set default slot to vault_b's passphrase, while vault_a has its own <vid_a> slot
        OsKeyring::set(&pass_b).unwrap();
        OsKeyring::set_for_vault(&vcfg_a.vault_id, &pass_a).unwrap();
        OsKeyring::set_for_vault(&vcfg_b.vault_id, &pass_b).unwrap();

        OsKeyring::push_mock_prompt_reply("vault-a-rotated-new");
        let report = rotate_vault_passphrases(&local_cfg, Some("a"), false, None, true).unwrap();
        assert_eq!(report.rotated_repos, vec!["a".to_string()]);
        assert!(report.keyring_updated);

        // <vid_a> updated to new pass, <vid_b> and non-matching default preserved
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(
                &OsKeyring::get_for_vault(&vcfg_a.vault_id).unwrap().unwrap()
            ),
            "vault-a-rotated-new"
        );
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(
                &OsKeyring::get_for_vault(&vcfg_b.vault_id).unwrap().unwrap()
            ),
            "vault-b-stay-pass"
        );
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(&OsKeyring::get().unwrap().unwrap()),
            "vault-b-stay-pass"
        );
    }

    #[test]
    fn test_rotate_vault_recovery_syncs_shared_vault_id_repos_without_touching_ciphertext() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        let tmp = tempfile::tempdir().unwrap();
        let repo_a = tmp.path().join("repo_a");
        let repo_b = tmp.path().join("repo_b");
        let repo_other = tmp.path().join("repo_other");
        for dir in [&repo_a, &repo_b, &repo_other] {
            fs::create_dir_all(dir.join("sec")).unwrap();
        }

        let pass = SecretString::new("shared-vault-pass-123".to_string());
        let (vcfg_shared, vkey_shared, old_mnemonic) = init_vault(&pass).unwrap();
        let (vcfg_other, _, other_mnemonic) = init_vault(&pass).unwrap();

        let enc_a = vkey_shared.encrypt_file(b"secret-a").unwrap().to_bytes();
        let (fenc_name, fenc_file) = vkey_shared
            .encrypt_full_file("sub/hidden.key", b"hidden-b")
            .unwrap();
        let fenc_bytes = fenc_file.to_bytes();
        write_file_safe(&repo_a.join("sec/a.dotler.enc"), &enc_a).unwrap();
        write_file_safe(&repo_b.join("sec").join(&fenc_name), &fenc_bytes).unwrap();

        let write_manifest = |dir: &Path, vcfg: &VaultConfig| {
            let content = format!(
                "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"* enc\"\n",
                vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
            );
            write_file_safe(&dir.join("dotler.toml"), content.as_bytes()).unwrap();
        };
        write_manifest(&repo_a, &vcfg_shared);
        write_manifest(&repo_b, &vcfg_shared);
        write_manifest(&repo_other, &vcfg_other);

        let mut local_cfg = LocalConfig {
            default_repo: Some("a".to_string()),
            ..Default::default()
        };
        local_cfg
            .repos
            .insert("a".to_string(), repo_a.to_string_lossy().to_string());
        local_cfg
            .repos
            .insert("b".to_string(), repo_b.to_string_lossy().to_string());
        local_cfg.repos.insert(
            "other".to_string(),
            repo_other.to_string_lossy().to_string(),
        );

        OsKeyring::set_for_vault(&vcfg_shared.vault_id, &pass).unwrap();

        let report = rotate_vault_recovery(&local_cfg, None, false, false).unwrap();
        assert_eq!(report.status, "recovery_rotated");
        assert_eq!(report.vault_id, vcfg_shared.vault_id);
        assert_eq!(report.rotated_repos, vec!["a".to_string(), "b".to_string()]);
        assert_eq!(report.skipped_repos, vec!["other".to_string()]);
        assert_ne!(report.new_mnemonic, old_mnemonic.phrase());

        // Ciphertexts are untouched byte-for-byte
        assert_eq!(fs::read(repo_a.join("sec/a.dotler.enc")).unwrap(), enc_a);
        assert_eq!(
            fs::read(repo_b.join("sec").join(&fenc_name)).unwrap(),
            fenc_bytes
        );

        // Both a and b accept the new mnemonic and reject the old one; password_slot unchanged
        let new_m_secret = SecretString::new(report.new_mnemonic.clone());
        for dir in [&repo_a, &repo_b] {
            let loaded = RepoConfig::load(&dir.join("dotler.toml"))
                .unwrap()
                .vault
                .unwrap();
            assert_eq!(loaded.vault_id, vcfg_shared.vault_id);
            assert_eq!(loaded.password_slot, vcfg_shared.password_slot);
            assert_ne!(loaded.recovery_slot, vcfg_shared.recovery_slot);
            let rec_slot = VaultSlot::from_base64(&loaded.recovery_slot).unwrap();
            assert!(
                rec_slot
                    .unwrap(&old_mnemonic.0, Some(&loaded.vault_id))
                    .is_err()
            );
            let recovered_key = rec_slot
                .unwrap(&new_m_secret, Some(&loaded.vault_id))
                .unwrap();
            assert_eq!(recovered_key.expose(), vkey_shared.expose());
        }

        // Unrelated repo_other still uses its original mnemonic
        let other_loaded = RepoConfig::load(&repo_other.join("dotler.toml"))
            .unwrap()
            .vault
            .unwrap();
        assert_eq!(other_loaded.recovery_slot, vcfg_other.recovery_slot);
        let other_rec_slot = VaultSlot::from_base64(&other_loaded.recovery_slot).unwrap();
        assert!(
            other_rec_slot
                .unwrap(&other_mnemonic.0, Some(&other_loaded.vault_id))
                .is_ok()
        );
    }
}
