//! Conditional vault master key unlocking and passphrase resolution.

use std::path::PathBuf;

use crate::config::repo::{RepoConfig, VaultConfig};
use crate::crypto::SecretString;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{VaultKey, VaultSlot};
use crate::engine::EngineError;

/// Conditionally unlocks the repository [`VaultKey`] using environment variables, OS keyring,
/// or interactive terminal prompt.
pub fn unlock_vault_if_needed(
    repo_cfg: &RepoConfig,
    use_keyring: bool,
    is_interactive: bool,
    required: bool,
) -> Result<Option<VaultKey>, EngineError> {
    unlock_vault_if_needed_with_prompt(repo_cfg, use_keyring, is_interactive, required, None)
}

/// Conditionally unlocks the repository [`VaultKey`] with an optional custom prompt prefix.
pub fn unlock_vault_if_needed_with_prompt(
    repo_cfg: &RepoConfig,
    use_keyring: bool,
    is_interactive: bool,
    required: bool,
    prompt_prefix: Option<&str>,
) -> Result<Option<VaultKey>, EngineError> {
    let Some(vault_cfg) = repo_cfg.vault.as_ref() else {
        if required {
            return Err(EngineError::Config(
                crate::config::ConfigError::MissingVaultConfig,
            ));
        }
        return Ok(None);
    };

    let slot = VaultSlot::from_base64(&vault_cfg.password_slot)?;
    let has_vault_id = !vault_cfg.vault_id.trim().is_empty();

    // Tier 1: OS Keyring (<vault_id> slot -> default slot fallback)
    if use_keyring {
        if has_vault_id
            && let Ok(Some(sec)) = OsKeyring::get_for_vault(&vault_cfg.vault_id)
            && let Ok(key) = slot.unwrap(&sec, Some(&vault_cfg.vault_id))
        {
            return Ok(Some(key));
        }

        if let Ok(Some(sec)) = OsKeyring::get()
            && let Ok(key) = slot.unwrap(&sec, Some(&vault_cfg.vault_id))
        {
            if has_vault_id {
                let _ = OsKeyring::set_for_vault(&vault_cfg.vault_id, &sec);
            }
            return Ok(Some(key));
        }
    }

    // Tier 2: DOTLER_PASSPHRASE environment variable
    if let Ok(env_pass) = std::env::var(PASSPHRASE_ENV_VAR) {
        let trimmed = env_pass.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            let secret = SecretString::new(trimmed.to_string());
            match slot.unwrap(&secret, Some(&vault_cfg.vault_id)) {
                Ok(key) => {
                    if use_keyring && has_vault_id {
                        let _ = OsKeyring::set_for_vault(&vault_cfg.vault_id, &secret);
                    }
                    return Ok(Some(key));
                }
                Err(e) if !is_interactive && required => return Err(EngineError::Vault(e)),
                Err(_) => {}
            }
        }
    }

    if !required {
        return Ok(None);
    }

    if !is_interactive {
        let reason = if use_keyring {
            "Passphrase required in non-interactive mode. Run 'dotler vault init' or export DOTLER_PASSPHRASE.".to_string()
        } else {
            "Passphrase required in non-interactive mode (OS keyring is disabled via use_keyring = false). Export DOTLER_PASSPHRASE.".to_string()
        };
        return Err(EngineError::VaultLocked { reason });
    }

    // Tier 3: Interactive TTY prompt
    let prefix = prompt_prefix.unwrap_or("Enter dotler vault passphrase");
    let prompt_msg = match vault_cfg
        .vault_hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(h) => format!("{prefix} (hint: {h}): "),
        None => format!("{prefix}: "),
    };
    let resolved = OsKeyring::prompt_passphrase_with_message(&prompt_msg)
        .map_err(|e| EngineError::Crypto(crate::crypto::CryptoError::Keyring(e)))?;
    let key = slot.unwrap(&resolved.secret, Some(&vault_cfg.vault_id))?;

    if use_keyring {
        let _ = OsKeyring::set_with_fallback(Some(&vault_cfg.vault_id), &resolved.secret);
    }

    Ok(Some(key))
}

/// Resolves the current passphrase matching at least one target vault.
pub fn resolve_old_passphrase_for_vaults(
    vault_targets: &[(String, PathBuf, VaultConfig)],
    use_keyring: bool,
    is_interactive: bool,
) -> Result<SecretString, EngineError> {
    let matches_any = |candidate: &SecretString| -> bool {
        vault_targets.iter().any(|(_, _, vcfg)| {
            VaultSlot::from_base64(&vcfg.password_slot)
                .ok()
                .and_then(|slot| slot.unwrap(candidate, Some(&vcfg.vault_id)).ok())
                .is_some()
        })
    };

    // Tier 1: OS Keyring (<vault_id> slots -> default slot)
    if use_keyring {
        for (_, _, vcfg) in vault_targets {
            if !vcfg.vault_id.trim().is_empty()
                && let Ok(Some(sec)) = OsKeyring::get_for_vault(&vcfg.vault_id)
                && matches_any(&sec)
            {
                return Ok(sec);
            }
        }
        if let Ok(Some(sec)) = OsKeyring::get()
            && matches_any(&sec)
        {
            return Ok(sec);
        }
    }

    // Tier 2: DOTLER_PASSPHRASE environment variable
    if let Ok(env_pass) = std::env::var(PASSPHRASE_ENV_VAR) {
        let trimmed = env_pass.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            let secret = SecretString::new(trimmed.to_string());
            if matches_any(&secret) || !is_interactive {
                return Ok(secret);
            }
        }
    }

    if !is_interactive {
        let reason = if use_keyring {
            "Current passphrase required in non-interactive mode. Run 'dotler vault init' or export DOTLER_PASSPHRASE.".to_string()
        } else {
            "Current passphrase required in non-interactive mode (OS keyring is disabled via use_keyring = false). Export DOTLER_PASSPHRASE.".to_string()
        };
        return Err(EngineError::VaultLocked { reason });
    }

    let first_hint = vault_targets
        .iter()
        .filter_map(|(_, _, vcfg)| vcfg.vault_hint.as_deref())
        .map(str::trim)
        .find(|s| !s.is_empty());
    let prompt_msg = match first_hint {
        Some(h) => format!("Enter current vault passphrase (hint: {h}): "),
        None => "Enter current vault passphrase: ".to_string(),
    };

    let resolved = OsKeyring::prompt_passphrase_with_message(&prompt_msg)
        .map_err(|e| EngineError::Crypto(crate::crypto::CryptoError::Keyring(e)))?;
    if !matches_any(&resolved.secret) {
        return Err(EngineError::Vault(
            crate::crypto::vault::VaultError::InvalidSecret,
        ));
    }
    Ok(resolved.secret)
}

/// Reads a new passphrase from stdin, environment variable, or interactive prompt.
pub fn read_new_passphrase(
    password_stdin: bool,
    allow_env_var: bool,
    is_interactive: bool,
    prompt_msg: &str,
) -> Result<SecretString, EngineError> {
    if password_stdin {
        let mut line = String::new();
        std::io::stdin().read_line(&mut line)?;
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            return Err(EngineError::Crypto(crate::crypto::CryptoError::Vault(
                crate::crypto::vault::VaultError::WeakPassphrase(
                    "Passphrase cannot be empty".to_string(),
                ),
            )));
        }
        return Ok(SecretString::new(trimmed.to_string()));
    }

    if allow_env_var && let Ok(env_pass) = std::env::var(PASSPHRASE_ENV_VAR) {
        let trimmed = env_pass.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            return Ok(SecretString::new(trimmed.to_string()));
        }
    }

    if !is_interactive {
        let reason = if allow_env_var {
            "Passphrase required in non-interactive mode. Pass '--password-stdin' or export DOTLER_PASSPHRASE.".to_string()
        } else {
            "New passphrase required in non-interactive mode. Pass '--password-stdin'.".to_string()
        };
        return Err(EngineError::VaultLocked { reason });
    }

    let resolved = OsKeyring::prompt_passphrase_with_message(prompt_msg)
        .map_err(|e| EngineError::Crypto(crate::crypto::CryptoError::Keyring(e)))?;
    Ok(resolved.secret)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::vault::{change_password, init_vault};

    #[test]
    fn non_interactive_encrypted_repo_returns_vault_locked() {
        let _guard = crate::crypto::keyring::MOCK_KEYRING_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        OsKeyring::enable_mock();
        OsKeyring::clear_mock();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }

        let pass = SecretString::new("test-secret-123".to_string());
        let (vault_cfg, _, _) = init_vault(&pass).unwrap();
        let repo_cfg = RepoConfig {
            vault: Some(vault_cfg),
            ..Default::default()
        };

        let err = unlock_vault_if_needed(&repo_cfg, true, false, true).unwrap_err();
        assert!(matches!(err, EngineError::VaultLocked { .. }));
        assert_eq!(err.exit_code(), 4);

        OsKeyring::clear_mock();
        OsKeyring::disable_mock();
    }

    #[test]
    fn multi_vault_isolation_and_default_fallback_unlock() {
        let _guard = crate::crypto::keyring::MOCK_KEYRING_TEST_LOCK
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        OsKeyring::enable_mock();
        OsKeyring::clear_mock();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }

        let pass_pub = SecretString::new("public-dots-pass-111".to_string());
        let pass_priv = SecretString::new("private-vault-pass-222".to_string());
        let (vcfg_pub, key_pub, _) = init_vault(&pass_pub).unwrap();
        let (vcfg_priv, key_priv, _) = init_vault(&pass_priv).unwrap();
        let repo_pub = RepoConfig {
            vault: Some(vcfg_pub.clone()),
            ..Default::default()
        };
        let repo_priv = RepoConfig {
            vault: Some(vcfg_priv.clone()),
            ..Default::default()
        };

        // Store both passphrases using set_with_fallback:
        // public fills <vid_pub> + default; private fills <vid_priv> without touching default.
        OsKeyring::set_with_fallback(Some(&vcfg_pub.vault_id), &pass_pub).unwrap();
        OsKeyring::set_with_fallback(Some(&vcfg_priv.vault_id), &pass_priv).unwrap();

        // Both unlock non-interactively in Tier 1 without env vars or prompt
        let unlocked_pub = unlock_vault_if_needed(&repo_pub, true, false, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked_pub.vault_id(), key_pub.vault_id());

        let unlocked_priv = unlock_vault_if_needed(&repo_priv, true, false, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked_priv.vault_id(), key_priv.vault_id());

        // Fallback test: delete <vid_pub> slot; public still unlocks via default slot
        OsKeyring::delete_for_vault(&vcfg_pub.vault_id).unwrap();
        let unlocked_pub_fallback = unlock_vault_if_needed(&repo_pub, true, false, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked_pub_fallback.vault_id(), key_pub.vault_id());

        // Interactive unlock on a missing <vid_pub> slot auto-populates <vid_pub>
        let (vcfg_fresh, key_fresh, _) =
            init_vault(&SecretString::new("fresh-pass-333".into())).unwrap();
        let repo_fresh = RepoConfig {
            vault: Some(vcfg_fresh.clone()),
            ..Default::default()
        };
        OsKeyring::push_mock_prompt_reply("fresh-pass-333");
        let unlocked_fresh = unlock_vault_if_needed(&repo_fresh, true, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked_fresh.vault_id(), key_fresh.vault_id());
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(
                &OsKeyring::get_for_vault(&vcfg_fresh.vault_id)
                    .unwrap()
                    .unwrap()
            ),
            "fresh-pass-333"
        );

        OsKeyring::clear_mock();
        OsKeyring::disable_mock();
    }

    #[test]
    fn test_interactive_prompt_unlocks_vault_and_autosaves_to_keyring() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        let pass = SecretString::new("interactive-day0-secret".to_string());
        let (vault_cfg, expected_key, _mnemonic) = init_vault(&pass).unwrap();
        let repo_cfg = RepoConfig {
            vault: Some(vault_cfg.clone()),
            ..Default::default()
        };

        assert!(OsKeyring::get().unwrap().is_none());
        OsKeyring::push_mock_prompt_reply("interactive-day0-secret");

        let unlocked = unlock_vault_if_needed(&repo_cfg, true, true, true)
            .expect("interactive unlock must succeed")
            .expect("vault key must be returned");
        assert_eq!(unlocked.vault_id(), expected_key.vault_id());
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(&OsKeyring::get().unwrap().unwrap()),
            "interactive-day0-secret"
        );

        OsKeyring::push_mock_prompt_reply("rotated-new-secret-999");
        let targets = vec![(
            "primary".to_string(),
            PathBuf::from("/tmp/dummy"),
            vault_cfg.clone(),
        )];
        let resolved_old = resolve_old_passphrase_for_vaults(&targets, true, true).unwrap();
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(&resolved_old),
            "interactive-day0-secret"
        );

        let resolved_new =
            read_new_passphrase(false, false, true, "Enter new vault passphrase: ").unwrap();
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(&resolved_new),
            "rotated-new-secret-999"
        );

        let rotated_cfg = change_password(&vault_cfg, &resolved_old, &resolved_new).unwrap();
        let rotated_slot = VaultSlot::from_base64(&rotated_cfg.password_slot).unwrap();
        assert!(
            rotated_slot
                .unwrap(&resolved_new, Some(&rotated_cfg.vault_id))
                .is_ok()
        );
    }

    #[test]
    fn test_unlock_vault_if_needed_respects_use_keyring_false() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        let pass = SecretString::new("keyring-disabled-secret-123".to_string());
        let (mut vault_cfg, expected_key, _) = init_vault(&pass).unwrap();
        vault_cfg.vault_hint = Some("my hint".to_string());
        let repo_cfg = RepoConfig {
            vault: Some(vault_cfg),
            ..Default::default()
        };

        OsKeyring::set(&pass).unwrap();
        assert!(unlock_vault_if_needed(&repo_cfg, false, false, true).is_err());

        OsKeyring::clear_mock();
        OsKeyring::push_mock_prompt_reply("keyring-disabled-secret-123");
        let unlocked = unlock_vault_if_needed(&repo_cfg, false, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked.vault_id(), expected_key.vault_id());
        assert!(OsKeyring::get().unwrap().is_none());
    }

    #[test]
    fn test_stale_vault_keyring_slot_healed_on_prompt_default_and_env_unlock() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }

        let valid_pass = SecretString::new("valid-vault-pass-123".to_string());
        let stale_pass = SecretString::new("stale-wrong-pass-000".to_string());
        let (vault_cfg, expected_key, _) = init_vault(&valid_pass).unwrap();
        let repo_cfg = RepoConfig {
            vault: Some(vault_cfg.clone()),
            ..Default::default()
        };

        // 1. Stale <vault_id> slot healed via interactive prompt
        OsKeyring::set_for_vault(&vault_cfg.vault_id, &stale_pass).unwrap();
        OsKeyring::push_mock_prompt_reply("valid-vault-pass-123");
        let unlocked_prompt = unlock_vault_if_needed(&repo_cfg, true, true, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked_prompt.vault_id(), expected_key.vault_id());
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(
                &OsKeyring::get_for_vault(&vault_cfg.vault_id)
                    .unwrap()
                    .unwrap()
            ),
            "valid-vault-pass-123"
        );

        // 2. Stale <vault_id> slot healed via default fallback slot
        OsKeyring::set_for_vault(&vault_cfg.vault_id, &stale_pass).unwrap();
        OsKeyring::set(&valid_pass).unwrap();
        let unlocked_default = unlock_vault_if_needed(&repo_cfg, true, false, true)
            .unwrap()
            .unwrap();
        assert_eq!(unlocked_default.vault_id(), expected_key.vault_id());
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(
                &OsKeyring::get_for_vault(&vault_cfg.vault_id)
                    .unwrap()
                    .unwrap()
            ),
            "valid-vault-pass-123"
        );

        // 3. Stale <vault_id> slot (and stale default) falls through to Tier 2 DOTLER_PASSPHRASE and heals <vault_id>
        OsKeyring::set_for_vault(&vault_cfg.vault_id, &stale_pass).unwrap();
        OsKeyring::set(&stale_pass).unwrap();
        unsafe {
            std::env::set_var(PASSPHRASE_ENV_VAR, "valid-vault-pass-123");
        }
        let unlocked_env = unlock_vault_if_needed(&repo_cfg, true, false, true)
            .unwrap()
            .unwrap();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        assert_eq!(unlocked_env.vault_id(), expected_key.vault_id());
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(
                &OsKeyring::get_for_vault(&vault_cfg.vault_id)
                    .unwrap()
                    .unwrap()
            ),
            "valid-vault-pass-123"
        );
    }

    #[test]
    fn test_unlock_and_resolve_prefer_tier1_keyring_over_tier2_env_var() {
        let _guard = crate::crypto::keyring::MockKeyringGuard::new();
        let valid_pass = SecretString::new("keyring-tier1-pass-777".to_string());
        let (vault_cfg, expected_key, _) = init_vault(&valid_pass).unwrap();
        let repo_cfg = RepoConfig {
            vault: Some(vault_cfg.clone()),
            ..Default::default()
        };

        OsKeyring::set_for_vault(&vault_cfg.vault_id, &valid_pass).unwrap();
        unsafe {
            std::env::set_var(PASSPHRASE_ENV_VAR, "wrong-env-pass-999");
        }

        let unlocked = unlock_vault_if_needed(&repo_cfg, true, false, true)
            .expect("Tier 1 valid keyring must succeed before Tier 2 env var")
            .unwrap();
        assert_eq!(unlocked.vault_id(), expected_key.vault_id());

        let targets = vec![(
            "primary".to_string(),
            PathBuf::from("/tmp/dummy"),
            vault_cfg,
        )];
        let resolved = resolve_old_passphrase_for_vaults(&targets, true, false).unwrap();
        unsafe {
            std::env::remove_var(PASSPHRASE_ENV_VAR);
        }
        assert_eq!(
            crate::crypto::ExposeSecret::expose_secret(&resolved),
            "keyring-tier1-pass-777"
        );
    }
}
