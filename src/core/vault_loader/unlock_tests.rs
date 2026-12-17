//! Unit tests for conditional vault unlocking and passphrase resolution.

use std::path::PathBuf;

use crate::config::repo::RepoConfig;
use crate::crypto::SecretString;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{VaultSlot, change_password, init_vault};
use crate::engine::EngineError;

use super::{read_new_passphrase, resolve_old_passphrase_for_vaults, unlock_vault_if_needed};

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
