use zeroize::Zeroize;

use super::key::ZeroizingArgon2Blocks;
use super::*;
use crate::crypto::{ExposeSecret, SecretString};

#[test]
fn test_vault_key_generation_fingerprint_and_debug_redacted() {
    let key1 = VaultKey::generate().expect("key generation should succeed");
    let key2 = VaultKey::generate().expect("key generation should succeed");

    assert_eq!(key1.expose().len(), VAULT_KEY_LEN);
    assert_eq!(key2.expose().len(), VAULT_KEY_LEN);
    assert_ne!(key1.expose(), key2.expose());

    let id1 = key1.vault_id();
    let id2 = key2.vault_id();
    assert_eq!(id1.len(), 16);
    assert_eq!(id2.len(), 16);
    assert_ne!(id1, id2);
    assert!(id1.chars().all(|c| c.is_ascii_hexdigit()));

    let debug_str = format!("{key1:?}");
    assert!(debug_str.contains("[REDACTED]"));
    assert!(!debug_str.contains(&id1));
}

#[test]
fn test_argon2id_derivation_parameters() {
    let passphrase = SecretString::new("correct-horse-battery-staple".to_string());
    let kek1 = derive_kek(&passphrase, &[0x42u8; ARGON2_SALT_LEN]).unwrap();
    let kek2 = derive_kek(&passphrase, &[0x42u8; ARGON2_SALT_LEN]).unwrap();
    assert_eq!(kek1.expose_secret(), kek2.expose_secret());
    let kek3 = derive_kek(&passphrase, &[0x43u8; ARGON2_SALT_LEN]).unwrap();
    assert_ne!(kek1.expose_secret(), kek3.expose_secret());
}

#[test]
fn test_zeroizing_argon2_blocks_scrubs_memory() {
    let mut blocks = ZeroizingArgon2Blocks::new(2);
    for block in blocks.as_mut_slice() {
        block.as_mut().fill(0xA5A5_A5A5_A5A5_A5A5);
    }
    assert!(
        blocks
            .as_mut_slice()
            .iter_mut()
            .all(|b| b.as_mut().iter().all(|&w| w != 0))
    );
    // Verify scrubbing helper logic directly and drop cleanly
    for block in blocks.as_mut_slice() {
        block.as_mut().zeroize();
    }
    assert!(
        blocks
            .as_mut_slice()
            .iter_mut()
            .all(|b| b.as_mut().iter().all(|&w| w == 0))
    );
}

#[test]
fn test_vault_init_rotate_recover_lifecycle() {
    let initial_pass = SecretString::new("initial-passphrase".to_string());
    let (config, initial_key, mnemonic) = init_vault(&initial_pass).unwrap();
    assert_eq!(config.vault_id, initial_key.vault_id());

    let pass_slot = VaultSlot::from_base64(&config.password_slot).unwrap();
    assert_eq!(
        pass_slot
            .unwrap(&initial_pass, Some(&config.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );

    let rec_slot = VaultSlot::from_base64(&config.recovery_slot).unwrap();
    assert_eq!(
        rec_slot
            .unwrap(&mnemonic.0, Some(&config.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );

    let new_pass = SecretString::new("new-super-secure-passphrase".to_string());
    let updated = change_password(&config, &initial_pass, &new_pass).unwrap();
    assert_eq!(updated.vault_id, config.vault_id);
    assert_ne!(updated.password_slot, config.password_slot);
    assert_eq!(updated.recovery_slot, config.recovery_slot);

    let new_slot = VaultSlot::from_base64(&updated.password_slot).unwrap();
    assert!(matches!(
        new_slot.unwrap(&initial_pass, Some(&updated.vault_id)),
        Err(VaultError::InvalidSecret)
    ));
    assert_eq!(
        new_slot
            .unwrap(&new_pass, Some(&updated.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );
}

#[test]
fn test_single_use_mnemonic_auto_revocation() {
    let (config, initial_key, mnemonic1) =
        init_vault(&SecretString::new("pass1".to_string())).unwrap();
    let recovered_pass = SecretString::new("recovered-pass".to_string());
    let (recovered_config, mnemonic2) =
        recover_vault(&config, &mnemonic1.0, &recovered_pass).unwrap();

    assert_eq!(recovered_config.vault_id, config.vault_id);
    assert_ne!(mnemonic1.phrase(), mnemonic2.phrase());
    assert_ne!(recovered_config.recovery_slot, config.recovery_slot);

    let rec_pass_slot = VaultSlot::from_base64(&recovered_config.password_slot).unwrap();
    assert_eq!(
        rec_pass_slot
            .unwrap(&recovered_pass, Some(&recovered_config.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );

    let third_pass = SecretString::new("third-pass".to_string());
    assert!(matches!(
        recover_vault(&recovered_config, &mnemonic1.0, &third_pass),
        Err(VaultError::InvalidSecret)
    ));
    let (config3, _) = recover_vault(&recovered_config, &mnemonic2.0, &third_pass).unwrap();
    assert_eq!(config3.vault_id, config.vault_id);
}

#[test]
fn test_recover_vault_with_excess_whitespace_and_weak_passphrase() {
    let initial_pass = SecretString::new("initial-passphrase".to_string());
    let (config, initial_key, mnemonic) = init_vault(&initial_pass).unwrap();
    let words: Vec<&str> = mnemonic.phrase().split_whitespace().collect();
    let messy_phrase = format!(
        "  \n  {} \t\t {}   \n  ",
        words[0..6].join("   \t  "),
        words[6..12].join("\n  ")
    );

    let new_pass = SecretString::new("new-passphrase".to_string());
    let (recovered_config, _) = recover_vault(&config, &SecretString::new(messy_phrase), &new_pass)
        .expect("recover_vault should succeed with messy whitespace and newlines");
    let slot = VaultSlot::from_base64(&recovered_config.password_slot).unwrap();
    assert_eq!(
        slot.unwrap(&new_pass, Some(&config.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );

    let empty_pass = SecretString::new("   ".to_string());
    assert!(matches!(
        init_vault(&empty_pass),
        Err(VaultError::WeakPassphrase(_))
    ));
    assert!(matches!(
        change_password(&config, &initial_pass, &empty_pass),
        Err(VaultError::WeakPassphrase(_))
    ));
}

#[test]
fn test_rotate_recovery_slot_replaces_only_recovery_slot_and_revokes_old_mnemonic() {
    let pass = SecretString::new("stable-vault-passphrase".to_string());
    let (mut config, initial_key, mnemonic1) = init_vault(&pass).unwrap();
    config.vault_hint = Some("my-hint".to_string());

    let wrong_pass = SecretString::new("wrong-passphrase".to_string());
    assert!(matches!(
        rotate_recovery_slot(&config, &wrong_pass),
        Err(VaultError::InvalidSecret)
    ));

    let (rotated_cfg, mnemonic2) = rotate_recovery_slot(&config, &pass).unwrap();
    assert_eq!(rotated_cfg.vault_id, config.vault_id);
    assert_eq!(rotated_cfg.password_slot, config.password_slot);
    assert_eq!(rotated_cfg.vault_hint, config.vault_hint);
    assert_ne!(rotated_cfg.recovery_slot, config.recovery_slot);
    assert_ne!(mnemonic1.phrase(), mnemonic2.phrase());

    let pw_slot = VaultSlot::from_base64(&rotated_cfg.password_slot).unwrap();
    assert_eq!(
        pw_slot
            .unwrap(&pass, Some(&rotated_cfg.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );

    let rec_slot = VaultSlot::from_base64(&rotated_cfg.recovery_slot).unwrap();
    assert!(matches!(
        rec_slot.unwrap(&mnemonic1.0, Some(&rotated_cfg.vault_id)),
        Err(VaultError::InvalidSecret)
    ));
    assert_eq!(
        rec_slot
            .unwrap(&mnemonic2.0, Some(&rotated_cfg.vault_id))
            .unwrap()
            .expose(),
        initial_key.expose()
    );
}
