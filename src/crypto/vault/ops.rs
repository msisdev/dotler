use crate::config::repo::VaultConfig;
use crate::crypto::{ExposeSecret, SecretString};

use super::{RecoveryMnemonic, VaultError, VaultKey, VaultSlot};

fn ensure_non_empty_passphrase(passphrase: &SecretString, message: &str) -> Result<(), VaultError> {
    if passphrase.expose_secret().trim().is_empty() {
        return Err(VaultError::WeakPassphrase(message.to_string()));
    }
    Ok(())
}

pub fn init_vault(
    passphrase: &SecretString,
) -> Result<(VaultConfig, VaultKey, RecoveryMnemonic), VaultError> {
    ensure_non_empty_passphrase(passphrase, "Passphrase cannot be empty")?;

    let vault_key = VaultKey::generate()?;
    let password_slot = VaultSlot::wrap(passphrase, &vault_key)?;

    let recovery_mnemonic = RecoveryMnemonic::generate()?;
    let recovery_slot = VaultSlot::wrap(&recovery_mnemonic.0, &vault_key)?;

    let config = VaultConfig {
        vault_id: vault_key.vault_id(),
        password_slot: password_slot.to_base64(),
        recovery_slot: recovery_slot.to_base64(),
        vault_hint: None,
    };

    Ok((config, vault_key, recovery_mnemonic))
}

pub fn change_password(
    config: &VaultConfig,
    old_passphrase: &SecretString,
    new_passphrase: &SecretString,
) -> Result<VaultConfig, VaultError> {
    ensure_non_empty_passphrase(new_passphrase, "New passphrase cannot be empty")?;

    let old_slot = VaultSlot::from_base64(&config.password_slot)?;
    let vault_key = old_slot.unwrap(old_passphrase, Some(&config.vault_id))?;

    let new_slot = VaultSlot::wrap(new_passphrase, &vault_key)?;

    Ok(VaultConfig {
        vault_id: config.vault_id.clone(),
        password_slot: new_slot.to_base64(),
        recovery_slot: config.recovery_slot.clone(),
        vault_hint: config.vault_hint.clone(),
    })
}

pub fn rotate_recovery_slot(
    config: &VaultConfig,
    current_passphrase: &SecretString,
) -> Result<(VaultConfig, RecoveryMnemonic), VaultError> {
    let pw_slot = VaultSlot::from_base64(&config.password_slot)?;
    let vault_key = pw_slot.unwrap(current_passphrase, Some(&config.vault_id))?;

    let new_mnemonic = RecoveryMnemonic::generate()?;
    let new_recovery_slot = VaultSlot::wrap(&new_mnemonic.0, &vault_key)?;

    let new_config = VaultConfig {
        vault_id: config.vault_id.clone(),
        password_slot: config.password_slot.clone(),
        recovery_slot: new_recovery_slot.to_base64(),
        vault_hint: config.vault_hint.clone(),
    };

    Ok((new_config, new_mnemonic))
}

pub fn recover_vault(
    config: &VaultConfig,
    mnemonic_phrase: &SecretString,
    new_passphrase: &SecretString,
) -> Result<(VaultConfig, RecoveryMnemonic), VaultError> {
    ensure_non_empty_passphrase(new_passphrase, "New passphrase cannot be empty")?;

    let words: Vec<&str> = mnemonic_phrase.expose_secret().split_whitespace().collect();
    if words.len() != 12 {
        return Err(VaultError::InvalidMnemonic(format!(
            "Mnemonic phrase must contain exactly 12 words, found {}",
            words.len()
        )));
    }
    let normalized_phrase = words.join(" ");
    RecoveryMnemonic::validate(&normalized_phrase)?;

    let normalized_secret = SecretString::new(normalized_phrase);
    let recovery_slot = VaultSlot::from_base64(&config.recovery_slot)?;
    let vault_key = recovery_slot.unwrap(&normalized_secret, Some(&config.vault_id))?;

    let new_password_slot = VaultSlot::wrap(new_passphrase, &vault_key)?;
    let new_mnemonic = RecoveryMnemonic::generate()?;
    let new_recovery_slot = VaultSlot::wrap(&new_mnemonic.0, &vault_key)?;

    let new_config = VaultConfig {
        vault_id: config.vault_id.clone(),
        password_slot: new_password_slot.to_base64(),
        recovery_slot: new_recovery_slot.to_base64(),
        vault_hint: config.vault_hint.clone(),
    };

    Ok((new_config, new_mnemonic))
}
