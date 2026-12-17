//! Conditional vault master key unlocking and passphrase resolution.

use std::path::PathBuf;

use crate::config::repo::{RepoConfig, VaultConfig};
use crate::crypto::SecretString;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{VaultKey, VaultSlot};
use crate::engine::EngineError;

fn read_nonempty_env_passphrase() -> Option<SecretString> {
    let env_pass = std::env::var(PASSPHRASE_ENV_VAR).ok()?;
    let trimmed = env_pass.trim_end_matches(['\r', '\n']);
    (!trimmed.is_empty()).then(|| SecretString::new(trimmed.to_string()))
}

fn non_interactive_locked_error(subject: &str, use_keyring: bool) -> EngineError {
    let reason = if use_keyring {
        format!(
            "{subject} required in non-interactive mode. Run 'dotler vault init' or export DOTLER_PASSPHRASE."
        )
    } else {
        format!(
            "{subject} required in non-interactive mode (OS keyring is disabled via use_keyring = false). Export DOTLER_PASSPHRASE."
        )
    };
    EngineError::VaultLocked { reason }
}

fn try_unlock_from_keyring(
    slot: &VaultSlot,
    vault_id: &str,
    has_vault_id: bool,
) -> Option<VaultKey> {
    if has_vault_id
        && let Ok(Some(sec)) = OsKeyring::get_for_vault(vault_id)
        && let Ok(key) = slot.unwrap(&sec, Some(vault_id))
    {
        return Some(key);
    }

    if let Ok(Some(sec)) = OsKeyring::get()
        && let Ok(key) = slot.unwrap(&sec, Some(vault_id))
    {
        if has_vault_id {
            let _ = OsKeyring::set_for_vault(vault_id, &sec);
        }
        return Some(key);
    }

    None
}

fn try_unlock_from_env(
    slot: &VaultSlot,
    vault_id: &str,
    has_vault_id: bool,
    use_keyring: bool,
    is_interactive: bool,
    required: bool,
) -> Result<Option<VaultKey>, EngineError> {
    let Some(secret) = read_nonempty_env_passphrase() else {
        return Ok(None);
    };
    match slot.unwrap(&secret, Some(vault_id)) {
        Ok(key) => {
            if use_keyring && has_vault_id {
                let _ = OsKeyring::set_for_vault(vault_id, &secret);
            }
            Ok(Some(key))
        }
        Err(e) if !is_interactive && required => Err(EngineError::Vault(e)),
        Err(_) => Ok(None),
    }
}

fn prompt_unlock_vault(
    slot: &VaultSlot,
    vault_cfg: &VaultConfig,
    use_keyring: bool,
    prompt_prefix: Option<&str>,
) -> Result<VaultKey, EngineError> {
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
    Ok(key)
}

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
    if use_keyring
        && let Some(key) = try_unlock_from_keyring(&slot, &vault_cfg.vault_id, has_vault_id)
    {
        return Ok(Some(key));
    }

    // Tier 2: DOTLER_PASSPHRASE environment variable
    if let Some(key) = try_unlock_from_env(
        &slot,
        &vault_cfg.vault_id,
        has_vault_id,
        use_keyring,
        is_interactive,
        required,
    )? {
        return Ok(Some(key));
    }

    if !required {
        return Ok(None);
    }
    if !is_interactive {
        return Err(non_interactive_locked_error("Passphrase", use_keyring));
    }

    // Tier 3: Interactive TTY prompt
    let key = prompt_unlock_vault(&slot, vault_cfg, use_keyring, prompt_prefix)?;
    Ok(Some(key))
}

fn passphrase_matches_any_target(
    vault_targets: &[(String, PathBuf, VaultConfig)],
    candidate: &SecretString,
) -> bool {
    vault_targets.iter().any(|(_, _, vcfg)| {
        VaultSlot::from_base64(&vcfg.password_slot)
            .ok()
            .and_then(|slot| slot.unwrap(candidate, Some(&vcfg.vault_id)).ok())
            .is_some()
    })
}

fn try_resolve_passphrase_from_keyring(
    vault_targets: &[(String, PathBuf, VaultConfig)],
) -> Option<SecretString> {
    for (_, _, vcfg) in vault_targets {
        if !vcfg.vault_id.trim().is_empty()
            && let Ok(Some(sec)) = OsKeyring::get_for_vault(&vcfg.vault_id)
            && passphrase_matches_any_target(vault_targets, &sec)
        {
            return Some(sec);
        }
    }
    if let Ok(Some(sec)) = OsKeyring::get()
        && passphrase_matches_any_target(vault_targets, &sec)
    {
        return Some(sec);
    }
    None
}

/// Resolves the current passphrase matching at least one target vault.
pub fn resolve_old_passphrase_for_vaults(
    vault_targets: &[(String, PathBuf, VaultConfig)],
    use_keyring: bool,
    is_interactive: bool,
) -> Result<SecretString, EngineError> {
    // Tier 1: OS Keyring (<vault_id> slots -> default slot)
    if use_keyring && let Some(sec) = try_resolve_passphrase_from_keyring(vault_targets) {
        return Ok(sec);
    }

    // Tier 2: DOTLER_PASSPHRASE environment variable
    if let Some(secret) = read_nonempty_env_passphrase()
        && (passphrase_matches_any_target(vault_targets, &secret) || !is_interactive)
    {
        return Ok(secret);
    }

    if !is_interactive {
        return Err(non_interactive_locked_error(
            "Current passphrase",
            use_keyring,
        ));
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
    if !passphrase_matches_any_target(vault_targets, &resolved.secret) {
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

    if allow_env_var && let Some(secret) = read_nonempty_env_passphrase() {
        return Ok(secret);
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
