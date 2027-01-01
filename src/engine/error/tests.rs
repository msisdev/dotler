//! Unit tests for [`EngineError`] taxonomy, locations, and hints.

use super::*;
use crate::config::{ConfigError, DOTLER_LOCK_PATH, LockError, StateError};
use crate::crypto::CryptoError;
use crate::crypto::vault::VaultError;

#[test]
fn engine_error_taxonomy_maps_lock_config_vault_and_update_errors() {
    let lock_err = EngineError::Lock(LockError::Timeout { timeout_ms: 5000 });
    assert_eq!(lock_err.error_code(), "LOCK_TIMEOUT");
    assert_eq!(lock_err.location().as_deref(), Some(DOTLER_LOCK_PATH));
    assert!(lock_err.hint().contains("dotler.lock"));

    let state_lock_err =
        EngineError::State(StateError::Lock(LockError::Timeout { timeout_ms: 5000 }));
    assert_eq!(state_lock_err.error_code(), "LOCK_TIMEOUT");
    assert_eq!(state_lock_err.location().as_deref(), Some(DOTLER_LOCK_PATH));

    let update_err = EngineError::GitError {
        operation: "update".to_string(),
        message: "release fetch failed".to_string(),
    };
    assert_eq!(update_err.error_code(), "UPDATE_ERROR");
    assert!(update_err.hint().contains("GitHub Releases"));

    let cfg_field = EngineError::Config(ConfigError::UnknownField {
        field: "bogus".to_string(),
        hint: "Use one of the supported fields.".to_string(),
    });
    assert_eq!(cfg_field.error_code(), "CONFIG_ERROR");
    assert_eq!(cfg_field.location().as_deref(), Some("bogus"));
    assert_eq!(cfg_field.hint(), "Use one of the supported fields.");

    let cfg_attr = EngineError::Config(ConfigError::InvalidSelectionAttribute {
        attribute: "bad".to_string(),
        line_no: 12,
        hint: "Use enc or tpl.".to_string(),
    });
    assert_eq!(cfg_attr.location().as_deref(), Some("dotler.toml:12"));
    assert_eq!(cfg_attr.hint(), "Use enc or tpl.");

    let vault_secret = EngineError::Vault(VaultError::InvalidSecret);
    assert_eq!(vault_secret.error_code(), "INVALID_SECRET");
    assert!(vault_secret.hint().contains("vault recover"));

    let vault_mismatch = EngineError::Vault(VaultError::VaultIdMismatch {
        expected: "aaaa1111".to_string(),
        actual: "bbbb2222".to_string(),
    });
    assert_eq!(vault_mismatch.error_code(), "VAULT_ID_MISMATCH");

    let wrapped_secret = EngineError::Crypto(CryptoError::Vault(VaultError::InvalidSecret));
    assert_eq!(wrapped_secret.error_code(), "INVALID_SECRET");
    assert_eq!(wrapped_secret.exit_code(), 4);
    assert!(wrapped_secret.hint().contains("vault recover"));

    let wrapped_mismatch = EngineError::Crypto(CryptoError::Vault(VaultError::VaultIdMismatch {
        expected: "aaaa1111".to_string(),
        actual: "bbbb2222".to_string(),
    }));
    assert_eq!(wrapped_mismatch.error_code(), "VAULT_ID_MISMATCH");
    assert!(wrapped_mismatch.hint().contains("vault from file"));

    let wrapped_weak = EngineError::Crypto(CryptoError::Vault(VaultError::WeakPassphrase(
        "too short".to_string(),
    )));
    assert_eq!(wrapped_weak.error_code(), "WEAK_PASSPHRASE");
    assert!(wrapped_weak.hint().contains("at least 8 characters"));

    let wrapped_mnemonic = EngineError::Crypto(CryptoError::Vault(VaultError::InvalidMnemonic(
        "bad checksum".to_string(),
    )));
    assert_eq!(wrapped_mnemonic.error_code(), "INVALID_MNEMONIC");
    assert!(wrapped_mnemonic.hint().contains("12 BIP-39"));

    let wrapped_decrypt = EngineError::Crypto(CryptoError::Vault(VaultError::DecryptionFailed(
        "corrupted".to_string(),
    )));
    assert_eq!(wrapped_decrypt.error_code(), "CRYPTO_ERROR");
    assert!(wrapped_decrypt.hint().contains("import --force"));
}
