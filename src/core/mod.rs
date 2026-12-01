//! Core resource and workspace context loader subsystem.
//!
//! Provides lazy evaluation resource containers (`Resource<T, E>`), unified
//! workspace context resolution (`CoreContext`, `ResolvedRepoContext`), and
//! conditional vault master key unlocking and passphrase rotation.

pub mod context;
pub mod resource;
pub mod vault_loader;

pub use context::{CoreContext, ResolvedRepoContext};
pub use resource::{
    Resource, get_local_config, get_lock, get_password, get_password_for_vault, get_repo_config,
    get_state_db,
};
pub use vault_loader::{
    PendingRekeyWrite, VaultRotateKeyReport, VaultRotateRecoveryReport, VaultRotateReport,
    VaultUnlockPolicy, apply_rekey_writes, has_encrypted_repo_files, has_encrypted_rules,
    plan_repo_rekey_writes, read_new_passphrase, read_new_passphrase_with_file,
    resolve_old_passphrase_for_vaults, resolve_old_passphrase_for_vaults_with_config,
    rotate_vault_key, rotate_vault_key_with_password_file, rotate_vault_passphrases,
    rotate_vault_passphrases_with_password_file, rotate_vault_recovery,
    rotate_vault_recovery_with_password_file, unlock_vault_if_needed, unlock_vault_with_options,
};
