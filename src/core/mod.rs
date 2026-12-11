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
    PendingRekeyWrite, VaultLsReport, VaultRepoStatusEntry, VaultRotateKeyReport,
    VaultRotateRecoveryReport, VaultRotateReport, VaultUnlockPolicy, apply_rekey_writes,
    collect_vault_ls_report, has_encrypted_repo_files, has_encrypted_repo_files_for_groups,
    has_encrypted_repo_files_for_tidy_groups, has_encrypted_rules, has_encrypted_rules_for_groups,
    plan_repo_rekey_writes, read_new_passphrase, resolve_old_passphrase_for_vaults,
    rotate_vault_key, rotate_vault_passphrases, rotate_vault_recovery, unlock_vault_if_needed,
};
