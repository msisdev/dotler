//! Conditional vault master key loader and multi-repository vault rotation.

mod inspect;
mod recovery;
mod rekey;
#[cfg(test)]
mod rekey_tests;
mod reports;
mod rotate;
mod rotate_key;
#[cfg(test)]
mod rotate_tests;
mod targets;
#[cfg(test)]
mod tests;
mod unlock;
#[cfg(test)]
mod unlock_tests;

pub use inspect::{
    collect_vault_ls_report, has_encrypted_repo_files, has_encrypted_repo_files_for_groups,
    has_encrypted_repo_files_for_tidy_groups, has_encrypted_rules, has_encrypted_rules_for_groups,
    is_encrypted_repo_extension,
};
pub use recovery::rotate_vault_recovery;
pub use rekey::{apply_rekey_writes, plan_repo_rekey_writes};
pub use reports::{
    PendingRekeyWrite, VaultLsReport, VaultRepoStatusEntry, VaultRotateKeyReport,
    VaultRotateRecoveryReport, VaultRotateReport,
};
pub use rotate::rotate_vault_passphrases;
pub use rotate_key::rotate_vault_key;
pub(crate) use targets::try_walk_group_files;
pub use unlock::{
    read_new_passphrase, resolve_old_passphrase_for_vaults, unlock_vault_if_needed,
    unlock_vault_if_needed_with_prompt,
};
