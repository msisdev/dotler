//! Report and pending-write data structures for vault status and rotation operations.

use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Per-repository vault and keyring status entry returned by `vault ls` and `dotler_vault_ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRepoStatusEntry {
    pub label: String,
    pub path: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_hint: Option<String>,
    pub keyring_status: String,
}

/// Summary report returned by `vault ls` and `dotler_vault_ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultLsReport {
    pub use_keyring: bool,
    pub default_slot_set: bool,
    pub repos: Vec<VaultRepoStatusEntry>,
}

/// Summary report returned by [`super::rotate_vault_passphrases`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateReport {
    pub status: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub keyring_updated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub already_synced_repos: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_id: Option<String>,
}

/// Summary report returned by [`super::rotate_vault_recovery`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateRecoveryReport {
    pub status: String,
    pub vault_id: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub new_mnemonic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl std::fmt::Debug for VaultRotateRecoveryReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRotateRecoveryReport")
            .field("status", &self.status)
            .field("vault_id", &self.vault_id)
            .field("rotated_repos", &self.rotated_repos)
            .field("skipped_repos", &self.skipped_repos)
            .field("new_mnemonic", &"[REDACTED]")
            .field("hint", &self.hint)
            .finish()
    }
}

/// Summary report returned by [`super::rotate_vault_key`].
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRotateKeyReport {
    pub status: String,
    pub old_vault_id: String,
    pub vault_id: String,
    pub rotated_repos: Vec<String>,
    pub skipped_repos: Vec<String>,
    pub rekeyed_files: usize,
    pub keyring_updated: bool,
    pub new_mnemonic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

impl std::fmt::Debug for VaultRotateKeyReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultRotateKeyReport")
            .field("status", &self.status)
            .field("old_vault_id", &self.old_vault_id)
            .field("vault_id", &self.vault_id)
            .field("rotated_repos", &self.rotated_repos)
            .field("skipped_repos", &self.skipped_repos)
            .field("rekeyed_files", &self.rekeyed_files)
            .field("keyring_updated", &self.keyring_updated)
            .field("new_mnemonic", &"[REDACTED]")
            .field("hint", &self.hint)
            .finish()
    }
}

/// Pending atomic file write produced by in-memory vault re-keying.
#[derive(Debug, Clone)]
pub struct PendingRekeyWrite {
    pub dest_path: PathBuf,
    pub bytes: Vec<u8>,
    pub stale_path: Option<PathBuf>,
}
