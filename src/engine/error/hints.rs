//! Actionable remediation hints for [`EngineError`] variants.

use crate::config::{ConfigError, LockError, StateError};
use crate::crypto::CryptoError;
use crate::crypto::vault::VaultError;

use super::EngineError;

impl EngineError {
    /// Actionable remediation hint for users and automated agents.
    pub fn hint(&self) -> String {
        match self {
            Self::LockTimeout { .. }
            | Self::Lock(LockError::Timeout { .. })
            | Self::State(StateError::Lock(LockError::Timeout { .. })) => {
                "Another dotler process holds ~/.config/dotler/dotler.lock. Wait for it to complete or terminate stale processes.".to_string()
            }
            Self::VaultLocked { reason } => vault_locked_hint(reason),
            Self::SyncConflict { path, .. } => format!(
                "File '{}' has local modifications. Run 'dotler import' to update the repository or 'dotler export --force' to overwrite.",
                path.display()
            ),
            Self::EncryptionMismatch { path, reason } => {
                if reason.contains("vault from") || reason.contains("import --force") {
                    reason.clone()
                } else {
                    format!(
                        "File '{}' has mismatched encryption state. Run 'dotler tidy' to reconcile format with dotler.toml.",
                        path.display()
                    )
                }
            }
            Self::HardBlockedPath { path, .. } => format!(
                "Path '{}' violates path security rules. Ensure targets remain within the group boundary ('~' or '.'), avoid repository storage overlaps, and contain no '..' traversal components.",
                path.display()
            ),
            Self::PayloadExceeded { limit_bytes, .. } => {
                format!("Remote dotler.toml exceeds maximum limit of {limit_bytes} bytes (1 MiB).")
            }
            Self::InvalidUrlFormat { .. } => {
                "Specify a valid Git URL or supported provider prefix (gh:/github:, gl:/gitlab:, cb:/codeberg:, srht:/sourcehut:, bb:/bitbucket:).".to_string()
            }
            Self::GitError { operation, .. } if operation == "update" => {
                "Verify network connectivity and GitHub Releases access, or install/upgrade dotler via Homebrew or cargo.".to_string()
            }
            Self::GitError { .. } => {
                "Verify the remote Git URL, network connectivity, and repository access permissions.".to_string()
            }
            Self::GroupNotFound { group, available } => {
                format!("Group '{group}' is not defined in dotler.toml. Available groups: {available:?}")
            }
            Self::MissingRemoteToml { url } => {
                format!("Repository at '{url}' does not contain a dotler.toml manifest.")
            }
            Self::FileNotFound { path } => {
                format!("File '{}' does not exist.", path.display())
            }
            Self::NonInteractiveConfirmationRequired { command } => format!(
                "Pass '-y' ('--yes') to auto-confirm or '--json' for machine-readable execution of 'dotler {command}'."
            ),
            Self::AtomicReplaceFailed(msg) => format!("Atomic file replace failed: {msg}"),
            Self::Config(e) => config_error_hint(e),
            Self::State(StateError::UnsupportedSchemaVersion { .. }) => {
                "Run 'dotler update' to upgrade dotler to a version that supports this state.db schema.".to_string()
            }
            Self::State(e) => format!("Database operation failed: {e}"),
            Self::Crypto(CryptoError::Vault(e)) | Self::Vault(e) => vault_error_hint(e),
            Self::Crypto(e) => format!("Cryptographic operation failed: {e}"),
            Self::Lock(e) => format!("Lock operation failed: {e}"),
            Self::Io(e) => format!("I/O operation failed: {e}"),
        }
    }
}

fn vault_locked_hint(reason: &str) -> String {
    if reason.contains("--mnemonic") {
        "Pass the 12-word recovery phrase via '--mnemonic \"<12 words>\"', or run in an interactive terminal.".to_string()
    } else if reason.contains("use_keyring = false") {
        if reason.contains("--password-stdin") {
            "OS keyring is disabled (use_keyring = false). Pass '--password-stdin' or set the DOTLER_PASSPHRASE environment variable (or set use_keyring = true in ~/.config/dotler/config.toml).".to_string()
        } else {
            "OS keyring is disabled (use_keyring = false). Set the DOTLER_PASSPHRASE environment variable (or set use_keyring = true in ~/.config/dotler/config.toml).".to_string()
        }
    } else if reason.contains("--password-stdin") {
        "Pipe the passphrase via '--password-stdin', or run in an interactive terminal.".to_string()
    } else if reason.contains("not configured") {
        "Run 'dotler vault init' to initialize a vault in this repository first.".to_string()
    } else {
        "Run 'dotler vault init' to store the passphrase in the OS keyring, or set the DOTLER_PASSPHRASE environment variable.".to_string()
    }
}

fn config_error_hint(err: &ConfigError) -> String {
    match err {
        ConfigError::MissingVaultConfig => {
            "Run 'dotler vault init' to initialize vault encryption before syncing encrypted files.".to_string()
        }
        ConfigError::InvalidTemplateContent { .. } => {
            "Remove the 't' template modifier (e.g. use '+', '+e', or '+ee') from binary or non-UTF-8 files in dotler.toml."
                .to_string()
        }
        ConfigError::UnknownField { hint, .. }
        | ConfigError::UnknownOsKey { hint, .. }
        | ConfigError::InvalidSelectionAttribute { hint, .. } => hint.clone(),
        ConfigError::NoReposConfigured => {
            "Run 'dotler init' inside a dotfile repository or configure [repos] in ~/.config/dotler/config.toml.".to_string()
        }
        ConfigError::AmbiguousDefaultRepo => {
            "Specify '-r <label>' or set 'default_repo' in ~/.config/dotler/config.toml.".to_string()
        }
        ConfigError::HardBlockedPath { path, .. } => format!(
            "Path '{path}' violates path security rules. Ensure targets remain within the group boundary ('~' or '.') and contain no '..' traversal components."
        ),
        other => format!("Fix configuration error: {other}"),
    }
}

fn vault_error_hint(err: &VaultError) -> String {
    match err {
        VaultError::VaultIdMismatch { expected, actual } => format!(
            "Encrypted file vault_id ('{actual}') does not match dotler.toml ('{expected}'). Run 'dotler vault ls' to inspect repository vaults or 'dotler vault from file <repo>' to unify vault keys."
        ),
        VaultError::InvalidSecret => {
            "Verify your vault passphrase (or DOTLER_PASSPHRASE) or recover access with 'dotler vault recover'.".to_string()
        }
        VaultError::WeakPassphrase(_) => {
            "Choose a stronger passphrase (at least 8 characters).".to_string()
        }
        VaultError::InvalidMnemonic(_) => {
            "Verify all 12 BIP-39 recovery words and their exact order.".to_string()
        }
        VaultError::DecryptionFailed(_) | VaultError::InvalidEncFormat(_) => {
            "Encrypted file may be corrupted or encrypted with another vault key. Run 'dotler import --force' to re-encrypt from local files.".to_string()
        }
        other => format!("Vault operation failed: {other}"),
    }
}
