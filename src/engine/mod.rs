//! Execution and dotfile synchronization engine.
//!
//! Provides 3-way synchronization, atomic staging, sequential write-ahead logging (WAL),
//! in-place format tidying, observer callbacks, and remote Git operations.

pub mod check;
pub mod export;
pub mod git_clone;
pub mod git_install;
pub mod git_transport;
pub mod observer;
pub mod remote;
pub mod status;
pub mod sync;
pub mod tidy;

pub use check::{
    CheckReport, FileActionPlan, FileSyncStatus, InitParams, InitReport, plan, run_check, run_init,
    run_status,
};
pub use observer::{
    CommandObserver, NoopObserver, PlanActionKind, PlanDirection, PlanPreviewEntry,
};
pub use remote::{
    BACKUPS_DIR_NAME, CloneReport, CloneRequest, GroupSelector, InstallReport, InstallRequest,
    REMOTE_TOML_FETCH_MAX_BYTES, RemoteGroupInfo, RemoteManifestSummary, RemoteRepoSummary,
    RemoteRepoUrl, STAGING_CLONE_PREFIX, UninstallReport, clone_repo, clone_repo_with_observer,
    clone_repo_with_request, install_remote, install_remote_with_observer,
    install_remote_with_options, install_remote_with_request, list_remote, parse_url,
    run_git_clone, run_git_install, run_git_ls, run_git_uninstall, uninstall_remote,
    uninstall_remote_with_observer,
};
pub use sync::{
    ATOMIC_REPLACE_RETRIES, SyncEngine, SyncReport, TMP_FILE_PREFIX, export_files, import_files,
    run_export, run_import, write_file_safe,
};
pub use tidy::{
    TidyOrphanPolicy, TidyReport, run_tidy, tidy, tidy_groups, tidy_groups_with_observer,
};

use std::path::PathBuf;

/// Top-level error enum for all engine synchronization and remote operations.
#[derive(Debug)]
pub enum EngineError {
    LockTimeout {
        timeout_ms: u64,
    },
    VaultLocked {
        reason: String,
    },
    SyncConflict {
        path: PathBuf,
        reason: String,
    },
    EncryptionMismatch {
        path: PathBuf,
        reason: String,
    },
    HardBlockedPath {
        path: PathBuf,
        reason: String,
    },
    PayloadExceeded {
        size_bytes: usize,
        limit_bytes: usize,
    },
    InvalidUrlFormat {
        url: String,
        reason: String,
    },
    GitError {
        operation: String,
        message: String,
    },
    GroupNotFound {
        group: String,
        available: Vec<String>,
    },
    MissingRemoteToml {
        url: String,
    },
    FileNotFound {
        path: PathBuf,
    },
    NonInteractiveConfirmationRequired {
        command: String,
    },
    AtomicReplaceFailed(String),
    Config(crate::config::ConfigError),
    State(crate::config::StateError),
    Crypto(crate::crypto::CryptoError),
    Vault(crate::crypto::vault::VaultError),
    Lock(crate::config::LockError),
    Io(std::io::Error),
}

impl std::fmt::Display for EngineError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::LockTimeout { timeout_ms } => write!(
                f,
                "Failed to acquire dotler.lock: timed out after {timeout_ms}ms"
            ),
            Self::VaultLocked { reason } => write!(f, "Vault is locked: {reason}"),
            Self::SyncConflict { path, reason } => write!(
                f,
                "Local modification conflict on '{}': {reason}",
                path.display()
            ),
            Self::EncryptionMismatch { path, reason } => {
                write!(f, "Encryption mismatch on '{}': {reason}", path.display())
            }
            Self::HardBlockedPath { path, reason } => write!(
                f,
                "Security policy violation on '{}': {reason}",
                path.display()
            ),
            Self::PayloadExceeded {
                size_bytes,
                limit_bytes,
            } => write!(
                f,
                "Remote payload exceeded {limit_bytes} bytes (got {size_bytes} bytes)"
            ),
            Self::InvalidUrlFormat { url, reason } => {
                write!(f, "Invalid remote URL '{url}': {reason}")
            }
            Self::GitError { operation, message } => {
                write!(f, "Git {operation} failed: {message}")
            }
            Self::GroupNotFound { group, available } => write!(
                f,
                "Group '{group}' not found in repository (available: {available:?})"
            ),
            Self::MissingRemoteToml { url } => {
                write!(f, "Missing remote dotler.toml in repository '{url}'")
            }
            Self::FileNotFound { path } => write!(f, "File not found: '{}'", path.display()),
            Self::NonInteractiveConfirmationRequired { command } => write!(
                f,
                "Non-interactive terminal detected for '{command}': confirmation prompt cannot run without a TTY"
            ),
            Self::AtomicReplaceFailed(m) => write!(f, "Atomic replace failed for '{m}'"),
            Self::Config(e) => write!(f, "Configuration error: {e}"),
            Self::State(e) => write!(f, "State ledger error: {e}"),
            Self::Crypto(e) => write!(f, "Cryptographic error: {e}"),
            Self::Vault(e) => write!(f, "Vault error: {e}"),
            Self::Lock(e) => write!(f, "Lock error: {e}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for EngineError {}

impl From<crate::config::ConfigError> for EngineError {
    fn from(e: crate::config::ConfigError) -> Self {
        Self::Config(e)
    }
}

impl From<crate::config::StateError> for EngineError {
    fn from(e: crate::config::StateError) -> Self {
        Self::State(e)
    }
}

impl From<crate::crypto::CryptoError> for EngineError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<crate::crypto::vault::VaultError> for EngineError {
    fn from(e: crate::crypto::vault::VaultError) -> Self {
        Self::Vault(e)
    }
}

impl From<crate::config::LockError> for EngineError {
    fn from(e: crate::config::LockError) -> Self {
        Self::Lock(e)
    }
}

impl From<std::io::Error> for EngineError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl EngineError {
    /// Maps the error to a deterministic process exit code (0..4).
    pub fn exit_code(&self) -> i32 {
        match self {
            EngineError::SyncConflict { .. } | EngineError::EncryptionMismatch { .. } => 1,
            EngineError::HardBlockedPath { .. } => 3,
            EngineError::LockTimeout { .. } | EngineError::VaultLocked { .. } => 4,
            EngineError::Config(e) => e.exit_code(),
            EngineError::State(e) => e.exit_code(),
            EngineError::Crypto(e) => e.exit_code(),
            EngineError::Vault(e) => e.exit_code(),
            EngineError::Lock(e) => e.exit_code(),
            _ => 2,
        }
    }

    /// Machine-readable error code for structured JSON payloads and AI agents.
    pub fn error_code(&self) -> &'static str {
        match self {
            EngineError::LockTimeout { .. }
            | EngineError::Lock(crate::config::LockError::Timeout { .. })
            | EngineError::State(crate::config::StateError::Lock(
                crate::config::LockError::Timeout { .. },
            )) => "LOCK_TIMEOUT",
            EngineError::VaultLocked { .. } => "VAULT_LOCKED",
            EngineError::SyncConflict { .. } => "LOCAL_EDIT_CONFLICT",
            EngineError::EncryptionMismatch { .. } => "ENCRYPTION_MISMATCH",
            EngineError::HardBlockedPath { .. } => "SECURITY_BLOCKED",
            EngineError::PayloadExceeded { .. } => "PAYLOAD_EXCEEDED",
            EngineError::InvalidUrlFormat { .. } => "INVALID_URL",
            EngineError::GitError { operation, .. } if operation == "update" => "UPDATE_ERROR",
            EngineError::GitError { .. } => "GIT_ERROR",
            EngineError::GroupNotFound { .. } => "GROUP_NOT_FOUND",
            EngineError::MissingRemoteToml { .. } => "MISSING_MANIFEST",
            EngineError::FileNotFound { .. } => "FILE_NOT_FOUND",
            EngineError::NonInteractiveConfirmationRequired { .. } => "CONFIRMATION_REQUIRED",
            EngineError::AtomicReplaceFailed(_) => "IO_ERROR",
            EngineError::Config(crate::config::ConfigError::HardBlockedPath { .. }) => {
                "SECURITY_BLOCKED"
            }
            EngineError::Config(_) => "CONFIG_ERROR",
            EngineError::State(_) => "STATE_ERROR",
            EngineError::Vault(crate::crypto::vault::VaultError::VaultIdMismatch { .. }) => {
                "VAULT_ID_MISMATCH"
            }
            EngineError::Vault(crate::crypto::vault::VaultError::InvalidSecret) => "INVALID_SECRET",
            EngineError::Vault(crate::crypto::vault::VaultError::WeakPassphrase(_)) => {
                "WEAK_PASSPHRASE"
            }
            EngineError::Vault(crate::crypto::vault::VaultError::InvalidMnemonic(_)) => {
                "INVALID_MNEMONIC"
            }
            EngineError::Crypto(_) | EngineError::Vault(_) => "CRYPTO_ERROR",
            EngineError::Lock(_) => "LOCK_ERROR",
            EngineError::Io(_) => "IO_ERROR",
        }
    }

    /// Structured location string (file path, manifest line, URL, or lock path) for error payloads.
    pub fn location(&self) -> Option<String> {
        use crate::config::{ConfigError, LockError, StateError};
        match self {
            EngineError::SyncConflict { path, .. }
            | EngineError::EncryptionMismatch { path, .. }
            | EngineError::HardBlockedPath { path, .. }
            | EngineError::FileNotFound { path } => Some(path.display().to_string()),
            EngineError::LockTimeout { .. }
            | EngineError::Lock(LockError::Timeout { .. })
            | EngineError::State(StateError::Lock(LockError::Timeout { .. })) => {
                Some(crate::config::DOTLER_LOCK_PATH.to_string())
            }
            EngineError::InvalidUrlFormat { url, .. } | EngineError::MissingRemoteToml { url } => {
                Some(url.clone())
            }
            EngineError::Config(cfg) => match cfg {
                ConfigError::HardBlockedPath { path, .. }
                | ConfigError::InvalidHomePath { path, .. }
                | ConfigError::InvalidTemplateContent { path, .. }
                | ConfigError::CrossGroupFileCollision { path, .. }
                | ConfigError::RepoPathNotFound(path) => Some(path.clone()),
                ConfigError::InvalidSelectionAttribute { line_no, .. } => {
                    Some(format!("dotler.toml:{line_no}"))
                }
                ConfigError::InvalidGroupHierarchy { group, .. } => Some(format!("[{group}]")),
                ConfigError::UnknownField { field, .. } => Some(field.clone()),
                ConfigError::UnknownOsKey { key, .. } => Some(key.clone()),
                _ => None,
            },
            _ => None,
        }
    }

    /// Actionable remediation hint for users and automated agents.
    pub fn hint(&self) -> String {
        match self {
            EngineError::LockTimeout { .. }
            | EngineError::Lock(crate::config::LockError::Timeout { .. })
            | EngineError::State(crate::config::StateError::Lock(
                crate::config::LockError::Timeout { .. },
            )) => {
                "Another dotler process holds ~/.config/dotler/dotler.lock. Wait for it to complete or terminate stale processes.".to_string()
            }
            EngineError::VaultLocked { reason } => {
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
            EngineError::SyncConflict { path, .. } => {
                format!(
                    "File '{}' has local modifications. Run 'dotler import' to update the repository or 'dotler export --force' to overwrite.",
                    path.display()
                )
            }
            EngineError::EncryptionMismatch { path, reason } => {
                if reason.contains("vault from") || reason.contains("import --force") {
                    reason.clone()
                } else {
                    format!(
                        "File '{}' has mismatched encryption state. Run 'dotler tidy' to reconcile format with dotler.toml.",
                        path.display()
                    )
                }
            }
            EngineError::HardBlockedPath { path, .. } => {
                format!(
                    "Path '{}' violates path security rules. Ensure targets remain within the group boundary ('~' or '.'), avoid repository storage overlaps, and contain no '..' traversal components.",
                    path.display()
                )
            }
            EngineError::PayloadExceeded { limit_bytes, .. } => {
                format!("Remote dotler.toml exceeds maximum limit of {limit_bytes} bytes (1 MiB).")
            }
            EngineError::InvalidUrlFormat { .. } => {
                "Specify a valid Git URL or supported provider prefix (gh:/github:, gl:/gitlab:, cb:/codeberg:, srht:/sourcehut:, bb:/bitbucket:).".to_string()
            }
            EngineError::GitError { operation, .. } if operation == "update" => {
                "Verify network connectivity and GitHub Releases access, or install/upgrade dotler via Homebrew or cargo.".to_string()
            }
            EngineError::GitError { .. } => {
                "Verify the remote Git URL, network connectivity, and repository access permissions.".to_string()
            }
            EngineError::GroupNotFound { group, available } => {
                format!("Group '{group}' is not defined in dotler.toml. Available groups: {available:?}")
            }
            EngineError::MissingRemoteToml { url } => {
                format!("Repository at '{url}' does not contain a dotler.toml manifest.")
            }
            EngineError::FileNotFound { path } => {
                format!("File '{}' does not exist.", path.display())
            }
            EngineError::NonInteractiveConfirmationRequired { command } => {
                format!(
                    "Pass '-y' ('--yes') to auto-confirm or '--json' for machine-readable execution of 'dotler {command}'."
                )
            }
            EngineError::AtomicReplaceFailed(msg) => {
                format!("Atomic file replace failed: {msg}")
            }
            EngineError::Config(crate::config::ConfigError::MissingVaultConfig) => {
                "Run 'dotler vault init' to initialize vault encryption before syncing encrypted files.".to_string()
            }
            EngineError::Config(crate::config::ConfigError::InvalidTemplateContent { .. }) => {
                "Remove the 'tpl' attribute from binary or non-UTF-8 files in dotler.toml.".to_string()
            }
            EngineError::Config(
                crate::config::ConfigError::UnknownField { hint, .. }
                | crate::config::ConfigError::UnknownOsKey { hint, .. }
                | crate::config::ConfigError::InvalidSelectionAttribute { hint, .. },
            ) => hint.clone(),
            EngineError::Config(crate::config::ConfigError::NoReposConfigured) => {
                "Run 'dotler init' inside a dotfile repository or configure [repos] in ~/.config/dotler/config.toml.".to_string()
            }
            EngineError::Config(crate::config::ConfigError::AmbiguousDefaultRepo) => {
                "Specify '-r <label>' or set 'default_repo' in ~/.config/dotler/config.toml.".to_string()
            }
            EngineError::Config(crate::config::ConfigError::HardBlockedPath { path, .. }) => {
                format!(
                    "Path '{path}' violates path security rules. Ensure targets remain within the group boundary ('~' or '.') and contain no '..' traversal components."
                )
            }
            EngineError::Config(e) => format!("Fix configuration error: {e}"),
            EngineError::State(crate::config::StateError::UnsupportedSchemaVersion { .. }) => {
                "Run 'dotler update' to upgrade dotler to a version that supports this state.db schema.".to_string()
            }
            EngineError::State(e) => format!("Database operation failed: {e}"),
            EngineError::Crypto(e) => format!("Cryptographic operation failed: {e}"),
            EngineError::Vault(crate::crypto::vault::VaultError::VaultIdMismatch {
                expected,
                actual,
            }) => {
                format!(
                    "Encrypted file vault_id ('{actual}') does not match dotler.toml ('{expected}'). Run 'dotler vault ls' to inspect repository vaults or 'dotler vault from file <repo>' to unify vault keys."
                )
            }
            EngineError::Vault(crate::crypto::vault::VaultError::InvalidSecret) => {
                "Verify your vault passphrase (or DOTLER_PASSPHRASE) or recover access with 'dotler vault recover'.".to_string()
            }
            EngineError::Vault(crate::crypto::vault::VaultError::WeakPassphrase(_)) => {
                "Choose a stronger passphrase (at least 8 characters).".to_string()
            }
            EngineError::Vault(crate::crypto::vault::VaultError::InvalidMnemonic(_)) => {
                "Verify all 12 BIP-39 recovery words and their exact order.".to_string()
            }
            EngineError::Vault(
                crate::crypto::vault::VaultError::DecryptionFailed(_)
                | crate::crypto::vault::VaultError::InvalidEncFormat(_),
            ) => {
                "Encrypted file may be corrupted or encrypted with another vault key. Run 'dotler import --force' to re-encrypt from local files.".to_string()
            }
            EngineError::Vault(e) => format!("Vault operation failed: {e}"),
            EngineError::Lock(e) => format!("Lock operation failed: {e}"),
            EngineError::Io(e) => format!("I/O operation failed: {e}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{ConfigError, DOTLER_LOCK_PATH, LockError, StateError};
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
    }
}
