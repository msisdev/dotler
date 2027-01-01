//! Top-level error definitions and taxonomy mapping for the dotler engine.

mod hints;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use crate::config::{ConfigError, DOTLER_LOCK_PATH, LockError, StateError};
use crate::crypto::CryptoError;
use crate::crypto::vault::VaultError;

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
    Config(ConfigError),
    State(StateError),
    Crypto(CryptoError),
    Vault(VaultError),
    Lock(LockError),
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

impl From<ConfigError> for EngineError {
    fn from(e: ConfigError) -> Self {
        Self::Config(e)
    }
}

impl From<StateError> for EngineError {
    fn from(e: StateError) -> Self {
        Self::State(e)
    }
}

impl From<CryptoError> for EngineError {
    fn from(e: CryptoError) -> Self {
        Self::Crypto(e)
    }
}

impl From<VaultError> for EngineError {
    fn from(e: VaultError) -> Self {
        Self::Vault(e)
    }
}

impl From<LockError> for EngineError {
    fn from(e: LockError) -> Self {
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
            Self::SyncConflict { .. } | Self::EncryptionMismatch { .. } => 1,
            Self::HardBlockedPath { .. } => 3,
            Self::LockTimeout { .. } | Self::VaultLocked { .. } => 4,
            Self::Config(e) => e.exit_code(),
            Self::State(e) => e.exit_code(),
            Self::Crypto(e) => e.exit_code(),
            Self::Vault(e) => e.exit_code(),
            Self::Lock(e) => e.exit_code(),
            _ => 2,
        }
    }

    /// Machine-readable error code for structured JSON payloads and AI agents.
    pub fn error_code(&self) -> &'static str {
        match self {
            Self::LockTimeout { .. }
            | Self::Lock(LockError::Timeout { .. })
            | Self::State(StateError::Lock(LockError::Timeout { .. })) => "LOCK_TIMEOUT",
            Self::VaultLocked { .. } => "VAULT_LOCKED",
            Self::SyncConflict { .. } => "LOCAL_EDIT_CONFLICT",
            Self::EncryptionMismatch { .. } => "ENCRYPTION_MISMATCH",
            Self::HardBlockedPath { .. } | Self::Config(ConfigError::HardBlockedPath { .. }) => {
                "SECURITY_BLOCKED"
            }
            Self::PayloadExceeded { .. } => "PAYLOAD_EXCEEDED",
            Self::InvalidUrlFormat { .. } => "INVALID_URL",
            Self::GitError { operation, .. } if operation == "update" => "UPDATE_ERROR",
            Self::GitError { .. } => "GIT_ERROR",
            Self::GroupNotFound { .. } => "GROUP_NOT_FOUND",
            Self::MissingRemoteToml { .. } => "MISSING_MANIFEST",
            Self::FileNotFound { .. } => "FILE_NOT_FOUND",
            Self::NonInteractiveConfirmationRequired { .. } => "CONFIRMATION_REQUIRED",
            Self::AtomicReplaceFailed(_) | Self::Io(_) => "IO_ERROR",
            Self::Config(_) => "CONFIG_ERROR",
            Self::State(_) => "STATE_ERROR",
            Self::Vault(VaultError::VaultIdMismatch { .. })
            | Self::Crypto(CryptoError::Vault(VaultError::VaultIdMismatch { .. })) => {
                "VAULT_ID_MISMATCH"
            }
            Self::Vault(VaultError::InvalidSecret)
            | Self::Crypto(CryptoError::Vault(VaultError::InvalidSecret)) => "INVALID_SECRET",
            Self::Vault(VaultError::WeakPassphrase(_))
            | Self::Crypto(CryptoError::Vault(VaultError::WeakPassphrase(_))) => "WEAK_PASSPHRASE",
            Self::Vault(VaultError::InvalidMnemonic(_))
            | Self::Crypto(CryptoError::Vault(VaultError::InvalidMnemonic(_))) => {
                "INVALID_MNEMONIC"
            }
            Self::Crypto(_) | Self::Vault(_) => "CRYPTO_ERROR",
            Self::Lock(_) => "LOCK_ERROR",
        }
    }

    /// Structured location string (file path, manifest line, URL, or lock path) for error payloads.
    pub fn location(&self) -> Option<String> {
        match self {
            Self::SyncConflict { path, .. }
            | Self::EncryptionMismatch { path, .. }
            | Self::HardBlockedPath { path, .. }
            | Self::FileNotFound { path } => Some(path.display().to_string()),
            Self::LockTimeout { .. }
            | Self::Lock(LockError::Timeout { .. })
            | Self::State(StateError::Lock(LockError::Timeout { .. })) => {
                Some(DOTLER_LOCK_PATH.to_string())
            }
            Self::InvalidUrlFormat { url, .. } | Self::MissingRemoteToml { url } => {
                Some(url.clone())
            }
            Self::Config(cfg) => config_error_location(cfg),
            _ => None,
        }
    }
}

fn config_error_location(cfg: &ConfigError) -> Option<String> {
    match cfg {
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
    }
}
