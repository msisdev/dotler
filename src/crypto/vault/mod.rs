mod key;
mod ops;
#[cfg(test)]
mod tests;

pub use crate::crypto::cipher::{
    CONTENT_ENC_SUFFIX, ENC_FILE_MIN_LEN, EncryptedFile, FENC_FILE_MIN_LEN, FULL_ENC_AAD_DOMAIN,
    FULL_ENC_SUFFIX, FULL_ENC_TOKEN_HEX_LEN, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIXES,
    LEGACY_FULL_ENC_SUFFIXES, VAULT_SLOT_LEN, VaultSlot, is_content_enc_name, is_full_enc_name,
    is_legacy_dotler_archive_bytes, is_legacy_dotler_archive_file, is_legacy_enc_name,
    parse_fenc_filename_stem, parse_legacy_fenc_filename_stem, strip_content_enc_suffix,
    strip_legacy_content_enc_suffix,
};
pub use crate::crypto::mnemonic::{BIP39_ENTROPY_BITS, RecoveryMnemonic};

pub use self::key::{VaultKey, derive_kek};
pub(crate) use self::key::{bytes_to_hex, normalize_full_enc_rel_path};
pub use self::ops::{change_password, init_vault, recover_vault, rotate_recovery_slot};

pub const VAULT_KEY_LEN: usize = 32;
pub const VAULT_ID_INFO: &[u8] = b"dotler-vault-id-v1";
pub const FULL_ENC_PATH_KEY_INFO: &[u8] = b"dotler-full-enc-path-id-v1";
pub const ARGON2_M_COST_KIB: u32 = 65536;
pub const ARGON2_T_COST: u32 = 3;
pub const ARGON2_P_COST: u32 = 4;
pub const ARGON2_SALT_LEN: usize = 16;
pub const XCHACHA_NONCE_LEN: usize = 24;
pub const POLY1305_TAG_LEN: usize = 16;

#[derive(Debug)]
pub enum VaultError {
    WeakPassphrase(String),
    RngError(String),
    InvalidSecret,
    VaultIdMismatch { expected: String, actual: String },
    InvalidMnemonic(String),
    EncryptionFailed(String),
    InvalidEncFormat(String),
    DecryptionFailed(String),
    InvalidSlotFormat(String),
    Io(std::io::Error),
}

impl std::fmt::Display for VaultError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::WeakPassphrase(m) => write!(f, "Weak passphrase: {m}"),
            Self::RngError(m) => write!(f, "RNG error: {m}"),
            Self::InvalidSecret => write!(
                f,
                "Invalid secret or passphrase: authentication tag check failed"
            ),
            Self::VaultIdMismatch { expected, actual } => write!(
                f,
                "Vault ID mismatch: expected '{expected}', found '{actual}'"
            ),
            Self::InvalidMnemonic(m) => write!(f, "Invalid mnemonic: {m}"),
            Self::EncryptionFailed(m) => write!(f, "Encryption failed: {m}"),
            Self::InvalidEncFormat(m) => write!(f, "Invalid encrypted file format: {m}"),
            Self::DecryptionFailed(m) => write!(f, "Decryption failed: {m}"),
            Self::InvalidSlotFormat(m) => write!(f, "Invalid slot format: {m}"),
            Self::Io(e) => write!(f, "I/O error: {e}"),
        }
    }
}

impl std::error::Error for VaultError {}

impl From<std::io::Error> for VaultError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

impl VaultError {
    pub fn exit_code(&self) -> i32 {
        match self {
            VaultError::InvalidSecret => 4,
            VaultError::VaultIdMismatch { .. } => 4,
            VaultError::DecryptionFailed(_) => 4,
            _ => 2,
        }
    }
}
