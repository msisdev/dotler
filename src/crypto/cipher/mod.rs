mod base64;
mod envelope;
mod slot;
#[cfg(test)]
mod tests;

use std::fs;
use std::path::Path;

use crate::crypto::vault::{VaultError, bytes_to_hex};

#[cfg(any(target_os = "macos", test))]
pub(crate) use self::base64::{base64_decode, base64_encode};
pub use self::envelope::{EncryptedFile, FullEncryptedFile};
pub use self::slot::{VAULT_SLOT_LEN, VaultSlot};

pub const CONTENT_ENC_SUFFIX: &str = ".e.dotler";
pub const FULL_ENC_SUFFIX: &str = ".ee.dotler";
pub const LEGACY_CONTENT_ENC_SUFFIXES: &[&str] = &[".dotler.enc", ".enc"];
pub const LEGACY_FULL_ENC_SUFFIXES: &[&str] = &[".dotler.fenc", ".fenc"];
pub const ENC_FILE_MIN_LEN: usize = 48;
pub const FENC_FILE_MIN_LEN: usize = 53;
pub const FULL_ENC_TOKEN_HEX_LEN: usize = 32;
pub const FULL_ENC_AAD_DOMAIN: &[u8] = b"dotler-fenc-v1";
pub const FULL_ENC_MAX_PATH_BYTES: usize = 4096;

fn has_non_empty_filename_stem(stripped: &str) -> bool {
    !stripped.is_empty() && !stripped.ends_with('/') && !stripped.ends_with('\\')
}

pub fn is_content_enc_name(name: &str) -> bool {
    strip_content_enc_suffix(name).is_some()
}

pub fn is_full_enc_name(name: &str) -> bool {
    name.ends_with(FULL_ENC_SUFFIX)
}

pub fn strip_content_enc_suffix(name: &str) -> Option<&str> {
    name.strip_suffix(CONTENT_ENC_SUFFIX)
        .filter(|stem| has_non_empty_filename_stem(stem))
}

pub fn strip_legacy_content_enc_suffix(name: &str) -> Option<&str> {
    if is_content_enc_name(name) || is_full_enc_name(name) {
        return None;
    }
    LEGACY_CONTENT_ENC_SUFFIXES
        .iter()
        .find_map(|suffix| name.strip_suffix(suffix))
        .filter(|stem| has_non_empty_filename_stem(stem))
}

fn is_valid_fenc_token_hex(stem: &str) -> bool {
    stem.len() == FULL_ENC_TOKEN_HEX_LEN
        && stem.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub fn parse_fenc_filename_stem(name_or_stem: &str) -> Option<&str> {
    let stem = name_or_stem.strip_suffix(FULL_ENC_SUFFIX)?;
    is_valid_fenc_token_hex(stem).then_some(stem)
}

pub fn parse_legacy_fenc_filename_stem(name_or_stem: &str) -> Option<&str> {
    if is_full_enc_name(name_or_stem) || is_content_enc_name(name_or_stem) {
        return None;
    }
    LEGACY_FULL_ENC_SUFFIXES
        .iter()
        .find_map(|suffix| name_or_stem.strip_suffix(suffix))
        .filter(|stem| is_valid_fenc_token_hex(stem))
}

pub fn is_legacy_enc_name(file_name: &str) -> bool {
    strip_legacy_content_enc_suffix(file_name).is_some()
        || parse_legacy_fenc_filename_stem(file_name).is_some()
}

pub fn is_legacy_dotler_archive_bytes(bytes: &[u8], expected_vid_hex: Option<&str>) -> bool {
    if bytes.len() < ENC_FILE_MIN_LEN {
        return false;
    }
    if let Some(expected) = expected_vid_hex.map(str::trim).filter(|s| !s.is_empty()) {
        bytes_to_hex(&bytes[0..8]) == expected
    } else {
        false
    }
}

pub fn is_legacy_dotler_archive_file(path: &Path, expected_vid_hex: Option<&str>) -> bool {
    path.is_file()
        && fs::read(path)
            .ok()
            .is_some_and(|bytes| is_legacy_dotler_archive_bytes(&bytes, expected_vid_hex))
}

pub(super) fn decode_hex_16(stem: &str) -> Result<[u8; 16], VaultError> {
    if stem.len() != FULL_ENC_TOKEN_HEX_LEN {
        return Err(VaultError::InvalidEncFormat(format!(
            "Invalid full-encrypted filename token length: {} (expected {})",
            stem.len(),
            FULL_ENC_TOKEN_HEX_LEN
        )));
    }
    let hex_nibble = |b: u8| -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            _ => None,
        }
    };
    let mut out = [0u8; 16];
    for (idx, chunk) in stem.as_bytes().as_chunks::<2>().0.iter().enumerate() {
        let hi = hex_nibble(chunk[0]).ok_or_else(|| {
            VaultError::InvalidEncFormat(
                "Full-encrypted filename token must be lowercase hexadecimal".to_string(),
            )
        })?;
        let lo = hex_nibble(chunk[1]).ok_or_else(|| {
            VaultError::InvalidEncFormat(
                "Full-encrypted filename token must be lowercase hexadecimal".to_string(),
            )
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

pub(super) fn build_full_enc_aad(vault_id: &[u8; 8], token_bytes: &[u8; 16]) -> Vec<u8> {
    let mut aad = Vec::with_capacity(FULL_ENC_AAD_DOMAIN.len() + 8 + 16);
    aad.extend_from_slice(FULL_ENC_AAD_DOMAIN);
    aad.extend_from_slice(vault_id);
    aad.extend_from_slice(token_bytes);
    aad
}
