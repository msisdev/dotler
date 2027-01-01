use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit, Payload},
};
use zeroize::Zeroizing;

use super::{
    ENC_FILE_MIN_LEN, FENC_FILE_MIN_LEN, FULL_ENC_MAX_PATH_BYTES, FULL_ENC_SUFFIX,
    LEGACY_FULL_ENC_SUFFIXES, build_full_enc_aad, decode_hex_16,
};
use crate::crypto::vault::{
    VaultError, VaultKey, XCHACHA_NONCE_LEN, bytes_to_hex, normalize_full_enc_rel_path,
};
use crate::crypto::{ExposeSecret, Secret, fill_random_bytes};

impl VaultKey {
    fn aead_cipher(&self) -> XChaCha20Poly1305 {
        XChaCha20Poly1305::new(Key::from_slice(self.0.expose_secret()))
    }

    fn verify_vault_id(&self, actual: &[u8; 8]) -> Result<(), VaultError> {
        if *actual != self.vault_id_bytes() {
            return Err(VaultError::VaultIdMismatch {
                expected: self.vault_id(),
                actual: bytes_to_hex(actual),
            });
        }
        Ok(())
    }

    pub fn encrypt_file(&self, plaintext: &[u8]) -> Result<EncryptedFile, VaultError> {
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        fill_random_bytes(&mut nonce);

        let cipher = self.aead_cipher();
        let x_nonce = XNonce::from_slice(&nonce);

        let ciphertext = cipher
            .encrypt(x_nonce, plaintext)
            .map_err(|e| VaultError::EncryptionFailed(format!("File encryption failed: {e}")))?;

        Ok(EncryptedFile {
            vault_id: self.vault_id_bytes(),
            nonce,
            ciphertext,
        })
    }

    pub fn decrypt_file(&self, enc: &EncryptedFile) -> Result<Secret<Vec<u8>>, VaultError> {
        self.verify_vault_id(&enc.vault_id)?;

        let cipher = self.aead_cipher();
        let x_nonce = XNonce::from_slice(&enc.nonce);

        let plaintext = cipher
            .decrypt(x_nonce, enc.ciphertext.as_ref())
            .map_err(|e| {
                VaultError::DecryptionFailed(format!("Decryption tag check failed: {e}"))
            })?;

        Ok(Secret::new(plaintext))
    }

    pub fn encrypt_full_file(
        &self,
        rel_path: &str,
        plaintext: &[u8],
    ) -> Result<(String, FullEncryptedFile), VaultError> {
        let norm_rel = normalize_full_enc_rel_path(rel_path);
        if norm_rel.is_empty() || norm_rel.contains('\0') {
            return Err(VaultError::EncryptionFailed(
                "Full-encrypted relative path cannot be empty or contain NUL bytes".to_string(),
            ));
        }
        if norm_rel.len() > FULL_ENC_MAX_PATH_BYTES {
            return Err(VaultError::EncryptionFailed(format!(
                "Full-encrypted relative path exceeds {} bytes",
                FULL_ENC_MAX_PATH_BYTES
            )));
        }

        let vault_id = self.vault_id_bytes();
        let token_bytes = self.derive_full_enc_token_bytes(&norm_rel);
        let filename = format!("{}{FULL_ENC_SUFFIX}", bytes_to_hex(&token_bytes));
        let aad = build_full_enc_aad(&vault_id, &token_bytes);

        let mut envelope = Zeroizing::new(Vec::with_capacity(4 + norm_rel.len() + plaintext.len()));
        envelope.extend_from_slice(&(norm_rel.len() as u32).to_be_bytes());
        envelope.extend_from_slice(norm_rel.as_bytes());
        envelope.extend_from_slice(plaintext);

        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        fill_random_bytes(&mut nonce);
        let cipher = self.aead_cipher();
        let x_nonce = XNonce::from_slice(&nonce);

        let ciphertext = cipher
            .encrypt(
                x_nonce,
                Payload {
                    msg: envelope.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|e| {
                VaultError::EncryptionFailed(format!("Full file encryption failed: {e}"))
            })?;

        Ok((
            filename,
            FullEncryptedFile {
                vault_id,
                nonce,
                ciphertext,
            },
        ))
    }

    pub fn decrypt_full_file(
        &self,
        file_name_or_stem: &str,
        fenc: &FullEncryptedFile,
    ) -> Result<(String, Secret<Vec<u8>>), VaultError> {
        self.verify_vault_id(&fenc.vault_id)?;

        let stem = file_name_or_stem
            .strip_suffix(FULL_ENC_SUFFIX)
            .or_else(|| {
                LEGACY_FULL_ENC_SUFFIXES
                    .iter()
                    .find_map(|suffix| file_name_or_stem.strip_suffix(suffix))
            })
            .unwrap_or(file_name_or_stem);
        let token_bytes = decode_hex_16(stem)?;
        let aad = build_full_enc_aad(&fenc.vault_id, &token_bytes);

        let cipher = self.aead_cipher();
        let x_nonce = XNonce::from_slice(&fenc.nonce);

        let decrypted = Zeroizing::new(
            cipher
                .decrypt(
                    x_nonce,
                    Payload {
                        msg: fenc.ciphertext.as_slice(),
                        aad: &aad,
                    },
                )
                .map_err(|e| {
                    VaultError::DecryptionFailed(format!(
                        "Full decryption tag or filename binding check failed: {e}"
                    ))
                })?,
        );

        let (rel_path, content) = parse_full_enc_envelope(&decrypted)?;
        if self.derive_full_enc_token_bytes(&rel_path) != token_bytes {
            return Err(VaultError::DecryptionFailed(
                "Full-encrypted filename token does not match embedded relative path".to_string(),
            ));
        }

        Ok((rel_path, content))
    }
}

fn parse_full_enc_envelope(decrypted: &[u8]) -> Result<(String, Secret<Vec<u8>>), VaultError> {
    if decrypted.len() < 5 {
        return Err(VaultError::InvalidEncFormat(
            "Decrypted full-encrypted envelope is truncated".to_string(),
        ));
    }
    let path_len =
        u32::from_be_bytes([decrypted[0], decrypted[1], decrypted[2], decrypted[3]]) as usize;
    if path_len == 0 || path_len > FULL_ENC_MAX_PATH_BYTES || 4 + path_len > decrypted.len() {
        return Err(VaultError::InvalidEncFormat(
            "Invalid embedded path length in full-encrypted file".to_string(),
        ));
    }

    let rel_path = std::str::from_utf8(&decrypted[4..4 + path_len])
        .map_err(|_| {
            VaultError::InvalidEncFormat(
                "Embedded relative path in full-encrypted file is not valid UTF-8".to_string(),
            )
        })?
        .to_string();
    if rel_path.contains('\0') {
        return Err(VaultError::InvalidEncFormat(
            "Embedded relative path contains NUL byte".to_string(),
        ));
    }

    Ok((rel_path, Secret::new(decrypted[4 + path_len..].to_vec())))
}

fn serialize_enc_envelope(vault_id: &[u8; 8], nonce: &[u8; 24], ciphertext: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(8 + 24 + ciphertext.len());
    bytes.extend_from_slice(vault_id);
    bytes.extend_from_slice(nonce);
    bytes.extend_from_slice(ciphertext);
    bytes
}

struct ParsedEncEnvelope {
    vault_id: [u8; 8],
    nonce: [u8; 24],
    ciphertext: Vec<u8>,
}

fn parse_enc_envelope(
    slice: &[u8],
    min_len: usize,
    label: &str,
) -> Result<ParsedEncEnvelope, VaultError> {
    if slice.len() < min_len {
        return Err(VaultError::InvalidEncFormat(format!(
            "{label} is too short: {} bytes (minimum {min_len} bytes)",
            slice.len(),
        )));
    }
    let mut vault_id = [0u8; 8];
    let mut nonce = [0u8; 24];
    vault_id.copy_from_slice(&slice[0..8]);
    nonce.copy_from_slice(&slice[8..32]);
    Ok(ParsedEncEnvelope {
        vault_id,
        nonce,
        ciphertext: slice[32..].to_vec(),
    })
}

#[derive(Clone, PartialEq, Eq)]
pub struct EncryptedFile {
    pub vault_id: [u8; 8],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for EncryptedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedFile")
            .field("vault_id", &bytes_to_hex(&self.vault_id))
            .field("nonce", &bytes_to_hex(&self.nonce))
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl EncryptedFile {
    pub fn to_bytes(&self) -> Vec<u8> {
        serialize_enc_envelope(&self.vault_id, &self.nonce, &self.ciphertext)
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, VaultError> {
        let env = parse_enc_envelope(slice, ENC_FILE_MIN_LEN, "Encrypted file")?;
        Ok(Self {
            vault_id: env.vault_id,
            nonce: env.nonce,
            ciphertext: env.ciphertext,
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct FullEncryptedFile {
    pub vault_id: [u8; 8],
    pub nonce: [u8; 24],
    pub ciphertext: Vec<u8>,
}

impl std::fmt::Debug for FullEncryptedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FullEncryptedFile")
            .field("vault_id", &bytes_to_hex(&self.vault_id))
            .field("nonce", &bytes_to_hex(&self.nonce))
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl FullEncryptedFile {
    pub fn to_bytes(&self) -> Vec<u8> {
        serialize_enc_envelope(&self.vault_id, &self.nonce, &self.ciphertext)
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, VaultError> {
        let env = parse_enc_envelope(slice, FENC_FILE_MIN_LEN, "Full-encrypted file")?;
        Ok(Self {
            vault_id: env.vault_id,
            nonce: env.nonce,
            ciphertext: env.ciphertext,
        })
    }
}
