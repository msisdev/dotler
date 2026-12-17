use chacha20poly1305::{
    Key, XChaCha20Poly1305, XNonce,
    aead::{Aead, KeyInit},
};
use zeroize::{Zeroize, Zeroizing};

use super::base64::{base64_decode, base64_encode};
use crate::crypto::vault::{
    ARGON2_SALT_LEN, VAULT_KEY_LEN, VaultError, VaultKey, XCHACHA_NONCE_LEN, bytes_to_hex,
    derive_kek,
};
use crate::crypto::{ExposeSecret, SecretString, fill_random_bytes};

pub const VAULT_SLOT_LEN: usize = 88;

#[derive(Clone, PartialEq, Eq)]
pub struct VaultSlot {
    pub salt: [u8; ARGON2_SALT_LEN],
    pub nonce: [u8; XCHACHA_NONCE_LEN],
    pub ciphertext: [u8; 48],
}

impl std::fmt::Debug for VaultSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VaultSlot")
            .field("salt", &bytes_to_hex(&self.salt))
            .field("nonce", &bytes_to_hex(&self.nonce))
            .field("ciphertext_len", &self.ciphertext.len())
            .finish()
    }
}

impl VaultSlot {
    pub fn wrap(secret: &SecretString, vault_key: &VaultKey) -> Result<Self, VaultError> {
        let mut salt = [0u8; ARGON2_SALT_LEN];
        let mut nonce = [0u8; XCHACHA_NONCE_LEN];
        fill_random_bytes(&mut salt);
        fill_random_bytes(&mut nonce);

        let kek = derive_kek(secret, &salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek.expose_secret()));
        let x_nonce = XNonce::from_slice(&nonce);

        let encrypted = cipher
            .encrypt(x_nonce, vault_key.0.expose_secret().as_ref())
            .map_err(|e| VaultError::EncryptionFailed(format!("Slot encryption failed: {e}")))?;

        if encrypted.len() != 48 {
            return Err(VaultError::EncryptionFailed(format!(
                "Unexpected encrypted key length: {} (expected 48)",
                encrypted.len()
            )));
        }

        let mut ciphertext = [0u8; 48];
        ciphertext.copy_from_slice(&encrypted);

        Ok(Self {
            salt,
            nonce,
            ciphertext,
        })
    }

    pub fn unwrap(
        &self,
        secret: &SecretString,
        expected_vault_id: Option<&str>,
    ) -> Result<VaultKey, VaultError> {
        let kek = derive_kek(secret, &self.salt)?;
        let cipher = XChaCha20Poly1305::new(Key::from_slice(kek.expose_secret()));
        let x_nonce = XNonce::from_slice(&self.nonce);

        let mut decrypted = Zeroizing::new(
            cipher
                .decrypt(x_nonce, self.ciphertext.as_ref())
                .map_err(|_| VaultError::InvalidSecret)?,
        );

        if decrypted.len() != VAULT_KEY_LEN {
            return Err(VaultError::InvalidSecret);
        }

        let mut key_bytes = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        key_bytes.copy_from_slice(&decrypted);
        decrypted.zeroize();
        let vault_key = VaultKey::from_bytes(*key_bytes);

        if let Some(expected) = expected_vault_id {
            let actual = vault_key.vault_id();
            if actual != expected {
                return Err(VaultError::VaultIdMismatch {
                    expected: expected.to_string(),
                    actual,
                });
            }
        }

        Ok(vault_key)
    }

    pub fn to_bytes(&self) -> [u8; VAULT_SLOT_LEN] {
        let mut bytes = [0u8; VAULT_SLOT_LEN];
        bytes[0..16].copy_from_slice(&self.salt);
        bytes[16..40].copy_from_slice(&self.nonce);
        bytes[40..88].copy_from_slice(&self.ciphertext);
        bytes
    }

    pub fn from_bytes(slice: &[u8]) -> Result<Self, VaultError> {
        if slice.len() != VAULT_SLOT_LEN {
            return Err(VaultError::InvalidSlotFormat(format!(
                "Invalid slot length: {} bytes (expected {} bytes)",
                slice.len(),
                VAULT_SLOT_LEN
            )));
        }
        let mut salt = [0u8; 16];
        let mut nonce = [0u8; 24];
        let mut ciphertext = [0u8; 48];
        salt.copy_from_slice(&slice[0..16]);
        nonce.copy_from_slice(&slice[16..40]);
        ciphertext.copy_from_slice(&slice[40..88]);
        Ok(Self {
            salt,
            nonce,
            ciphertext,
        })
    }

    pub fn to_base64(&self) -> String {
        base64_encode(&self.to_bytes())
    }

    pub fn from_base64(s: &str) -> Result<Self, VaultError> {
        let bytes = base64_decode(s.trim())
            .map_err(|e| VaultError::InvalidSlotFormat(format!("Base64 decode error: {e}")))?;
        Self::from_bytes(&bytes)
    }
}
