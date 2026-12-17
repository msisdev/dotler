use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::{
    ARGON2_M_COST_KIB, ARGON2_P_COST, ARGON2_SALT_LEN, ARGON2_T_COST, FULL_ENC_PATH_KEY_INFO,
    FULL_ENC_SUFFIX, VAULT_ID_INFO, VAULT_KEY_LEN, VaultError,
};
use crate::crypto::{ExposeSecret, Secret, SecretString, fill_random_bytes};

pub(crate) fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write;
        write!(&mut s, "{b:02x}").unwrap();
    }
    s
}

pub(super) struct ZeroizingArgon2Blocks(Vec<argon2::Block>);

impl ZeroizingArgon2Blocks {
    pub(super) fn new(len: usize) -> Self {
        Self(vec![argon2::Block::default(); len])
    }

    pub(super) fn as_mut_slice(&mut self) -> &mut [argon2::Block] {
        &mut self.0
    }
}

impl Drop for ZeroizingArgon2Blocks {
    fn drop(&mut self) {
        for block in &mut self.0 {
            block.as_mut().zeroize();
        }
    }
}

pub fn derive_kek(
    passphrase: &SecretString,
    salt: &[u8; ARGON2_SALT_LEN],
) -> Result<Secret<[u8; VAULT_KEY_LEN]>, VaultError> {
    let params = Params::new(
        ARGON2_M_COST_KIB,
        ARGON2_T_COST,
        ARGON2_P_COST,
        Some(VAULT_KEY_LEN),
    )
    .map_err(|e| VaultError::EncryptionFailed(format!("Invalid Argon2 parameters: {e}")))?;

    let argon2 = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut kek = Zeroizing::new([0u8; VAULT_KEY_LEN]);
    let mut blocks = ZeroizingArgon2Blocks::new(ARGON2_M_COST_KIB as usize);
    argon2
        .hash_password_into_with_memory(
            passphrase.expose_secret().as_bytes(),
            salt,
            &mut *kek,
            blocks.as_mut_slice(),
        )
        .map_err(|e| VaultError::EncryptionFailed(format!("Argon2 key derivation failed: {e}")))?;

    Ok(Secret::new(*kek))
}

pub struct VaultKey(pub Secret<[u8; VAULT_KEY_LEN]>);

impl std::fmt::Debug for VaultKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("VaultKey").field(&"[REDACTED]").finish()
    }
}

impl VaultKey {
    pub fn generate() -> Result<Self, VaultError> {
        let mut bytes = Zeroizing::new([0u8; VAULT_KEY_LEN]);
        fill_random_bytes(&mut *bytes);
        Ok(Self::from_bytes(*bytes))
    }

    pub fn from_bytes(mut bytes: [u8; VAULT_KEY_LEN]) -> Self {
        let key = Self(Secret::new(bytes));
        bytes.zeroize();
        key
    }

    pub fn expose(&self) -> &[u8; VAULT_KEY_LEN] {
        self.0.expose_secret()
    }

    pub fn vault_id_bytes(&self) -> [u8; 8] {
        let hk = Hkdf::<Sha256>::new(None, self.0.expose_secret());
        let mut okm = [0u8; 8];
        hk.expand(VAULT_ID_INFO, &mut okm)
            .expect("HKDF expand 8 bytes cannot fail with SHA-256");
        okm
    }

    pub fn vault_id(&self) -> String {
        bytes_to_hex(&self.vault_id_bytes())
    }

    pub(crate) fn derive_path_id_key(&self) -> Secret<[u8; 32]> {
        let hk = Hkdf::<Sha256>::new(None, self.0.expose_secret());
        let mut okm = Zeroizing::new([0u8; 32]);
        hk.expand(FULL_ENC_PATH_KEY_INFO, &mut *okm)
            .expect("HKDF expand 32 bytes cannot fail with SHA-256");
        Secret::new(*okm)
    }

    pub fn derive_full_enc_token_bytes(&self, rel_path: &str) -> [u8; 16] {
        let normalized = normalize_full_enc_rel_path(rel_path);
        let subkey = self.derive_path_id_key();
        let digest = blake3::keyed_hash(subkey.expose_secret(), normalized.as_bytes());
        let mut out = [0u8; 16];
        out.copy_from_slice(&digest.as_bytes()[0..16]);
        out
    }

    pub fn derive_full_enc_token(&self, rel_path: &str) -> String {
        bytes_to_hex(&self.derive_full_enc_token_bytes(rel_path))
    }

    pub fn derive_full_enc_filename(&self, rel_path: &str) -> String {
        format!("{}{FULL_ENC_SUFFIX}", self.derive_full_enc_token(rel_path))
    }
}

pub(crate) fn normalize_full_enc_rel_path(rel_path: &str) -> String {
    rel_path
        .replace('\\', "/")
        .trim_start_matches("./")
        .trim_matches('/')
        .to_string()
}
