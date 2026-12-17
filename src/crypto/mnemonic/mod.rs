#[cfg(test)]
mod tests;
mod wordlist;

use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

use crate::crypto::vault::VaultError;
use crate::crypto::{ExposeSecret, SecretString, fill_random_bytes};

pub use self::wordlist::WORDS;

pub const BIP39_ENTROPY_BITS: usize = 128;

pub struct RecoveryMnemonic(pub SecretString);

impl std::fmt::Debug for RecoveryMnemonic {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("RecoveryMnemonic")
            .field(&"[REDACTED]")
            .finish()
    }
}

impl RecoveryMnemonic {
    pub fn generate() -> Result<Self, VaultError> {
        let mut entropy = Zeroizing::new([0u8; 16]);
        fill_random_bytes(&mut *entropy);
        let mut checksum_hash = Sha256::digest(*entropy);
        let checksum_byte = checksum_hash[0] & 0xF0;
        checksum_hash.zeroize();
        let mut buf = Zeroizing::new([0u8; 17]);
        buf[0..16].copy_from_slice(&*entropy);
        buf[16] = checksum_byte;

        let mut words = Vec::with_capacity(12);
        for i in 0..12 {
            let mut idx: usize = 0;
            for b in 0..11 {
                let pos = i * 11 + b;
                let bit = (buf[pos / 8] >> (7 - (pos % 8))) & 1;
                idx = (idx << 1) | (bit as usize);
            }
            words.push(WORDS[idx]);
        }
        Ok(Self(SecretString::new(words.join(" "))))
    }

    pub fn validate(phrase: &str) -> Result<(), VaultError> {
        let words: Vec<&str> = phrase.split_whitespace().collect();
        if words.len() != 12 {
            return Err(VaultError::InvalidMnemonic(format!(
                "Mnemonic phrase must contain exactly 12 words, found {}",
                words.len()
            )));
        }
        let mut buf = Zeroizing::new([0u8; 17]);
        for (i, &word) in words.iter().enumerate() {
            let idx = WORDS.binary_search(&word).map_err(|_| {
                VaultError::InvalidMnemonic(format!("Invalid mnemonic word: '{word}'"))
            })?;
            for b in 0..11 {
                if ((idx >> (10 - b)) & 1) == 1 {
                    let pos = i * 11 + b;
                    buf[pos / 8] |= 1 << (7 - (pos % 8));
                }
            }
        }
        let mut hash = Sha256::digest(&buf[0..16]);
        let expected_cs = hash[0] & 0xF0;
        hash.zeroize();
        if buf[16] != expected_cs {
            return Err(VaultError::InvalidMnemonic(
                "Invalid mnemonic phrase: checksum mismatch".to_string(),
            ));
        }
        Ok(())
    }

    pub fn phrase(&self) -> &str {
        self.0.expose_secret()
    }
}
