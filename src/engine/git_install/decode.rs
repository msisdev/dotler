//! Vault key resolution, selection evaluation, and file decryption for `git install`.

use std::fs;
use std::path::Path;

use crate::config::repo::{
    RepoConfig, SelectionMode, SelectionRule, evaluate_selection, validate_rule_pattern,
};
use crate::core::vault_loader::unlock_vault_if_needed;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, is_content_enc_name, is_full_enc_name,
    parse_fenc_filename_stem, strip_content_enc_suffix,
};
use crate::engine::EngineError;

pub(super) struct InstallVaultResolver<'a> {
    pub(super) repo_config: &'a RepoConfig,
    pub(super) use_keyring: bool,
    pub(super) is_interactive: bool,
    pub(super) vault_key_override: Option<&'a VaultKey>,
    pub(super) unlocked: Option<VaultKey>,
}

impl<'a> InstallVaultResolver<'a> {
    fn resolve(&mut self) -> Result<&VaultKey, EngineError> {
        if let Some(override_key) = self.vault_key_override {
            return Ok(override_key);
        }
        if self.unlocked.is_none() {
            self.unlocked = unlock_vault_if_needed(
                self.repo_config,
                self.use_keyring,
                self.is_interactive,
                true,
            )?;
        }
        self.unlocked.as_ref().ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))
    }
}

pub(super) struct DecodedInstallEntry {
    pub(super) clean_rel: String,
    pub(super) mode: Option<SelectionMode>,
    pub(super) plaintext_bytes: Vec<u8>,
    pub(super) is_encrypted: bool,
}

pub(super) fn decode_install_entry(
    entry_path: &Path,
    file_name: &str,
    rel_path_str: &str,
    rules: &[SelectionRule],
    vault_resolver: &mut InstallVaultResolver<'_>,
) -> Result<Option<DecodedInstallEntry>, EngineError> {
    let raw_content = fs::read(entry_path)?;
    if is_full_enc_name(rel_path_str) {
        return decode_full_encrypted_entry(
            entry_path,
            file_name,
            rel_path_str,
            &raw_content,
            rules,
            vault_resolver,
        );
    }
    decode_standard_entry(entry_path, rel_path_str, raw_content, rules, vault_resolver)
}

fn decode_full_encrypted_entry(
    entry_path: &Path,
    file_name: &str,
    rel_path_str: &str,
    raw_content: &[u8],
    rules: &[SelectionRule],
    vault_resolver: &mut InstallVaultResolver<'_>,
) -> Result<Option<DecodedInstallEntry>, EngineError> {
    if rel_path_str.contains('/')
        || rel_path_str.contains('\\')
        || parse_fenc_filename_stem(file_name).is_none()
    {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Remote repository file '{rel_path_str}' is not a valid flattened '<32-hex>.ee.dotler' archive."
            ),
        });
    }
    let key = vault_resolver.resolve()?;
    let fenc_file = FullEncryptedFile::from_bytes(raw_content)?;
    let (dec_rel, plain_sec) = key.decrypt_full_file(file_name, &fenc_file)?;
    validate_rule_pattern(&dec_rel)?;
    let mode = evaluate_selection(rules, &dec_rel);
    if !rules.is_empty() && matches!(mode, None | Some(SelectionMode::Exclude)) {
        return Ok(None);
    }
    if let Some(m) = mode
        && !m.is_full_encrypted()
    {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Remote repository file '{rel_path_str}' (.ee.dotler) conflicts with selection rule in dotler.toml."
            ),
        });
    }
    Ok(Some(DecodedInstallEntry {
        clean_rel: dec_rel,
        mode,
        plaintext_bytes: plain_sec.expose_secret().clone(),
        is_encrypted: true,
    }))
}

fn decode_standard_entry(
    entry_path: &Path,
    rel_path_str: &str,
    raw_content: Vec<u8>,
    rules: &[SelectionRule],
    vault_resolver: &mut InstallVaultResolver<'_>,
) -> Result<Option<DecodedInstallEntry>, EngineError> {
    let is_enc = is_content_enc_name(rel_path_str);
    let clean_rel = strip_content_enc_suffix(rel_path_str)
        .map(str::to_string)
        .unwrap_or_else(|| rel_path_str.to_string());
    let mode =
        evaluate_selection(rules, &clean_rel).or_else(|| evaluate_selection(rules, rel_path_str));
    if !rules.is_empty() && matches!(mode, None | Some(SelectionMode::Exclude)) {
        return Ok(None);
    }
    if let Some(m) = mode {
        let enc_conflict = (is_enc && m.is_included() && !m.is_content_encrypted())
            || (!is_enc && m.is_encrypted());
        if enc_conflict {
            return Err(EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Remote repository file '{rel_path_str}' conflicts with encryption rule in dotler.toml."
                ),
            });
        }
    }
    let plain = if is_enc {
        let key = vault_resolver.resolve()?;
        let enc_file = EncryptedFile::from_bytes(&raw_content)?;
        key.decrypt_file(&enc_file)?.expose_secret().clone()
    } else {
        raw_content
    };
    Ok(Some(DecodedInstallEntry {
        clean_rel,
        mode,
        plaintext_bytes: plain,
        is_encrypted: is_enc,
    }))
}
