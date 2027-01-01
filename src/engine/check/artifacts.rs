//! Per-artifact format, encryption, vault ID, and template verification for `run_check`.

use std::fs;
use std::path::Path;

use crate::config::repo::{
    SelectionMode, SelectionRule, evaluate_selection, is_delegated_to_subgroup,
    render_home_template, validate_rule_pattern,
};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIXES, LEGACY_FULL_ENC_SUFFIXES,
    is_content_enc_name, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_fenc_filename_stem,
};
use crate::engine::EngineError;

use super::verify::{CheckContext, GroupVerifyMeta};

pub(super) fn verify_full_enc_artifact(
    ctx: &CheckContext<'_>,
    meta: &GroupVerifyMeta<'_>,
    entry_path: &Path,
    rel: &Path,
    file_name: &str,
    rel_str: &str,
) -> Result<(), EngineError> {
    if rel.components().count() != 1
        || rel_str.contains('/')
        || rel_str.contains('\\')
        || parse_fenc_filename_stem(file_name).is_none()
    {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{rel_str}' is not a valid flattened '<32-hex>.ee.dotler' archive. Run 'dotler tidy' or 'dotler import --force'."
            ),
        });
    }
    if !meta.has_full_enc_rule {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{rel_str}' uses full encryption (.ee.dotler), but no active '+ee' rule exists in dotler.toml. Run 'dotler tidy' to reconcile format."
            ),
        });
    }
    let bytes = fs::read(entry_path)?;
    let fenc_file =
        FullEncryptedFile::from_bytes(&bytes).map_err(|_| EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{rel_str}' is not a valid .ee.dotler archive. Run 'dotler import --force' to re-encrypt."
            ),
        })?;
    require_matching_vault_id(entry_path, rel_str, &fenc_file.vault_id, ctx.expected_vid)?;

    if let Some(key) = ctx.optional_vault_key {
        verify_decrypted_full_enc(ctx, meta, entry_path, file_name, rel_str, key, &fenc_file)?;
    }
    Ok(())
}

fn verify_decrypted_full_enc(
    ctx: &CheckContext<'_>,
    meta: &GroupVerifyMeta<'_>,
    entry_path: &Path,
    file_name: &str,
    rel_str: &str,
    key: &crate::crypto::vault::VaultKey,
    fenc_file: &FullEncryptedFile,
) -> Result<(), EngineError> {
    let (dec_rel, plain) =
        key.decrypt_full_file(file_name, fenc_file)
            .map_err(|_| EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Repository file '{rel_str}' failed full-encryption integrity or filename binding check. Run 'dotler import --force' to re-encrypt."
                ),
            })?;
    validate_rule_pattern(&dec_rel)?;
    if is_delegated_to_subgroup(&dec_rel, meta.delegated_subpaths) {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{dec_rel}' in group '{}' belongs to a configured sub-group. Run 'dotler tidy' to relocate it.",
                meta.group_name
            ),
        });
    }
    if let Some(mode) = evaluate_selection(meta.rules, &dec_rel) {
        if mode.is_included() && !mode.is_full_encrypted() {
            return Err(EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Repository file '{dec_rel}' format (.ee.dotler) conflicts with selection rule in dotler.toml. Run 'dotler tidy' to reconcile format."
                ),
            });
        }
        if mode.is_template() {
            render_home_template(plain.expose_secret(), ctx.home_dir, &dec_rel)?;
        }
    }
    Ok(())
}

pub(super) fn verify_content_enc_artifact(
    ctx: &CheckContext<'_>,
    entry_path: &Path,
    rel_str: &str,
    clean_rel: &str,
    rules: &[SelectionRule],
) -> Result<(), EngineError> {
    if let Some(mode) = evaluate_selection(rules, clean_rel) {
        if mode.is_included() && !mode.is_content_encrypted() {
            return Err(EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Repository file '{clean_rel}' format conflicts with encryption rule in dotler.toml. Run 'dotler tidy' to reconcile format."
                ),
            });
        } else if mode.is_content_encrypted() {
            let bytes = fs::read(entry_path)?;
            let enc_file =
                EncryptedFile::from_bytes(&bytes).map_err(|_| EngineError::EncryptionMismatch {
                    path: entry_path.to_path_buf(),
                    reason: format!(
                        "Repository file '{rel_str}' is not a valid .e.dotler archive. Run 'dotler import --force' to re-encrypt."
                    ),
                })?;
            require_matching_vault_id(entry_path, rel_str, &enc_file.vault_id, ctx.expected_vid)?;
            if let Some(vk) = ctx.optional_vault_key {
                let plain =
                    vk.decrypt_file(&enc_file)
                        .map_err(|_| EngineError::EncryptionMismatch {
                            path: entry_path.to_path_buf(),
                            reason: format!(
                                "Repository file '{rel_str}' failed authenticated decryption. Run 'dotler import --force' to re-encrypt."
                            ),
                        })?;
                if mode.is_template() {
                    render_home_template(plain.expose_secret(), ctx.home_dir, clean_rel)?;
                }
            }
        }
    }
    Ok(())
}

pub(super) fn verify_plain_or_legacy_artifact(
    ctx: &CheckContext<'_>,
    entry_path: &Path,
    rel_str: &str,
    rules: &[SelectionRule],
) -> Result<(), EngineError> {
    if !is_content_enc_name(rel_str)
        && !is_full_enc_name(rel_str)
        && (LEGACY_CONTENT_ENC_SUFFIXES
            .iter()
            .any(|s| rel_str.ends_with(s))
            || LEGACY_FULL_ENC_SUFFIXES
                .iter()
                .any(|s| rel_str.ends_with(s)))
    {
        let bytes = fs::read(entry_path)?;
        if is_legacy_dotler_archive_bytes(&bytes, ctx.expected_vid) {
            return Err(EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Repository file '{rel_str}' uses a legacy encrypted suffix (.dotler.enc/.dotler.fenc/.enc/.fenc). Run 'dotler tidy' to migrate to .e.dotler/.ee.dotler."
                ),
            });
        }
    }

    if let Some(mode) = evaluate_selection(rules, rel_str) {
        if mode.is_encrypted() {
            return Err(EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Repository file '{rel_str}' format conflicts with encryption rule in dotler.toml. Run 'dotler tidy' to reconcile format."
                ),
            });
        } else if mode == SelectionMode::TemplateInclude {
            let bytes = fs::read(entry_path)?;
            render_home_template(&bytes, ctx.home_dir, rel_str)?;
        }
    }
    Ok(())
}

fn require_matching_vault_id(
    entry_path: &Path,
    rel_str: &str,
    file_vault_id: &[u8; 8],
    expected_vid_opt: Option<&str>,
) -> Result<(), EngineError> {
    let file_vid = crate::crypto::vault::bytes_to_hex(file_vault_id);
    let expected_vid = expected_vid_opt
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))?;
    if file_vid != expected_vid {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{rel_str}' is encrypted with vault '{file_vid}', which does not match dotler.toml vault '{expected_vid}'. Run 'dotler vault from file <repo>' to align vault keys or 'dotler import --force' to re-encrypt."
            ),
        });
    }
    Ok(())
}
