//! Repository artifact hashing, template rendering, and encryption mismatch detection for `status`.

use std::fs;
use std::path::Path;

use crate::config::repo::{SelectionMode, render_home_template};
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIXES, LEGACY_FULL_ENC_SUFFIXES,
    is_legacy_dotler_archive_bytes,
};
use crate::engine::EngineError;

use super::reconcile::GroupPlanContext;

pub(super) struct RepoCandidatePaths<'a> {
    pub(super) plain: &'a Path,
    pub(super) content_enc: &'a Path,
    pub(super) full_enc: Option<&'a Path>,
}

pub(super) fn has_legacy_encrypted_archive(ctx: &GroupPlanContext<'_>, rel_path: &str) -> bool {
    let expected_vid = ctx
        .engine
        .repo_config
        .vault
        .as_ref()
        .map(|v| v.vault_id.as_str());
    let is_legacy_file = |p: &Path| {
        p.is_file()
            && fs::read(p)
                .map(|b| is_legacy_dotler_archive_bytes(&b, expected_vid))
                .unwrap_or(false)
    };
    for suffix in LEGACY_CONTENT_ENC_SUFFIXES {
        let legacy_enc = ctx.group_repo_dir.join(format!("{rel_path}{suffix}"));
        if is_legacy_file(&legacy_enc) {
            return true;
        }
    }
    ctx.engine.vault_key.is_some_and(|k| {
        let token = k.derive_full_enc_token(rel_path);
        LEGACY_FULL_ENC_SUFFIXES.iter().any(|suffix| {
            let legacy_fenc = ctx.group_repo_dir.join(format!("{token}{suffix}"));
            is_legacy_file(&legacy_fenc)
        })
    })
}

pub(super) fn compute_repo_hash_and_mismatch(
    ctx: &GroupPlanContext<'_>,
    rel_path: &str,
    mode: SelectionMode,
    paths: &RepoCandidatePaths<'_>,
    has_legacy_archive: bool,
) -> Result<(Option<String>, bool), EngineError> {
    if has_legacy_archive {
        return Ok((None, true));
    }
    let is_template = mode.is_template();
    let fenc_exists = paths.full_enc.is_some_and(Path::is_file);

    if mode.is_full_encrypted() {
        return compute_full_enc_hash(ctx, rel_path, is_template, paths);
    }
    if mode.is_content_encrypted() {
        return compute_content_enc_hash(ctx, rel_path, is_template, paths, fenc_exists);
    }
    if paths.content_enc.is_file() || fenc_exists {
        return Ok((None, true));
    }
    if paths.plain.is_file()
        && let Ok(bytes) = fs::read(paths.plain)
    {
        return Ok((
            Some(hash_maybe_template(
                &bytes,
                is_template,
                ctx.home_dir,
                rel_path,
            )?),
            false,
        ));
    }
    Ok((None, false))
}

fn compute_full_enc_hash(
    ctx: &GroupPlanContext<'_>,
    rel_path: &str,
    is_template: bool,
    paths: &RepoCandidatePaths<'_>,
) -> Result<(Option<String>, bool), EngineError> {
    if paths.plain.is_file() || paths.content_enc.is_file() {
        return Ok((None, true));
    }
    if let (Some(key), Some(fenc_path)) = (ctx.engine.vault_key, paths.full_enc)
        && fenc_path.is_file()
    {
        if let Some(fname) = fenc_path.file_name().and_then(|s| s.to_str())
            && let Ok(bytes) = fs::read(fenc_path)
            && let Ok(fenc_file) = FullEncryptedFile::from_bytes(&bytes)
            && let Ok((dec_rel, plain)) = key.decrypt_full_file(fname, &fenc_file)
            && dec_rel == rel_path
        {
            return Ok((
                Some(hash_maybe_template(
                    plain.expose_secret(),
                    is_template,
                    ctx.home_dir,
                    rel_path,
                )?),
                false,
            ));
        }
        return Ok((None, true));
    }
    Ok((None, false))
}

fn compute_content_enc_hash(
    ctx: &GroupPlanContext<'_>,
    rel_path: &str,
    is_template: bool,
    paths: &RepoCandidatePaths<'_>,
    fenc_exists: bool,
) -> Result<(Option<String>, bool), EngineError> {
    if paths.plain.is_file() || fenc_exists {
        return Ok((None, true));
    }
    if paths.content_enc.is_file()
        && let Some(key) = ctx.engine.vault_key
    {
        if let Ok(bytes) = fs::read(paths.content_enc)
            && let Ok(enc_file) = EncryptedFile::from_bytes(&bytes)
            && let Ok(plain) = key.decrypt_file(&enc_file)
        {
            return Ok((
                Some(hash_maybe_template(
                    plain.expose_secret(),
                    is_template,
                    ctx.home_dir,
                    rel_path,
                )?),
                false,
            ));
        }
        return Ok((None, true));
    }
    Ok((None, false))
}

fn hash_maybe_template(
    bytes: &[u8],
    is_template: bool,
    home_dir: &Path,
    rel_path: &str,
) -> Result<String, EngineError> {
    let rendered = if is_template {
        render_home_template(bytes, home_dir, rel_path)?
    } else {
        bytes.to_vec()
    };
    Ok(blake3::hash(&rendered).to_hex().to_string())
}
