//! Per-group and per-artifact verification helpers for `run_check`.

use std::fs;
use std::path::{Component, Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::path_security::resolve_with_existing_ancestors;
use crate::config::repo::{
    GroupConfig, OsInfo, RepoConfig, SelectionMode, SelectionRule, evaluate_selection,
    find_literal_full_enc_rules, group_repo_dir, is_cwd_group_path, is_delegated_to_subgroup,
    is_home_group_path, parse_selection_rules, render_home_template,
    rules_have_effective_full_encryption, validate_dir_no_symlinks, validate_os_dir_path_with_home,
    validate_repo_target_disjointness, validate_rule_pattern,
};
use crate::config::state::TMP_FILE_PREFIX;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, LEGACY_CONTENT_ENC_SUFFIX, LEGACY_FULL_ENC_SUFFIX, VaultKey,
    is_content_enc_name, is_full_enc_name, is_legacy_dotler_archive_bytes,
    parse_fenc_filename_stem, strip_content_enc_suffix,
};
use crate::engine::EngineError;

pub(super) struct CheckContext<'a> {
    pub(super) repo_cfg: &'a RepoConfig,
    pub(super) repo_path: &'a Path,
    pub(super) canon_repo: &'a Path,
    pub(super) devices: &'a [String],
    pub(super) os_info: &'a OsInfo,
    pub(super) home_dir: &'a Path,
    pub(super) cwd: &'a Path,
    pub(super) expected_vid: Option<&'a str>,
    pub(super) optional_vault_key: Option<&'a VaultKey>,
}

pub(super) fn check_group(
    ctx: &CheckContext<'_>,
    g_name: &str,
    g_cfg: &GroupConfig,
    warnings: &mut Vec<String>,
) -> Result<(), EngineError> {
    let group_repo_dir = group_repo_dir(ctx.repo_path, g_name);
    let delegated_subpaths = ctx.repo_cfg.descendant_subpaths(g_name);
    validate_dir_no_symlinks(&group_repo_dir)?;

    let target_and_boundary = resolve_group_target_and_boundary(ctx, g_name);
    let target_base_opt = target_and_boundary.as_ref().map(|(t, _)| t.clone());
    if let Some((ref target_base_path, ref boundary_dir)) = target_and_boundary {
        validate_os_dir_path_with_home(target_base_path, boundary_dir, ctx.home_dir)?;
        validate_repo_target_disjointness(
            ctx.repo_path,
            ctx.repo_cfg.groups.keys().map(String::as_str),
            target_base_path,
        )?;
    }

    let rules = parse_selection_rules(&g_cfg.files)?;
    if let Some(ref target_base_path) = target_base_opt {
        check_in_project_literal_disjointness(ctx, target_base_path, &rules, &delegated_subpaths)?;
    }

    for (line_no, literal_pat) in
        find_literal_full_enc_rules(&rules, target_base_opt.as_deref(), Some(&group_repo_dir))
    {
        warnings.push(format!(
            "Group '{g_name}' line {line_no}: literal path '{literal_pat}' with 'enc=full' remains visible in dotler.toml; use a wildcard or directory pattern (e.g. '*.ext enc=full' or '* enc=full') to hide the filename in dotler.toml as well."
        ));
    }

    if group_repo_dir.is_dir() {
        check_group_repo_files(ctx, g_name, &group_repo_dir, &rules, &delegated_subpaths)?;
    }
    Ok(())
}

fn resolve_group_target_and_boundary(
    ctx: &CheckContext<'_>,
    g_name: &str,
) -> Option<(PathBuf, PathBuf)> {
    ctx.repo_cfg
        .resolve_target_path(g_name, ctx.devices, ctx.os_info)
        .map(|s| {
            if is_home_group_path(&s) {
                let rel = s.strip_prefix("~/").unwrap_or("").trim_matches('/');
                let target = if rel.is_empty() {
                    ctx.home_dir.to_path_buf()
                } else {
                    ctx.home_dir.join(rel)
                };
                (target, ctx.home_dir.to_path_buf())
            } else if is_cwd_group_path(&s) {
                let mut rel = s.strip_prefix('.').unwrap_or(&s).trim_start_matches('/');
                while let Some(next) = rel.strip_prefix("./") {
                    rel = next.trim_start_matches('/');
                }
                let rel = rel.trim_end_matches('/');
                let target = if rel.is_empty() || rel == "." {
                    ctx.cwd.to_path_buf()
                } else {
                    ctx.cwd.join(rel)
                };
                (target, ctx.cwd.to_path_buf())
            } else {
                (PathBuf::from(s), ctx.home_dir.to_path_buf())
            }
        })
}

fn check_in_project_literal_disjointness(
    ctx: &CheckContext<'_>,
    target_base_path: &Path,
    rules: &[SelectionRule],
    delegated_subpaths: &[String],
) -> Result<(), EngineError> {
    if !resolve_with_existing_ancestors(target_base_path).starts_with(ctx.canon_repo) {
        return Ok(());
    }
    for rule in rules {
        if rule.mode == SelectionMode::Exclude {
            continue;
        }
        let clean = rule.pattern.trim_start_matches("./").trim_end_matches('/');
        if clean.is_empty()
            || clean.contains('*')
            || clean.contains('?')
            || clean.contains('[')
            || is_delegated_to_subgroup(clean, delegated_subpaths)
        {
            continue;
        }
        if evaluate_selection(rules, clean).is_some_and(|m| m.is_included()) {
            let candidate_target = target_base_path.join(clean);
            validate_repo_target_disjointness(
                ctx.repo_path,
                ctx.repo_cfg.groups.keys().map(String::as_str),
                &candidate_target,
            )?;
        }
    }
    Ok(())
}

struct GroupVerifyMeta<'a> {
    group_name: &'a str,
    rules: &'a [SelectionRule],
    delegated_subpaths: &'a [String],
    has_full_enc_rule: bool,
}

fn check_group_repo_files(
    ctx: &CheckContext<'_>,
    g_name: &str,
    group_repo_dir: &Path,
    rules: &[SelectionRule],
    delegated_subpaths: &[String],
) -> Result<(), EngineError> {
    let meta = GroupVerifyMeta {
        group_name: g_name,
        rules,
        delegated_subpaths,
        has_full_enc_rule: rules_have_effective_full_encryption(rules),
    };
    for entry in WalkDir::new(group_repo_dir)
        .filter_entry(|e| {
            if e.depth() == 0 {
                return true;
            }
            !e.path().strip_prefix(group_repo_dir).is_ok_and(|rel| {
                is_delegated_to_subgroup(&rel.to_string_lossy(), delegated_subpaths)
            })
        })
        .filter_map(|e| e.ok())
    {
        if !entry.file_type().is_file() {
            continue;
        }
        let file_name = entry.file_name().to_string_lossy();
        if file_name.starts_with(TMP_FILE_PREFIX) || file_name == ".git" {
            continue;
        }
        let Ok(rel) = entry.path().strip_prefix(group_repo_dir) else {
            continue;
        };
        let rel_str = rel.to_string_lossy();
        if has_git_component(rel) {
            continue;
        }

        if is_full_enc_name(&rel_str) {
            verify_full_enc_artifact(ctx, &meta, entry.path(), rel, &file_name, &rel_str)?;
        } else if let Some(clean_rel) = strip_content_enc_suffix(&rel_str) {
            verify_content_enc_artifact(ctx, entry.path(), &rel_str, clean_rel, rules)?;
        } else {
            verify_plain_or_legacy_artifact(ctx, entry.path(), &rel_str, rules)?;
        }
    }
    Ok(())
}

fn has_git_component(rel: &Path) -> bool {
    rel.components().any(|c| match c {
        Component::Normal(os) => os.to_string_lossy().split(['/', '\\']).any(|s| s == ".git"),
        _ => false,
    })
}

fn verify_full_enc_artifact(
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
                "Repository file '{rel_str}' is not a valid flattened '<32-hex>.dotler.fenc' archive. Run 'dotler tidy' or 'dotler import --force'."
            ),
        });
    }
    if !meta.has_full_enc_rule {
        return Err(EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{rel_str}' uses full encryption (.dotler.fenc), but no active 'enc=full' rule exists in dotler.toml. Run 'dotler tidy' to reconcile format."
            ),
        });
    }
    let bytes = fs::read(entry_path)?;
    let fenc_file =
        FullEncryptedFile::from_bytes(&bytes).map_err(|_| EngineError::EncryptionMismatch {
            path: entry_path.to_path_buf(),
            reason: format!(
                "Repository file '{rel_str}' is not a valid .dotler.fenc archive. Run 'dotler import --force' to re-encrypt."
            ),
        })?;
    require_matching_vault_id(entry_path, rel_str, &fenc_file.vault_id, ctx.expected_vid)?;

    if let Some(key) = ctx.optional_vault_key {
        let (dec_rel, plain) =
            key.decrypt_full_file(file_name, &fenc_file)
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
                        "Repository file '{dec_rel}' format (.dotler.fenc) conflicts with selection rule in dotler.toml. Run 'dotler tidy' to reconcile format."
                    ),
                });
            }
            if mode.is_template() {
                render_home_template(plain.expose_secret(), ctx.home_dir, &dec_rel)?;
            }
        }
    }
    Ok(())
}

fn verify_content_enc_artifact(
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
                        "Repository file '{rel_str}' is not a valid .dotler.enc archive. Run 'dotler import --force' to re-encrypt."
                    ),
                })?;
            require_matching_vault_id(entry_path, rel_str, &enc_file.vault_id, ctx.expected_vid)?;
        }
    }
    Ok(())
}

fn verify_plain_or_legacy_artifact(
    ctx: &CheckContext<'_>,
    entry_path: &Path,
    rel_str: &str,
    rules: &[SelectionRule],
) -> Result<(), EngineError> {
    if !is_content_enc_name(rel_str)
        && (rel_str.ends_with(LEGACY_CONTENT_ENC_SUFFIX)
            || rel_str.ends_with(LEGACY_FULL_ENC_SUFFIX))
    {
        let bytes = fs::read(entry_path)?;
        if is_legacy_dotler_archive_bytes(&bytes, ctx.expected_vid) {
            return Err(EngineError::EncryptionMismatch {
                path: entry_path.to_path_buf(),
                reason: format!(
                    "Repository file '{rel_str}' uses a legacy encrypted suffix (.enc/.fenc). Run 'dotler tidy' to migrate to .dotler.enc/.dotler.fenc."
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
