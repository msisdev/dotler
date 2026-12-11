//! Remote group file scanning, decryption, template expansion, and target path resolution for `git install`.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{
    OsInfo, RepoConfig, SelectionMode, SelectionRule, evaluate_selection, group_matches_filter,
    group_repo_dir, group_repo_rel_path, is_cwd_group_path, is_delegated_to_subgroup,
    is_home_group_path, is_symlink, parse_selection_rules, render_home_template,
    validate_os_dir_path_with_home, validate_os_target_path_with_home, validate_path_security,
    validate_rule_pattern,
};
use crate::core::vault_loader::unlock_vault_if_needed;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, is_content_enc_name, is_full_enc_name,
    strip_content_enc_suffix,
};
use crate::engine::EngineError;
use crate::engine::observer::{PlanActionKind, PlanDirection, PlanPreviewEntry};
use crate::engine::remote::RemoteRepoUrl;

use super::PlannedInstallFile;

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

pub(super) struct InstallScanContext<'a> {
    pub(super) url: &'a RemoteRepoUrl,
    pub(super) repo_config: &'a RepoConfig,
    pub(super) manifest_dir: &'a Path,
    pub(super) groups: &'a [String],
    pub(super) path_override: Option<&'a Path>,
    pub(super) devices: &'a [String],
    pub(super) os_info: &'a OsInfo,
    pub(super) home: &'a Path,
    pub(super) cwd: &'a Path,
}

fn compute_effective_override(
    g_name: &str,
    groups: &[String],
    path_override: Option<&Path>,
) -> Option<PathBuf> {
    let matched_selector = groups
        .iter()
        .filter(|sel| group_matches_filter(g_name, sel))
        .max_by_key(|sel| sel.len());
    path_override.map(|ov| {
        if let Some(sel) = matched_selector
            && let Some(rest) = g_name
                .strip_prefix(sel.as_str())
                .and_then(|r| r.strip_prefix('.'))
        {
            ov.join(group_repo_rel_path(rest))
        } else {
            ov.to_path_buf()
        }
    })
}

pub(super) fn collect_group_install_files(
    ctx: &InstallScanContext<'_>,
    g_name: &str,
    vault_resolver: &mut InstallVaultResolver<'_>,
    planned: &mut Vec<PlannedInstallFile>,
    preview_entries: &mut Vec<PlanPreviewEntry>,
) -> Result<(), EngineError> {
    let group = &ctx.repo_config.groups[g_name];
    let effective_override = compute_effective_override(g_name, ctx.groups, ctx.path_override);
    let (target_base, boundary_dir) = resolve_install_target_base(
        g_name,
        ctx.repo_config,
        effective_override.as_deref(),
        ctx.devices,
        ctx.os_info,
        ctx.home,
        ctx.cwd,
    )?;
    validate_os_dir_path_with_home(&target_base, &boundary_dir, ctx.home)?;

    let group_dir = group_repo_dir(ctx.manifest_dir, g_name);
    if !group_dir.is_dir() {
        return Ok(());
    }
    let rules = parse_selection_rules(&group.files).unwrap_or_default();
    let delegated_subpaths = ctx.repo_config.descendant_subpaths(g_name);

    for entry in WalkDir::new(&group_dir).min_depth(1).filter_entry(|e| {
        !e.path()
            .strip_prefix(&group_dir)
            .is_ok_and(|rel| is_delegated_to_subgroup(&rel.to_string_lossy(), &delegated_subpaths))
    }) {
        let entry = entry?;
        if entry.file_type().is_symlink() || is_symlink(entry.path()) {
            return Err(EngineError::HardBlockedPath {
                path: entry.path().to_path_buf(),
                reason: "symbolic links are prohibited inside a dotler repository".to_string(),
            });
        }
        if entry.file_type().is_dir() {
            continue;
        }
        let rel_path_str = entry
            .path()
            .strip_prefix(&group_dir)
            .unwrap()
            .to_string_lossy()
            .to_string();
        let file_name = entry.file_name().to_string_lossy();
        let Some(DecodedInstallEntry {
            clean_rel,
            mode,
            plaintext_bytes,
            is_encrypted,
        }) = decode_install_entry(
            entry.path(),
            &file_name,
            &rel_path_str,
            &rules,
            vault_resolver,
        )?
        else {
            continue;
        };

        let target_file_path = target_base.join(&clean_rel);
        validate_os_target_path_with_home(&target_file_path, &boundary_dir, ctx.home)?;

        let is_template = mode.is_some_and(|m| m.is_template());
        let file_content = if is_template {
            render_home_template(&plaintext_bytes, ctx.home, &clean_rel)?
        } else {
            plaintext_bytes
        };

        let os_action = if target_file_path.is_file() {
            PlanActionKind::Overwrite
        } else {
            PlanActionKind::Create
        };
        preview_entries.push(PlanPreviewEntry {
            group_name: g_name.to_string(),
            os_path: target_file_path.clone(),
            os_action,
            repo_path: PathBuf::from(format!("{}/{}/{}", ctx.url.raw, g_name, rel_path_str)),
            repo_action: PlanActionKind::Okay,
            direction: if is_encrypted {
                PlanDirection::DecryptToOs
            } else {
                PlanDirection::PlainToOs
            },
        });
        planned.push(PlannedInstallFile {
            group_name: g_name.to_string(),
            target_base: target_base.clone(),
            source_path: entry.path().to_path_buf(),
            clean_rel,
            target_file_path,
            file_content,
        });
    }
    Ok(())
}

struct DecodedInstallEntry {
    clean_rel: String,
    mode: Option<SelectionMode>,
    plaintext_bytes: Vec<u8>,
    is_encrypted: bool,
}

fn decode_install_entry(
    entry_path: &Path,
    file_name: &str,
    rel_path_str: &str,
    rules: &[SelectionRule],
    vault_resolver: &mut InstallVaultResolver<'_>,
) -> Result<Option<DecodedInstallEntry>, EngineError> {
    let raw_content = fs::read(entry_path)?;
    if is_full_enc_name(rel_path_str) {
        let key = vault_resolver.resolve()?;
        let fenc_file = FullEncryptedFile::from_bytes(&raw_content)?;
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
                    "Remote repository file '{rel_path_str}' (.dotler.fenc) conflicts with selection rule in dotler.toml."
                ),
            });
        }
        return Ok(Some(DecodedInstallEntry {
            clean_rel: dec_rel,
            mode,
            plaintext_bytes: plain_sec.expose_secret().clone(),
            is_encrypted: true,
        }));
    }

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

fn resolve_install_target_base(
    group_name: &str,
    repo_config: &RepoConfig,
    path_override: Option<&Path>,
    devices: &[String],
    os_info: &OsInfo,
    home: &Path,
    cwd: &Path,
) -> Result<(PathBuf, PathBuf), EngineError> {
    if let Some(override_path) = path_override {
        let path_str = override_path.to_string_lossy();
        if is_home_group_path(&path_str) {
            validate_path_security(&path_str)?;
            return Ok((
                expand_with_home(&path_str, home, override_path),
                home.to_path_buf(),
            ));
        }
        if is_cwd_group_path(&path_str) {
            validate_path_security(&path_str)?;
            return Ok((expand_with_cwd(&path_str, cwd), cwd.to_path_buf()));
        }
        if override_path == home {
            validate_path_security("~")?;
            return Ok((home.to_path_buf(), home.to_path_buf()));
        }
        if let Ok(rel) = override_path.strip_prefix(home) {
            let check_path = format!("~/{}", rel.to_string_lossy().trim_start_matches('/'));
            validate_path_security(&check_path)?;
            return Ok((override_path.to_path_buf(), home.to_path_buf()));
        }
        if override_path == cwd {
            validate_path_security(".")?;
            return Ok((cwd.to_path_buf(), cwd.to_path_buf()));
        }
        if let Ok(rel) = override_path.strip_prefix(cwd) {
            let check_path = format!("./{}", rel.to_string_lossy().trim_start_matches('/'));
            validate_path_security(&check_path)?;
            return Ok((override_path.to_path_buf(), cwd.to_path_buf()));
        }
        validate_path_security(&path_str)?;
        return Ok((
            expand_with_home(&path_str, home, override_path),
            home.to_path_buf(),
        ));
    }

    let path_str = repo_config
        .resolve_target_path(group_name, devices, os_info)
        .ok_or_else(|| EngineError::GroupNotFound {
            group: group_name.to_string(),
            available: repo_config.groups.keys().cloned().collect(),
        })?;
    validate_path_security(&path_str)?;
    if is_cwd_group_path(&path_str) {
        return Ok((expand_with_cwd(&path_str, cwd), cwd.to_path_buf()));
    }
    Ok((
        expand_with_home(&path_str, home, Path::new(&path_str)),
        home.to_path_buf(),
    ))
}

fn expand_with_home(raw: &str, home: &Path, fallback: &Path) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(stripped) = raw.strip_prefix("~/") {
        let rel = stripped.trim_matches('/');
        if rel.is_empty() {
            home.to_path_buf()
        } else {
            home.join(rel)
        }
    } else {
        fallback.to_path_buf()
    }
}

fn expand_with_cwd(raw: &str, cwd: &Path) -> PathBuf {
    let mut rel = raw.strip_prefix('.').unwrap_or(raw).trim_start_matches('/');
    while let Some(next) = rel.strip_prefix("./") {
        rel = next.trim_start_matches('/');
    }
    let rel = rel.trim_end_matches('/');
    if rel.is_empty() || rel == "." {
        cwd.to_path_buf()
    } else {
        cwd.join(rel)
    }
}
