//! CLI handlers for `vault from <file|git|url>` external vault import and `.dotler.enc` / `.dotler.fenc` re-keying.

#[cfg(test)]
mod tests;

use std::io::Write;

use crate::cli::args::{Cli, VaultFromCommand};
use crate::cli::output::{VaultFromReport, render_success_to};
use crate::config::local::{LocalConfig, WalkDir, expand_tilde, resolve_repo_path_with_cwd};
use crate::config::repo::{
    RepoConfig, VaultConfig, get_repo_config, update_vault_manifest_section,
};
use crate::config::state::write_file_safe;
use crate::core::vault_loader::{
    PendingRekeyWrite, apply_rekey_writes, read_new_passphrase, unlock_vault_if_needed_with_prompt,
};
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{
    EncryptedFile, FullEncryptedFile, VaultKey, VaultSlot, is_content_enc_name, is_full_enc_name,
};
use crate::crypto::{ExposeSecret, SecretString};
use crate::engine::EngineError;
use crate::engine::remote::{GitRunner, REMOTE_TOML_FETCH_MAX_BYTES, fetch_http_text, parse_url};

pub(crate) fn unlock_imported_vault_slot(
    pw_slot: &VaultSlot,
    expected_vid: Option<&str>,
    vault_hint: Option<&str>,
    use_keyring: bool,
    password_stdin: bool,
    is_interactive: bool,
) -> Result<(VaultKey, SecretString, bool), EngineError> {
    unlock_imported_vault_slot_with_label(
        pw_slot,
        expected_vid,
        vault_hint,
        "Enter vault passphrase",
        use_keyring,
        password_stdin,
        is_interactive,
    )
}

fn unlock_imported_vault_slot_with_label(
    pw_slot: &VaultSlot,
    expected_vid: Option<&str>,
    vault_hint: Option<&str>,
    prompt_prefix: &str,
    use_keyring: bool,
    password_stdin: bool,
    is_interactive: bool,
) -> Result<(VaultKey, SecretString, bool), EngineError> {
    if password_stdin {
        let pass = read_new_passphrase(true, false, is_interactive, "Enter vault passphrase: ")?;
        let key = pw_slot.unwrap(&pass, expected_vid)?;
        return Ok((key, pass, true));
    }

    if let Ok(env_pass) = std::env::var(PASSPHRASE_ENV_VAR) {
        let trimmed = env_pass.trim_end_matches(['\r', '\n']);
        if !trimmed.is_empty() {
            let pass = SecretString::new(trimmed.to_string());
            let key = pw_slot.unwrap(&pass, expected_vid)?;
            return Ok((key, pass, true));
        }
    }

    if use_keyring
        && let Some(vid) = expected_vid.map(str::trim).filter(|s| !s.is_empty())
        && let Ok(Some(sec)) = OsKeyring::get_for_vault(vid)
        && let Ok(key) = pw_slot.unwrap(&sec, expected_vid)
    {
        return Ok((key, sec, false));
    }

    if !is_interactive {
        let reason = if use_keyring {
            "Passphrase required in non-interactive mode. Pass '--password-stdin', export DOTLER_PASSPHRASE, or register the vault in OS keyring.".to_string()
        } else {
            "Passphrase required in non-interactive mode (OS keyring is disabled via use_keyring = false). Pass '--password-stdin' or export DOTLER_PASSPHRASE.".to_string()
        };
        return Err(EngineError::VaultLocked { reason });
    }

    let prompt_msg = match vault_hint.map(str::trim).filter(|s| !s.is_empty()) {
        Some(h) => format!("{prompt_prefix} (hint: {h}): "),
        None => format!("{prompt_prefix}: "),
    };
    let pass = read_new_passphrase(false, false, true, &prompt_msg)?;
    let key = pw_slot.unwrap(&pass, expected_vid)?;
    Ok((key, pass, true))
}

fn fetch_external_vault_payload(
    local_cfg: &LocalConfig,
    cmd: &VaultFromCommand,
) -> Result<String, EngineError> {
    match cmd {
        VaultFromCommand::Git(args) => {
            let parsed = parse_url(&args.source)?;
            let rel_path = match &parsed.subpath {
                Some(sub) if !sub.is_empty() => format!("{}/dotler.toml", sub.trim_matches('/')),
                _ => "dotler.toml".to_string(),
            };
            let raw_bytes = GitRunner::fetch_file_shallow(
                &parsed.clone_url,
                None,
                &rel_path,
                REMOTE_TOML_FETCH_MAX_BYTES,
            )?;
            let raw = String::from_utf8(raw_bytes).map_err(|e| {
                EngineError::Config(crate::config::ConfigError::TomlSyntaxError(e.to_string()))
            })?;
            Ok(raw)
        }
        VaultFromCommand::Url(args) => fetch_http_text(&args.source, REMOTE_TOML_FETCH_MAX_BYTES),
        VaultFromCommand::File(args) => {
            let target_file = if let Some(registered) = local_cfg.repos.get(&args.source) {
                expand_tilde(registered).join("dotler.toml")
            } else {
                let expanded = expand_tilde(&args.source);
                if expanded.is_dir() {
                    expanded.join("dotler.toml")
                } else {
                    expanded
                }
            };
            if !target_file.exists() {
                return Err(EngineError::FileNotFound { path: target_file });
            }
            Ok(std::fs::read_to_string(&target_file)?)
        }
    }
}

enum MismatchedArtifact {
    Content(std::path::PathBuf, EncryptedFile),
    Full(std::path::PathBuf, String, FullEncryptedFile),
}

fn scan_mismatched_encrypted_artifacts(
    repo_path: &std::path::Path,
    repo_cfg: &RepoConfig,
    new_vid_bytes: [u8; 8],
) -> Result<Vec<MismatchedArtifact>, EngineError> {
    let mut mismatched_files: Vec<MismatchedArtifact> = Vec::new();
    for g_name in repo_cfg.groups.keys() {
        let group_dir = crate::config::repo::group_repo_dir(repo_path, g_name);
        let delegated = repo_cfg.descendant_subpaths(g_name);
        if !group_dir.is_dir() {
            continue;
        }
        for entry in WalkDir::new(&group_dir)
            .filter_entry(|e| {
                if e.depth() == 0 {
                    return true;
                }
                !e.path().strip_prefix(&group_dir).is_ok_and(|rel| {
                    crate::config::repo::is_delegated_to_subgroup(
                        &rel.to_string_lossy(),
                        &delegated,
                    )
                })
            })
            .filter_map(|e| e.ok())
        {
            if !entry.file_type().is_file() {
                continue;
            }
            let fname = entry.file_name().to_string_lossy().to_string();
            if is_content_enc_name(&fname) {
                let bytes = std::fs::read(entry.path())?;
                let enc_file = EncryptedFile::from_bytes(&bytes)?;
                if enc_file.vault_id != new_vid_bytes {
                    mismatched_files.push(MismatchedArtifact::Content(
                        entry.path().to_path_buf(),
                        enc_file,
                    ));
                }
            } else if is_full_enc_name(&fname) {
                let bytes = std::fs::read(entry.path())?;
                let fenc_file = FullEncryptedFile::from_bytes(&bytes)?;
                if fenc_file.vault_id != new_vid_bytes {
                    mismatched_files.push(MismatchedArtifact::Full(
                        entry.path().to_path_buf(),
                        fname,
                        fenc_file,
                    ));
                }
            }
        }
    }
    Ok(mismatched_files)
}

fn plan_mismatched_rekey_writes(
    repo_path: &std::path::Path,
    repo_cfg: &RepoConfig,
    local_cfg: &LocalConfig,
    pass: &SecretString,
    new_vault_key: &VaultKey,
    mismatched_files: Vec<MismatchedArtifact>,
    is_interactive: bool,
) -> Result<Vec<PendingRekeyWrite>, EngineError> {
    if mismatched_files.is_empty() {
        return Ok(Vec::new());
    }
    let old_vcfg = repo_cfg.vault.as_ref().ok_or(EngineError::Config(
        crate::config::ConfigError::MissingVaultConfig,
    ))?;
    let old_slot = VaultSlot::from_base64(&old_vcfg.password_slot)?;
    let old_vault_key = if let Ok(key) = old_slot.unwrap(pass, Some(&old_vcfg.vault_id)) {
        key
    } else {
        unlock_vault_if_needed_with_prompt(
            repo_cfg,
            local_cfg.use_keyring,
            is_interactive,
            true,
            Some("Enter current vault passphrase to re-key existing files"),
        )?
        .ok_or(EngineError::Config(
            crate::config::ConfigError::MissingVaultConfig,
        ))?
    };

    let mut rekeyed_writes = Vec::with_capacity(mismatched_files.len());
    for item in mismatched_files {
        match item {
            MismatchedArtifact::Content(enc_path, enc_file) => {
                let plain = old_vault_key.decrypt_file(&enc_file)?;
                let rekeyed = new_vault_key.encrypt_file(plain.expose_secret())?;
                rekeyed_writes.push(PendingRekeyWrite {
                    dest_path: enc_path,
                    bytes: rekeyed.to_bytes(),
                    stale_path: None,
                });
            }
            MismatchedArtifact::Full(old_path, fname, fenc_file) => {
                let (rel_path, plain) = old_vault_key.decrypt_full_file(&fname, &fenc_file)?;
                let (new_fname, rekeyed) =
                    new_vault_key.encrypt_full_file(&rel_path, plain.expose_secret())?;
                let parent = old_path.parent().unwrap_or(repo_path);
                let new_path = parent.join(new_fname);
                let stale_path = (new_path != old_path).then_some(old_path);
                rekeyed_writes.push(PendingRekeyWrite {
                    dest_path: new_path,
                    bytes: rekeyed.to_bytes(),
                    stale_path,
                });
            }
        }
    }
    Ok(rekeyed_writes)
}

fn persist_imported_vault_manifest(
    manifest_path: &std::path::Path,
    mut repo_cfg: RepoConfig,
    imported_cfg: VaultConfig,
) -> Result<(), EngineError> {
    if let Some(ref old_vcfg) = repo_cfg.vault {
        let manifest_str = std::fs::read_to_string(manifest_path)?;
        let updated = update_vault_manifest_section(&manifest_str, old_vcfg, &imported_cfg);
        write_file_safe(manifest_path, updated.as_bytes())?;
    } else {
        repo_cfg.vault = Some(imported_cfg);
        let mut repo_cfg_res = get_repo_config(manifest_path.to_path_buf());
        repo_cfg_res.set(repo_cfg)?;
    }
    Ok(())
}

pub(crate) fn handle_vault_from<W: Write>(
    cmd: &VaultFromCommand,
    local_cfg: &LocalConfig,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
) -> Result<i32, EngineError> {
    let (_label, repo_path) = resolve_repo_path_with_cwd(local_cfg, cli.repo.as_deref())?;
    let manifest_path = repo_path.join("dotler.toml");
    let repo_cfg = RepoConfig::load_without_vault_check(&manifest_path)?;

    let raw_payload = fetch_external_vault_payload(local_cfg, cmd)?;
    let args = cmd.source_args();
    let ext_vault = VaultConfig::parse_external_payload(&raw_payload)?;
    let pw_slot = VaultSlot::from_base64(&ext_vault.password_slot)?;
    let _rec_slot = VaultSlot::from_base64(&ext_vault.recovery_slot)?;

    let explicit_hint = args
        .hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let expected_vid = (!ext_vault.vault_id.is_empty()).then_some(ext_vault.vault_id.as_str());
    let (new_vault_key, pass, should_update_keyring) = unlock_imported_vault_slot_with_label(
        &pw_slot,
        expected_vid,
        ext_vault.vault_hint.as_deref(),
        "Enter imported vault passphrase",
        local_cfg.use_keyring,
        args.password_stdin,
        is_interactive,
    )?;
    let imported_cfg = VaultConfig {
        vault_id: new_vault_key.vault_id(),
        password_slot: ext_vault.password_slot,
        recovery_slot: ext_vault.recovery_slot,
        vault_hint: explicit_hint.or(ext_vault.vault_hint),
    };

    let mismatched_files =
        scan_mismatched_encrypted_artifacts(&repo_path, &repo_cfg, new_vault_key.vault_id_bytes())?;
    let rekeyed_writes = plan_mismatched_rekey_writes(
        &repo_path,
        &repo_cfg,
        local_cfg,
        &pass,
        &new_vault_key,
        mismatched_files,
        is_interactive,
    )?;
    let rekeyed_files = apply_rekey_writes(rekeyed_writes)?;

    let vault_id = imported_cfg.vault_id.clone();
    let vault_hint = imported_cfg.vault_hint.clone();
    persist_imported_vault_manifest(&manifest_path, repo_cfg, imported_cfg)?;

    if local_cfg.use_keyring
        && (should_update_keyring || OsKeyring::get_for_vault(&vault_id).ok().flatten().is_none())
    {
        let _ = OsKeyring::set_with_fallback(Some(&vault_id), &pass);
    }

    let data = VaultFromReport {
        vault_id,
        rekeyed_files,
        hint: vault_hint,
    };
    Ok(render_success_to(stdout, "vault from", &data, cli.json))
}
