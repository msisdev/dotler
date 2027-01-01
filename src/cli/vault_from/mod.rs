//! CLI handlers for `vault from <file|git|url>` external vault import and `.e.dotler` / `.ee.dotler` re-keying.

mod rekey;
#[cfg(test)]
mod rekey_tests;
#[cfg(test)]
mod tests;

use std::io::Write;

use crate::cli::args::{Cli, VaultFromCommand};
use crate::cli::output::{VaultFromReport, render_success_to};
use crate::config::local::{LocalConfig, expand_tilde, resolve_repo_path_with_cwd};
use crate::config::repo::{RepoConfig, VaultConfig};
use crate::core::vault_loader::read_new_passphrase;
use crate::crypto::SecretString;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{VaultKey, VaultSlot};
use crate::engine::EngineError;
use crate::engine::remote::{GitRunner, REMOTE_TOML_FETCH_MAX_BYTES, fetch_http_text, parse_url};

use rekey::{persist_imported_vault_manifest, rekey_repo_if_needed};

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

fn sync_imported_vault_keyring(
    use_keyring: bool,
    should_update_keyring: bool,
    vault_id: &str,
    pw_slot: &VaultSlot,
    pass: &SecretString,
) {
    if !use_keyring {
        return;
    }
    let existing_valid = OsKeyring::get_for_vault(vault_id)
        .ok()
        .flatten()
        .is_some_and(|sec| pw_slot.unwrap(&sec, Some(vault_id)).is_ok());
    if should_update_keyring || !existing_valid {
        let _ = OsKeyring::set_with_fallback(Some(vault_id), pass);
    }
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

    let rekeyed_files = rekey_repo_if_needed(
        &repo_path,
        &repo_cfg,
        local_cfg,
        &new_vault_key,
        &pass,
        is_interactive,
    )?;

    let vault_id = imported_cfg.vault_id.clone();
    let vault_hint = imported_cfg.vault_hint.clone();
    persist_imported_vault_manifest(&manifest_path, repo_cfg, imported_cfg)?;
    sync_imported_vault_keyring(
        local_cfg.use_keyring,
        should_update_keyring,
        &vault_id,
        &pw_slot,
        &pass,
    );

    let data = VaultFromReport {
        vault_id,
        rekeyed_files,
        hint: vault_hint,
    };
    Ok(render_success_to(stdout, "vault from", &data, cli.json))
}
