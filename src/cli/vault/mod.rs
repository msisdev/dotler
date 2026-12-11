//! CLI handlers for `vault` (`init`, `ls`, `from`, `rotate`, `recover`) commands.

#[cfg(test)]
mod tests;

use std::io::Write;

use crate::cli::args::{Cli, VaultCommand, VaultInitArgs, VaultRotateCommand};
use crate::cli::output::{VaultInitReport, VaultRecoverReport, render_success_to};
use crate::cli::vault_from::{handle_vault_from, unlock_imported_vault_slot};
use crate::config::local::{
    LOCAL_CONFIG_FILE, LocalConfig, expand_tilde, get_local_config, resolve_repo_path_with_cwd,
};
use crate::config::repo::{RepoConfig, VaultConfig, get_repo_config};
use crate::config::state::DotlerLockGuard;
use crate::core::vault_loader::{
    collect_vault_ls_report, read_new_passphrase, rotate_vault_key, rotate_vault_passphrases,
    rotate_vault_recovery,
};
use crate::crypto::SecretString;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{VaultSlot, init_vault, recover_vault};
use crate::engine::EngineError;
use crate::tui::confirm::{ConfirmError, ConfirmPrompt, confirm_proceed_to};

pub(crate) fn resolve_vault_init_passphrase<W: Write>(
    writer: &mut W,
    use_keyring: bool,
    password_stdin: bool,
    is_interactive: bool,
    json_mode: bool,
) -> Result<(SecretString, bool), EngineError> {
    if password_stdin {
        let pass =
            read_new_passphrase(true, false, is_interactive, "Enter new vault passphrase: ")?;
        return Ok((pass, true));
    }

    let env_pass = std::env::var(PASSPHRASE_ENV_VAR).ok().and_then(|v| {
        let trimmed = v.trim_end_matches(['\r', '\n']);
        (!trimmed.is_empty()).then(|| SecretString::new(trimmed.to_string()))
    });

    if let Some(env_secret) = env_pass {
        if json_mode || (!is_interactive && !ConfirmPrompt::has_mock_or_env_input()) {
            return Ok((env_secret, true));
        }

        let reuse = match confirm_proceed_to(
            writer,
            "DOTLER_PASSPHRASE is set in the environment. Use it as the new vault passphrase?",
        ) {
            Ok(val) => val,
            Err(ConfirmError::NonTtyError) => true,
            Err(ConfirmError::TerminalIoError(e)) => return Err(EngineError::Io(e)),
        };

        if reuse {
            return Ok((env_secret, true));
        }
    } else if use_keyring && let Some(existing_secret) = OsKeyring::get().ok().flatten() {
        if json_mode || (!is_interactive && !ConfirmPrompt::has_mock_or_env_input()) {
            return Ok((existing_secret, false));
        }

        let reuse = match confirm_proceed_to(
            writer,
            "A passphrase is already stored in the OS keyring. Use existing keyring passphrase?",
        ) {
            Ok(val) => val,
            Err(ConfirmError::NonTtyError) => true,
            Err(ConfirmError::TerminalIoError(e)) => return Err(EngineError::Io(e)),
        };

        if reuse {
            return Ok((existing_secret, false));
        }
    }

    if !is_interactive {
        let reason = if use_keyring {
            "Passphrase required in non-interactive mode. Pass '--password-stdin' or export DOTLER_PASSPHRASE.".to_string()
        } else {
            "Passphrase required in non-interactive mode (OS keyring is disabled via use_keyring = false). Pass '--password-stdin' or export DOTLER_PASSPHRASE.".to_string()
        };
        return Err(EngineError::VaultLocked { reason });
    }

    let pass = read_new_passphrase(false, false, true, "Enter new vault passphrase: ")?;
    Ok((pass, true))
}

pub(crate) fn ensure_repo_vault_in_keyring(
    vault_cfg: &VaultConfig,
    use_keyring: bool,
    password_stdin: bool,
    is_interactive: bool,
) -> Result<(), EngineError> {
    if !use_keyring {
        return Ok(());
    }
    let pw_slot = VaultSlot::from_base64(&vault_cfg.password_slot)?;
    let expected_vid =
        (!vault_cfg.vault_id.trim().is_empty()).then_some(vault_cfg.vault_id.as_str());
    let (_key, pass, should_update_keyring) = unlock_imported_vault_slot(
        &pw_slot,
        expected_vid,
        vault_cfg.vault_hint.as_deref(),
        use_keyring,
        password_stdin,
        is_interactive,
    )?;
    if let Some(vid) = expected_vid
        && (should_update_keyring || OsKeyring::get_for_vault(vid).ok().flatten().is_none())
    {
        let _ = OsKeyring::set_with_fallback(Some(vid), &pass);
    }
    Ok(())
}

pub(crate) fn handle_vault<W: Write>(
    cmd: &VaultCommand,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
    _lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    let local_cfg_res = get_local_config(expand_tilde(LOCAL_CONFIG_FILE));
    if let VaultCommand::Ls(_) = cmd {
        let local_cfg = match local_cfg_res.get() {
            Ok(cfg) => cfg.clone(),
            Err(e) if cli.repo.is_some() => return Err(EngineError::Config(e)),
            Err(_) => LocalConfig::default(),
        };
        return handle_vault_ls(&local_cfg, cli, stdout);
    }
    let local_cfg = local_cfg_res.get()?;

    match cmd {
        VaultCommand::Init(args) => handle_vault_init(args, local_cfg, cli, is_interactive, stdout),
        VaultCommand::Ls(_) => unreachable!(),
        VaultCommand::From { command } => {
            handle_vault_from(command, local_cfg, cli, is_interactive, stdout)
        }
        VaultCommand::Rotate { command } => match command {
            VaultRotateCommand::Password(args) => {
                let data = rotate_vault_passphrases(
                    local_cfg,
                    cli.repo.as_deref(),
                    args.password_stdin,
                    args.hint.as_deref(),
                    is_interactive,
                )?;
                Ok(render_success_to(
                    stdout,
                    "vault rotate password",
                    &data,
                    cli.json,
                ))
            }
            VaultRotateCommand::Recovery(args) => {
                let data = rotate_vault_recovery(
                    local_cfg,
                    cli.repo.as_deref(),
                    args.password_stdin,
                    is_interactive,
                )?;
                Ok(render_success_to(
                    stdout,
                    "vault rotate recovery",
                    &data,
                    cli.json,
                ))
            }
            VaultRotateCommand::Key(args) => {
                let data = rotate_vault_key(
                    local_cfg,
                    cli.repo.as_deref(),
                    args.password_stdin,
                    args.hint.as_deref(),
                    is_interactive,
                )?;
                Ok(render_success_to(
                    stdout,
                    "vault rotate key",
                    &data,
                    cli.json,
                ))
            }
        },
        VaultCommand::Recover(args) => {
            let (_label, repo_path) = resolve_repo_path_with_cwd(local_cfg, cli.repo.as_deref())?;
            let manifest_path = repo_path.join("dotler.toml");
            let mut repo_cfg_res = get_repo_config(manifest_path);
            let mut repo_cfg = repo_cfg_res.get()?.clone();

            let vault_cfg = repo_cfg
                .vault
                .as_ref()
                .ok_or_else(|| EngineError::VaultLocked {
                    reason: "Vault is not configured".to_string(),
                })?;
            let mnemonic_phrase = if let Some(ref m) = args.mnemonic {
                SecretString::new(m.clone())
            } else if !is_interactive {
                return Err(EngineError::VaultLocked {
                    reason: "Recovery mnemonic required in non-interactive mode. Pass '--mnemonic <12-word-phrase>'.".to_string(),
                });
            } else {
                read_new_passphrase(false, false, true, "Enter 12-word recovery mnemonic: ")?
            };
            let new_pass = read_new_passphrase(
                args.password_stdin,
                false,
                is_interactive,
                "Enter new vault passphrase: ",
            )?;

            let (mut new_cfg, new_mnemonic) =
                recover_vault(vault_cfg, &mnemonic_phrase, &new_pass)?;
            if let Some(ref h) = args.hint {
                let trimmed = h.trim();
                new_cfg.vault_hint = (!trimmed.is_empty()).then(|| trimmed.to_string());
            }

            let vault_id = new_cfg.vault_id.clone();
            let vault_hint = new_cfg.vault_hint.clone();
            repo_cfg.vault = Some(new_cfg);
            repo_cfg_res.set(repo_cfg)?;

            if local_cfg.use_keyring {
                let _ = OsKeyring::set_with_fallback(Some(&vault_id), &new_pass);
            }

            let data = VaultRecoverReport {
                vault_id,
                status: "recovered".to_string(),
                new_mnemonic: new_mnemonic.phrase().to_string(),
                hint: vault_hint,
            };
            Ok(render_success_to(stdout, "vault recover", &data, cli.json))
        }
    }
}

fn handle_vault_init<W: Write>(
    args: &VaultInitArgs,
    local_cfg: &LocalConfig,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
) -> Result<i32, EngineError> {
    let (_label, repo_path) = resolve_repo_path_with_cwd(local_cfg, cli.repo.as_deref())?;
    let manifest_path = repo_path.join("dotler.toml");
    let mut repo_cfg = RepoConfig::load_without_vault_check(&manifest_path)?;

    if let Some(ref existing_vault) = repo_cfg.vault {
        if local_cfg.use_keyring {
            let has_env_pass = std::env::var(PASSPHRASE_ENV_VAR)
                .is_ok_and(|v| !v.trim_end_matches(['\r', '\n']).is_empty());
            let needs_keyring = !existing_vault.vault_id.trim().is_empty()
                && !OsKeyring::get_for_vault(&existing_vault.vault_id)
                    .ok()
                    .flatten()
                    .is_some_and(|sec| {
                        VaultSlot::from_base64(&existing_vault.password_slot)
                            .ok()
                            .is_some_and(|slot| {
                                slot.unwrap(&sec, Some(&existing_vault.vault_id)).is_ok()
                            })
                    });
            if args.password_stdin || has_env_pass || needs_keyring {
                ensure_repo_vault_in_keyring(
                    existing_vault,
                    local_cfg.use_keyring,
                    args.password_stdin,
                    is_interactive,
                )?;
                let data = VaultInitReport {
                    vault_id: existing_vault.vault_id.clone(),
                    mnemonic: None,
                    hint: existing_vault.vault_hint.clone(),
                };
                return Ok(render_success_to(stdout, "vault init", &data, cli.json));
            }
        }

        return Err(EngineError::Config(crate::config::ConfigError::UnknownField {
            field: "vault".to_string(),
            hint: "Vault is already initialized in dotler.toml. Use 'dotler vault rotate password' to change password, 'dotler vault rotate recovery' to reissue recovery mnemonic, 'dotler vault rotate key' to replace the master key, or 'dotler vault from <file|git|url>' to replace with another vault."
                .to_string(),
        }));
    }

    let explicit_hint = args
        .hint
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);

    let (pass, should_update_keyring) = resolve_vault_init_passphrase(
        stdout,
        local_cfg.use_keyring,
        args.password_stdin,
        is_interactive,
        cli.json,
    )?;
    let (mut vault_cfg, _vault_key, mnemonic) = init_vault(&pass)?;
    vault_cfg.vault_hint = explicit_hint;

    let vault_id = vault_cfg.vault_id.clone();
    let vault_hint = vault_cfg.vault_hint.clone();
    repo_cfg.vault = Some(vault_cfg);

    let mut repo_cfg_res = get_repo_config(manifest_path);
    repo_cfg_res.set(repo_cfg)?;

    if local_cfg.use_keyring
        && (should_update_keyring || OsKeyring::get_for_vault(&vault_id).ok().flatten().is_none())
    {
        let _ = OsKeyring::set_with_fallback(Some(&vault_id), &pass);
    }

    let data = VaultInitReport {
        vault_id,
        mnemonic: Some(mnemonic.phrase().to_string()),
        hint: vault_hint,
    };
    Ok(render_success_to(stdout, "vault init", &data, cli.json))
}

fn handle_vault_ls<W: Write>(
    local_cfg: &LocalConfig,
    cli: &Cli,
    stdout: &mut W,
) -> Result<i32, EngineError> {
    let report = collect_vault_ls_report(local_cfg, None);
    Ok(render_success_to(stdout, "vault ls", &report, cli.json))
}
