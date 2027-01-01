//! CLI handlers for `vault` (`init`, `ls`, `from`, `rotate`, `recover`) commands.

mod init;

#[cfg(test)]
mod tests;

use std::io::Write;

use crate::cli::args::{Cli, VaultCommand, VaultRecoverArgs, VaultRotateCommand};
use crate::cli::output::{VaultRecoverReport, render_success_to};
use crate::cli::vault_from::handle_vault_from;
use crate::config::local::{
    LOCAL_CONFIG_FILE, LocalConfig, expand_tilde, get_local_config, resolve_repo_path_with_cwd,
};
use crate::config::repo::get_repo_config;
use crate::config::state::DotlerLockGuard;
use crate::core::vault_loader::{
    collect_vault_ls_report, read_new_passphrase, rotate_vault_key, rotate_vault_passphrases,
    rotate_vault_recovery,
};
use crate::crypto::SecretString;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::recover_vault;
use crate::engine::EngineError;

use init::handle_vault_init;

pub(crate) use init::ensure_repo_vault_in_keyring;
#[cfg(test)]
use init::resolve_vault_init_passphrase;

pub(crate) fn handle_vault<W: Write>(
    cmd: &VaultCommand,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
    _lock: &DotlerLockGuard,
) -> Result<i32, EngineError> {
    if cli.dry_run && !matches!(cmd, VaultCommand::Ls(_)) {
        let sub = match cmd {
            VaultCommand::Init(_) => "vault init",
            VaultCommand::From { .. } => "vault from",
            VaultCommand::Rotate { .. } => "vault rotate",
            VaultCommand::Recover(_) => "vault recover",
            VaultCommand::Ls(_) => unreachable!(),
        };
        return Err(EngineError::Config(
            crate::config::ConfigError::UnknownField {
                field: "--dry-run".to_string(),
                hint: format!(
                    "--dry-run is not supported for 'dotler {sub}'. Omit '--dry-run' to execute this vault operation."
                ),
            },
        ));
    }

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
        VaultCommand::Rotate { command } => {
            handle_vault_rotate(command, local_cfg, cli, is_interactive, stdout)
        }
        VaultCommand::Recover(args) => {
            handle_vault_recover(args, local_cfg, cli, is_interactive, stdout)
        }
    }
}

fn handle_vault_rotate<W: Write>(
    command: &VaultRotateCommand,
    local_cfg: &LocalConfig,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
) -> Result<i32, EngineError> {
    match command {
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
    }
}

fn handle_vault_recover<W: Write>(
    args: &VaultRecoverArgs,
    local_cfg: &LocalConfig,
    cli: &Cli,
    is_interactive: bool,
    stdout: &mut W,
) -> Result<i32, EngineError> {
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

    let (mut new_cfg, new_mnemonic) = recover_vault(vault_cfg, &mnemonic_phrase, &new_pass)?;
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

fn handle_vault_ls<W: Write>(
    local_cfg: &LocalConfig,
    cli: &Cli,
    stdout: &mut W,
) -> Result<i32, EngineError> {
    let report = collect_vault_ls_report(local_cfg, None);
    Ok(render_success_to(stdout, "vault ls", &report, cli.json))
}
