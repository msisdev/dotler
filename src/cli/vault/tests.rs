use super::*;
use crate::cli::args::{Command, VaultInitArgs, VaultLsArgs, VaultRecoverArgs};
use crate::config::repo::{RepoConfig, VaultConfig};
use crate::config::state::write_file_safe;
use crate::crypto::ExposeSecret;
use crate::crypto::keyring::{MockKeyringGuard, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{VaultSlot, init_vault};
use crate::tui::confirm::ConfirmPrompt;
use std::fs;
use std::path::Path;

fn mock_guard<'a>() -> MockKeyringGuard<'a> {
    let g = MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(crate::crypto::keyring::PASSPHRASE_ENV_VAR);
    }
    g
}

#[test]
fn test_resolve_vault_init_passphrase_prompts_to_reuse_existing_keyring() {
    let _mock = mock_guard();
    OsKeyring::set(&SecretString::new("existing-keyring-pass-111".to_string())).unwrap();

    ConfirmPrompt::push_mock_input("yes");
    let (resolved_yes, update_yes) =
        resolve_vault_init_passphrase(&mut Vec::new(), true, false, true, false).unwrap();
    assert_eq!(resolved_yes.expose_secret(), "existing-keyring-pass-111");
    assert!(!update_yes);

    ConfirmPrompt::push_mock_input("no");
    OsKeyring::push_mock_prompt_reply("brand-new-pass-222");
    let (resolved_no, update_no) =
        resolve_vault_init_passphrase(&mut Vec::new(), true, false, true, false).unwrap();
    assert_eq!(resolved_no.expose_secret(), "brand-new-pass-222");
    assert!(update_no);
}

#[test]
fn test_handle_vault_ls_and_existing_vault_init_keyring_registration() {
    let _mock = mock_guard();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_cfg_dir = home_dir.join(".config").join("dotler");
    let repo_pub = home_dir.join("my-dotler");
    let repo_priv = home_dir.join("my-life-vault");
    fs::create_dir_all(&dotler_cfg_dir).unwrap();
    fs::create_dir_all(&repo_pub).unwrap();
    fs::create_dir_all(&repo_priv).unwrap();

    let pass_pub = SecretString::new("pub-secret-111".to_string());
    let pass_priv = SecretString::new("priv-secret-222".to_string());
    let (vcfg_pub, _, _) = init_vault(&pass_pub).unwrap();
    let (vcfg_priv, _, _) = init_vault(&pass_priv).unwrap();

    let write_manifest = |dir: &Path, vcfg: &VaultConfig| {
        let content = format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
            vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
        );
        write_file_safe(&dir.join("dotler.toml"), content.as_bytes()).unwrap();
    };
    write_manifest(&repo_pub, &vcfg_pub);
    write_manifest(&repo_priv, &vcfg_priv);

    let mut local_cfg = LocalConfig {
        default_repo: Some("my-dotler".to_string()),
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("my-dotler".to_string(), "~/my-dotler".to_string());
    local_cfg
        .repos
        .insert("my-life-vault".to_string(), "~/my-life-vault".to_string());

    let orig_home = std::env::var_os("HOME");
    let orig_userprofile = std::env::var_os("USERPROFILE");
    unsafe {
        std::env::set_var("HOME", &home_dir);
        std::env::set_var("USERPROFILE", &home_dir);
    }
    local_cfg
        .save_atomic(&dotler_cfg_dir.join("config.toml"))
        .unwrap();

    let lock_res = crate::config::state::get_lock(dotler_cfg_dir.join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();

    let make_cli = |repo: Option<&str>, cmd: Command| Cli {
        json: true,
        device: None,
        repo: repo.map(str::to_string),
        dry_run: false,
        command: cmd,
    };

    // `dotler vault init -r my-dotler` on an already-initialized repo whose <vault_id> is not in keyring
    // verifies password_slot and registers <vault_id> in OS keyring.
    OsKeyring::push_mock_prompt_reply("pub-secret-111");
    handle_vault(
        &VaultCommand::Init(VaultInitArgs::default()),
        &make_cli(
            Some("my-dotler"),
            Command::Vault {
                command: VaultCommand::Init(VaultInitArgs::default()),
            },
        ),
        true,
        &mut Vec::new(),
        lock_guard,
    )
    .unwrap();

    // Calling `dotler vault init -r my-dotler` again when <vault_id> is already unlocked returns an error.
    assert!(
        handle_vault(
            &VaultCommand::Init(VaultInitArgs::default()),
            &make_cli(
                Some("my-dotler"),
                Command::Vault {
                    command: VaultCommand::Init(VaultInitArgs::default()),
                },
            ),
            true,
            &mut Vec::new(),
            lock_guard,
        )
        .is_err()
    );

    // `dotler vault init -r my-life-vault` registers priv slot
    OsKeyring::push_mock_prompt_reply("priv-secret-222");
    handle_vault(
        &VaultCommand::Init(VaultInitArgs::default()),
        &make_cli(
            Some("my-life-vault"),
            Command::Vault {
                command: VaultCommand::Init(VaultInitArgs::default()),
            },
        ),
        true,
        &mut Vec::new(),
        lock_guard,
    )
    .unwrap();

    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_pub.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "pub-secret-111"
    );
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_priv.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "priv-secret-222"
    );

    // `dotler vault ls` reports both vault_id slots and default_slot_set status
    let mut ls_out = Vec::new();
    handle_vault(
        &VaultCommand::Ls(VaultLsArgs::default()),
        &make_cli(
            None,
            Command::Vault {
                command: VaultCommand::Ls(VaultLsArgs::default()),
            },
        ),
        true,
        &mut ls_out,
        lock_guard,
    )
    .unwrap();
    let ls_json: serde_json::Value = serde_json::from_slice(&ls_out).unwrap();
    assert_eq!(ls_json["command"], "vault ls");
    assert_eq!(ls_json["data"]["default_slot_set"], true);
    let repos = ls_json["data"]["repos"].as_array().unwrap();
    assert_eq!(repos[0]["label"], "my-dotler");
    assert_eq!(repos[0]["keyring_status"], "vault_slot");
    assert_eq!(repos[1]["label"], "my-life-vault");
    assert_eq!(repos[1]["keyring_status"], "vault_slot");

    if let Some(h) = orig_home {
        unsafe {
            std::env::set_var("HOME", h);
        }
    } else {
        unsafe {
            std::env::remove_var("HOME");
        }
    }
    if let Some(u) = orig_userprofile {
        unsafe {
            std::env::set_var("USERPROFILE", u);
        }
    } else {
        unsafe {
            std::env::remove_var("USERPROFILE");
        }
    }
}

#[test]
fn test_resolve_vault_init_passphrase_confirms_env_var_in_interactive_mode() {
    let _mock = mock_guard();
    unsafe {
        std::env::set_var(PASSPHRASE_ENV_VAR, "stale-shell-env-pass");
    }

    // Non-interactive JSON mode consumes DOTLER_PASSPHRASE directly without prompting
    let (json_pass, _) =
        resolve_vault_init_passphrase(&mut Vec::new(), false, false, false, true).unwrap();
    assert_eq!(json_pass.expose_secret(), "stale-shell-env-pass");

    // Interactive mode asks confirmation before reusing DOTLER_PASSPHRASE
    ConfirmPrompt::push_mock_input("yes");
    let (yes_pass, _) =
        resolve_vault_init_passphrase(&mut Vec::new(), false, false, true, false).unwrap();
    assert_eq!(yes_pass.expose_secret(), "stale-shell-env-pass");

    ConfirmPrompt::push_mock_input("no");
    OsKeyring::push_mock_prompt_reply("fresh-interactive-pass");
    let (no_pass, _) =
        resolve_vault_init_passphrase(&mut Vec::new(), false, false, true, false).unwrap();
    assert_eq!(no_pass.expose_secret(), "fresh-interactive-pass");

    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
}

#[test]
fn test_vault_commands_respect_use_keyring_false_and_recover_ignores_env_pass() {
    let _mock = mock_guard();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_cfg_dir = home_dir.join(".config").join("dotler");
    let repo_dir = home_dir.join("my-dots");
    fs::create_dir_all(&dotler_cfg_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    let orig_pass = SecretString::new("orig-secret-111".to_string());
    let (vcfg, _, mnemonic) = init_vault(&orig_pass).unwrap();
    write_file_safe(
        &repo_dir.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
            vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
        )
        .as_bytes(),
    )
    .unwrap();

    let mut local_cfg = LocalConfig {
        default_repo: Some("main".to_string()),
        use_keyring: false,
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("main".to_string(), "~/my-dots".to_string());

    let orig_home = std::env::var_os("HOME");
    let orig_userprofile = std::env::var_os("USERPROFILE");
    unsafe {
        std::env::set_var("HOME", &home_dir);
        std::env::set_var("USERPROFILE", &home_dir);
    }
    local_cfg
        .save_atomic(&dotler_cfg_dir.join("config.toml"))
        .unwrap();

    // Pre-populate OS keyring to ensure use_keyring=false ignores and never mutates it
    OsKeyring::set(&SecretString::new("stale-keyring-default".to_string())).unwrap();
    OsKeyring::set_for_vault(
        &vcfg.vault_id,
        &SecretString::new("stale-keyring-vault".to_string()),
    )
    .unwrap();

    // ensure_repo_vault_in_keyring must be a no-op when use_keyring=false (even non-interactively)
    ensure_repo_vault_in_keyring(&vcfg, false, false, false).unwrap();

    let lock_res = crate::config::state::get_lock(dotler_cfg_dir.join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();
    let make_cli = |cmd: Command, json: bool| Cli {
        json,
        device: None,
        repo: Some("main".to_string()),
        dry_run: false,
        command: cmd,
    };

    // `vault init` on an already-initialized repo with use_keyring=false must error even if DOTLER_PASSPHRASE is set
    unsafe {
        std::env::set_var(PASSPHRASE_ENV_VAR, "orig-secret-111");
    }
    let init_again_err = handle_vault(
        &VaultCommand::Init(VaultInitArgs::default()),
        &make_cli(
            Command::Vault {
                command: VaultCommand::Init(VaultInitArgs::default()),
            },
            true,
        ),
        false,
        &mut Vec::new(),
        lock_guard,
    )
    .unwrap_err();
    assert!(matches!(init_again_err, EngineError::Config(_)));

    // Non-interactive `vault recover` without --mnemonic gives a --mnemonic hint
    let missing_mnemonic_err = handle_vault(
        &VaultCommand::Recover(VaultRecoverArgs::default()),
        &make_cli(
            Command::Vault {
                command: VaultCommand::Recover(VaultRecoverArgs::default()),
            },
            true,
        ),
        false,
        &mut Vec::new(),
        lock_guard,
    )
    .unwrap_err();
    assert!(missing_mnemonic_err.hint().contains("--mnemonic"));
    assert!(!missing_mnemonic_err.hint().contains("dotler vault init"));

    // Non-interactive `vault recover` with --mnemonic but no --password-stdin MUST NOT consume DOTLER_PASSPHRASE
    let missing_stdin_err = handle_vault(
        &VaultCommand::Recover(VaultRecoverArgs {
            mnemonic: Some(mnemonic.phrase().to_string()),
            ..Default::default()
        }),
        &make_cli(
            Command::Vault {
                command: VaultCommand::Recover(VaultRecoverArgs {
                    mnemonic: Some(mnemonic.phrase().to_string()),
                    ..Default::default()
                }),
            },
            true,
        ),
        false,
        &mut Vec::new(),
        lock_guard,
    )
    .unwrap_err();
    assert!(missing_stdin_err.hint().contains("--password-stdin"));
    assert!(!missing_stdin_err.hint().contains("dotler vault init"));

    // Interactive `vault recover` with DOTLER_PASSPHRASE exported MUST prompt for the new passphrase
    // instead of silently adopting DOTLER_PASSPHRASE, and must NOT write to OS keyring.
    OsKeyring::push_mock_prompt_reply("brand-new-recovered-pass-999");
    let mut rec_out = Vec::new();
    handle_vault(
        &VaultCommand::Recover(VaultRecoverArgs {
            mnemonic: Some(mnemonic.phrase().to_string()),
            ..Default::default()
        }),
        &make_cli(
            Command::Vault {
                command: VaultCommand::Recover(VaultRecoverArgs {
                    mnemonic: Some(mnemonic.phrase().to_string()),
                    ..Default::default()
                }),
            },
            false,
        ),
        true,
        &mut rec_out,
        lock_guard,
    )
    .unwrap();
    assert!(OsKeyring::take_mock_prompt_reply().is_none());

    let updated_vcfg = RepoConfig::load(&repo_dir.join("dotler.toml"))
        .unwrap()
        .vault
        .unwrap();
    let slot = VaultSlot::from_base64(&updated_vcfg.password_slot).unwrap();
    assert!(
        slot.unwrap(
            &SecretString::new("brand-new-recovered-pass-999".to_string()),
            Some(&updated_vcfg.vault_id),
        )
        .is_ok()
    );
    assert!(
        slot.unwrap(&orig_pass, Some(&updated_vcfg.vault_id))
            .is_err()
    );

    // Pre-existing OS keyring entries must remain untouched
    assert_eq!(
        OsKeyring::get().unwrap().unwrap().expose_secret(),
        "stale-keyring-default"
    );
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "stale-keyring-vault"
    );

    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    if let Some(h) = orig_home {
        unsafe {
            std::env::set_var("HOME", h);
        }
    } else {
        unsafe {
            std::env::remove_var("HOME");
        }
    }
    if let Some(u) = orig_userprofile {
        unsafe {
            std::env::set_var("USERPROFILE", u);
        }
    } else {
        unsafe {
            std::env::remove_var("USERPROFILE");
        }
    }
}
