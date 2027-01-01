//! Unit tests for `vault from` keyring verification and `use_keyring = false` behavior.

use std::ffi::OsString;
use std::fs;
use std::path::Path;

use super::*;
use crate::cli::args::{Command, VaultCommand, VaultFromSourceArgs};
use crate::cli::vault::handle_vault;
use crate::config::state::write_file_safe;
use crate::crypto::ExposeSecret;
use crate::crypto::keyring::MockKeyringGuard;
use crate::crypto::vault::{EncryptedFile, init_vault};

pub(super) fn mock_guard<'a>() -> MockKeyringGuard<'a> {
    let g = MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    g
}

pub(super) struct HomeEnvGuard {
    orig_home: Option<OsString>,
    orig_userprofile: Option<OsString>,
}

impl HomeEnvGuard {
    pub(super) fn set(home_dir: &Path) -> Self {
        let orig_home = std::env::var_os("HOME");
        let orig_userprofile = std::env::var_os("USERPROFILE");
        unsafe {
            std::env::set_var("HOME", home_dir);
            std::env::set_var("USERPROFILE", home_dir);
        }
        Self {
            orig_home,
            orig_userprofile,
        }
    }
}

impl Drop for HomeEnvGuard {
    fn drop(&mut self) {
        if let Some(ref h) = self.orig_home {
            unsafe {
                std::env::set_var("HOME", h);
            }
        } else {
            unsafe {
                std::env::remove_var("HOME");
            }
        }
        if let Some(ref u) = self.orig_userprofile {
            unsafe {
                std::env::set_var("USERPROFILE", u);
            }
        } else {
            unsafe {
                std::env::remove_var("USERPROFILE");
            }
        }
    }
}

#[test]
fn test_vault_from_auto_verifies_os_keyring_without_confirm_prompt() {
    let _mock = mock_guard();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_cfg_dir = home_dir.join(".config").join("dotler");
    let repo_src = home_dir.join("repo_src");
    let repo_dst = home_dir.join("repo_dst");
    fs::create_dir_all(&dotler_cfg_dir).unwrap();
    fs::create_dir_all(&repo_src).unwrap();
    fs::create_dir_all(&repo_dst).unwrap();

    let pass_src = SecretString::new("src-keyring-auto-777".to_string());
    let (vcfg_src, _, _) = init_vault(&pass_src).unwrap();

    write_file_safe(
        &repo_src.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
            vcfg_src.vault_id, vcfg_src.password_slot, vcfg_src.recovery_slot
        )
        .as_bytes(),
    )
    .unwrap();
    write_file_safe(&repo_dst.join("dotler.toml"), b"").unwrap();

    let mut local_cfg = LocalConfig {
        default_repo: Some("dst".to_string()),
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("src".to_string(), "~/repo_src".to_string());
    local_cfg
        .repos
        .insert("dst".to_string(), "~/repo_dst".to_string());

    let _home = HomeEnvGuard::set(&home_dir);
    local_cfg
        .save_atomic(&dotler_cfg_dir.join("config.toml"))
        .unwrap();

    let lock_res = crate::config::state::get_lock(dotler_cfg_dir.join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();

    let from_cmd = VaultFromCommand::File(VaultFromSourceArgs {
        source: "src".to_string(),
        ..Default::default()
    });
    let cli_interactive = Cli {
        json: false,
        device: None,
        repo: Some("dst".to_string()),
        dry_run: false,
        command: Command::Vault {
            command: VaultCommand::From {
                command: from_cmd.clone(),
            },
        },
    };

    // 1. Matching <vault_id> slot unlocks immediately in interactive mode with zero prompts
    OsKeyring::set_for_vault(&vcfg_src.vault_id, &pass_src).unwrap();
    let mut out1 = Vec::new();
    handle_vault(
        &VaultCommand::From {
            command: from_cmd.clone(),
        },
        &cli_interactive,
        true,
        &mut out1,
        lock_guard,
    )
    .unwrap();
    assert!(String::from_utf8_lossy(&out1).contains(&vcfg_src.vault_id));

    // 2. When <vault_id> is NOT registered in OS keyring (even if `default` has a passphrase),
    //    `vault from` prompts at the boundary and registers <vault_id> into OS keyring.
    OsKeyring::clear_mock();
    write_file_safe(&repo_dst.join("dotler.toml"), b"").unwrap();
    OsKeyring::set(&pass_src).unwrap();
    OsKeyring::push_mock_prompt_reply("src-keyring-auto-777");
    let mut out2 = Vec::new();
    handle_vault(
        &VaultCommand::From {
            command: from_cmd.clone(),
        },
        &cli_interactive,
        true,
        &mut out2,
        lock_guard,
    )
    .unwrap();
    assert!(OsKeyring::take_mock_prompt_reply().is_none());
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_src.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "src-keyring-auto-777"
    );

    // 3. Mismatched keyring entries fall through cleanly to passphrase prompt (zero ConfirmPrompt)
    OsKeyring::clear_mock();
    write_file_safe(&repo_dst.join("dotler.toml"), b"").unwrap();
    OsKeyring::set(&SecretString::new("other-vault-pass-000".to_string())).unwrap();
    OsKeyring::set_for_vault(
        &vcfg_src.vault_id,
        &SecretString::new("stale-wrong-pass-000".to_string()),
    )
    .unwrap();
    OsKeyring::push_mock_prompt_reply("src-keyring-auto-777");
    let mut out3 = Vec::new();
    handle_vault(
        &VaultCommand::From { command: from_cmd },
        &cli_interactive,
        true,
        &mut out3,
        lock_guard,
    )
    .unwrap();
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_src.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "src-keyring-auto-777"
    );
}

#[test]
fn test_handle_vault_from_with_use_keyring_false_rekeys_without_touching_keyring() {
    let _mock = mock_guard();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_cfg_dir = home_dir.join(".config").join("dotler");
    let repo_src = home_dir.join("repo_src");
    let repo_dst = home_dir.join("repo_dst");
    fs::create_dir_all(&dotler_cfg_dir).unwrap();
    fs::create_dir_all(&repo_src).unwrap();
    fs::create_dir_all(repo_dst.join("sec")).unwrap();

    let pass_src = SecretString::new("src-disabled-kr-999".to_string());
    let pass_dst = SecretString::new("dst-disabled-kr-111".to_string());
    let (vcfg_src, vkey_src, _) = init_vault(&pass_src).unwrap();
    let (vcfg_dst, vkey_dst, _) = init_vault(&pass_dst).unwrap();

    write_file_safe(
        &repo_src.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\nvault_hint = \"src-hint\"\n",
            vcfg_src.vault_id, vcfg_src.password_slot, vcfg_src.recovery_slot
        )
        .as_bytes(),
    )
    .unwrap();
    write_file_safe(
        &repo_dst.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\nvault_hint = \"dst-hint\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e secret.env\"\n",
            vcfg_dst.vault_id, vcfg_dst.password_slot, vcfg_dst.recovery_slot
        )
        .as_bytes(),
    )
    .unwrap();
    let orig_enc = vkey_dst
        .encrypt_file(b"TOKEN=disabled_kr")
        .unwrap()
        .to_bytes();
    write_file_safe(&repo_dst.join("sec/secret.env.e.dotler"), &orig_enc).unwrap();

    let mut local_cfg = LocalConfig {
        default_repo: Some("dst".to_string()),
        use_keyring: false,
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("src".to_string(), "~/repo_src".to_string());
    local_cfg
        .repos
        .insert("dst".to_string(), "~/repo_dst".to_string());

    let _home = HomeEnvGuard::set(&home_dir);
    local_cfg
        .save_atomic(&dotler_cfg_dir.join("config.toml"))
        .unwrap();

    // Populate OS keyring with BOTH secrets; use_keyring=false must ignore them completely
    OsKeyring::set_for_vault(&vcfg_src.vault_id, &pass_src).unwrap();
    OsKeyring::set_for_vault(&vcfg_dst.vault_id, &pass_dst).unwrap();

    let lock_res = crate::config::state::get_lock(dotler_cfg_dir.join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();
    let from_cmd = VaultFromCommand::File(VaultFromSourceArgs {
        source: "src".to_string(),
        ..Default::default()
    });
    let cli_non_interactive = Cli {
        json: true,
        device: None,
        repo: Some("dst".to_string()),
        dry_run: false,
        command: Command::Vault {
            command: VaultCommand::From {
                command: from_cmd.clone(),
            },
        },
    };

    // 1. Non-interactive without env/stdin must fail with use_keyring=false hint (NOT `dotler vault init`)
    let err = handle_vault(
        &VaultCommand::From {
            command: from_cmd.clone(),
        },
        &cli_non_interactive,
        false,
        &mut Vec::new(),
        lock_guard,
    )
    .unwrap_err();
    assert_eq!(err.exit_code(), 4);
    assert!(err.hint().contains("use_keyring = false"));
    assert!(!err.hint().contains("dotler vault init"));

    // 2. Interactive prompts twice (imported vault first, then current vault for re-keying)
    OsKeyring::clear_mock();
    OsKeyring::push_mock_prompt_reply("src-disabled-kr-999");
    OsKeyring::push_mock_prompt_reply("dst-disabled-kr-111");
    let mut out = Vec::new();
    handle_vault(
        &VaultCommand::From { command: from_cmd },
        &cli_non_interactive,
        true,
        &mut out,
        lock_guard,
    )
    .unwrap();
    let resp: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(resp["data"]["vault_id"], vcfg_src.vault_id);
    assert_eq!(resp["data"]["rekeyed_files"], 1);
    assert!(OsKeyring::get().unwrap().is_none());
    assert!(
        OsKeyring::get_for_vault(&vcfg_src.vault_id)
            .unwrap()
            .is_none()
    );

    let rekeyed =
        EncryptedFile::from_bytes(&fs::read(repo_dst.join("sec/secret.env.e.dotler")).unwrap())
            .unwrap();
    assert_eq!(
        vkey_src.decrypt_file(&rekeyed).unwrap().expose_secret(),
        b"TOKEN=disabled_kr"
    );
}
