//! Unit tests for `vault from` re-keying across distinct passphrases, nested sub-groups, and legacy archives.

use std::fs;

use crate::cli::args::{Cli, Command, VaultCommand, VaultFromCommand, VaultFromSourceArgs};
use crate::cli::vault::handle_vault;
use crate::config::local::LocalConfig;
use crate::config::repo::RepoConfig;
use crate::config::state::write_file_safe;
use crate::crypto::keyring::OsKeyring;
use crate::crypto::vault::{EncryptedFile, FullEncryptedFile, init_vault};
use crate::crypto::{ExposeSecret, SecretString};

use super::tests::{HomeEnvGuard, mock_guard};

#[test]
fn test_handle_vault_from_rekeys_existing_enc_files_with_distinct_passphrases() {
    let _mock = mock_guard();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_cfg_dir = home_dir.join(".config").join("dotler");
    let repo_src = home_dir.join("repo_src");
    let repo_dst = home_dir.join("repo_dst");
    fs::create_dir_all(&dotler_cfg_dir).unwrap();
    fs::create_dir_all(&repo_src).unwrap();
    fs::create_dir_all(repo_dst.join("sec")).unwrap();

    let pass_src = SecretString::new("src-vault-pass-999".to_string());
    let pass_dst = SecretString::new("dst-vault-pass-111".to_string());
    let (vcfg_src, vkey_src, _) = init_vault(&pass_src).unwrap();
    let (vcfg_dst, vkey_dst, _) = init_vault(&pass_dst).unwrap();

    write_file_safe(
        &repo_src.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
            vcfg_src.vault_id, vcfg_src.password_slot, vcfg_src.recovery_slot
        )
        .as_bytes(),
    )
    .unwrap();

    write_file_safe(
        &repo_dst.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e secret.env\"\n",
            vcfg_dst.vault_id, vcfg_dst.password_slot, vcfg_dst.recovery_slot
        )
        .as_bytes(),
    )
    .unwrap();
    let orig_enc = vkey_dst
        .encrypt_file(b"API_KEY=hello_world")
        .unwrap()
        .to_bytes();
    write_file_safe(&repo_dst.join("sec/secret.env.e.dotler"), &orig_enc).unwrap();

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

    // Store dst passphrase in both <vid_dst> and default slot; vault from checks keyring first,
    // sees dst passphrase does not unlock src, and falls straight through to prompt for src without ConfirmPrompt.
    OsKeyring::set(&pass_dst).unwrap();
    OsKeyring::set_for_vault(&vcfg_dst.vault_id, &pass_dst).unwrap();
    OsKeyring::push_mock_prompt_reply("src-vault-pass-999");

    let lock_res = crate::config::state::get_lock(dotler_cfg_dir.join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();

    let from_cmd = VaultFromCommand::File(VaultFromSourceArgs {
        source: "src".to_string(),
        ..Default::default()
    });
    let cli = Cli {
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
    let mut out = Vec::new();
    handle_vault(
        &VaultCommand::From { command: from_cmd },
        &cli,
        true,
        &mut out,
        lock_guard,
    )
    .unwrap();

    let resp: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(resp["command"], "vault from");
    assert_eq!(resp["data"]["vault_id"], vcfg_src.vault_id);
    assert_eq!(resp["data"]["rekeyed_files"], 1);

    // Verify .e.dotler file is now encrypted with vkey_src and decrypts back to original plaintext
    let rekeyed_bytes = fs::read(repo_dst.join("sec/secret.env.e.dotler")).unwrap();
    let rekeyed_enc = EncryptedFile::from_bytes(&rekeyed_bytes).unwrap();
    assert_eq!(rekeyed_enc.vault_id, vkey_src.vault_id_bytes());
    let plain = vkey_src.decrypt_file(&rekeyed_enc).unwrap();
    assert_eq!(plain.expose_secret(), b"API_KEY=hello_world");

    let updated_dst_cfg = RepoConfig::load(&repo_dst.join("dotler.toml")).unwrap();
    assert_eq!(updated_dst_cfg.vault.unwrap().vault_id, vcfg_src.vault_id);
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_src.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "src-vault-pass-999"
    );
}

#[test]
fn test_handle_vault_from_rekeys_nested_subgroups_once_and_migrates_legacy_enc() {
    let _mock = mock_guard();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_cfg_dir = home_dir.join(".config").join("dotler");
    let repo_src = home_dir.join("repo_src");
    let repo_dst = home_dir.join("repo_dst");
    fs::create_dir_all(&dotler_cfg_dir).unwrap();
    fs::create_dir_all(&repo_src).unwrap();
    fs::create_dir_all(repo_dst.join("app").join("sub")).unwrap();

    let pass_src = SecretString::new("src-nested-999".to_string());
    let pass_dst = SecretString::new("dst-nested-111".to_string());
    let (vcfg_src, vkey_src, _) = init_vault(&pass_src).unwrap();
    let (vcfg_dst, vkey_dst, _) = init_vault(&pass_dst).unwrap();

    fs::write(
        repo_src.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
            vcfg_src.vault_id, vcfg_src.password_slot, vcfg_src.recovery_slot
        ),
    )
    .unwrap();
    fs::write(
        repo_dst.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n\
             [app]\npath = \"~/app\"\nfiles = \"+e legacy.env\"\n\n\
             [app.sub]\nfiles = \"+ee nested.key\"\n",
            vcfg_dst.vault_id, vcfg_dst.password_slot, vcfg_dst.recovery_slot
        ),
    )
    .unwrap();

    // Seed a legacy `.dotler.enc` file in parent group and an `.ee.dotler` file in nested sub-group.
    let legacy_enc = vkey_dst.encrypt_file(b"PARENT=legacy").unwrap();
    fs::write(
        repo_dst.join("app/legacy.env.dotler.enc"),
        legacy_enc.to_bytes(),
    )
    .unwrap();
    let (old_fenc_name, old_fenc) = vkey_dst
        .encrypt_full_file("nested.key", b"CHILD=secret")
        .unwrap();
    fs::write(
        repo_dst.join("app/sub").join(&old_fenc_name),
        old_fenc.to_bytes(),
    )
    .unwrap();

    fs::write(
        dotler_cfg_dir.join("config.toml"),
        "default_repo = \"dst\"\n[repos]\ndst = \"~/repo_dst\"\nsrc = \"~/repo_src\"\n",
    )
    .unwrap();

    let _home = HomeEnvGuard::set(&home_dir);

    // Seed a stale `<vault_id>` keyring slot to verify self-healing on `vault from`.
    OsKeyring::set_for_vault(
        &vcfg_src.vault_id,
        &SecretString::new("stale-wrong-pass".to_string()),
    )
    .unwrap();
    OsKeyring::push_mock_prompt_reply("src-nested-999");
    OsKeyring::push_mock_prompt_reply("dst-nested-111");

    let from_cmd = VaultFromCommand::File(VaultFromSourceArgs {
        source: "src".to_string(),
        password_stdin: false,
        hint: None,
    });
    let cli = Cli {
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
    let lock_res = crate::config::state::get_lock(dotler_cfg_dir.join("dotler.lock"));
    let lock_guard = lock_res.get().unwrap();
    let mut out = Vec::new();
    handle_vault(
        &VaultCommand::From { command: from_cmd },
        &cli,
        true,
        &mut out,
        lock_guard,
    )
    .unwrap();

    let resp: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(resp["data"]["vault_id"], vcfg_src.vault_id);
    assert_eq!(
        resp["data"]["rekeyed_files"], 2,
        "parent legacy .dotler.enc + nested child .ee.dotler must be re-keyed once each"
    );

    // Verify legacy `.dotler.enc` migrated to `.e.dotler` and removed.
    assert!(!repo_dst.join("app/legacy.env.dotler.enc").exists());
    let migrated =
        EncryptedFile::from_bytes(&fs::read(repo_dst.join("app/legacy.env.e.dotler")).unwrap())
            .unwrap();
    assert_eq!(
        vkey_src.decrypt_file(&migrated).unwrap().expose_secret(),
        b"PARENT=legacy"
    );

    // Verify nested sub-group `.ee.dotler` re-keyed once under the new vault token.
    assert!(!repo_dst.join("app/sub").join(&old_fenc_name).exists());
    let (expected_new_fenc_name, _) = vkey_src
        .encrypt_full_file("nested.key", b"CHILD=secret")
        .unwrap();
    let rekeyed_fenc = FullEncryptedFile::from_bytes(
        &fs::read(repo_dst.join("app/sub").join(&expected_new_fenc_name)).unwrap(),
    )
    .unwrap();
    let (rel_path, child_plain) = vkey_src
        .decrypt_full_file(&expected_new_fenc_name, &rekeyed_fenc)
        .unwrap();
    assert_eq!(rel_path, "nested.key");
    assert_eq!(child_plain.expose_secret(), b"CHILD=secret");

    // Verify stale `<vault_id>` keyring slot was healed.
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_src.vault_id)
            .unwrap()
            .expect("healed keyring secret")
            .expose_secret(),
        "src-nested-999"
    );
}
