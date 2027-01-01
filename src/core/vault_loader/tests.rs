//! Core unit tests for vault loader plain-only bypass and keyring-disabled rotation behavior.

use std::fs;

use crate::config::local::LocalConfig;
use crate::config::repo::RepoConfig;
use crate::config::state::write_file_safe;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::init_vault;
use crate::crypto::{ExposeSecret, SecretString};

use super::{
    has_encrypted_rules, rotate_vault_key, rotate_vault_passphrases, rotate_vault_recovery,
    unlock_vault_if_needed,
};

#[test]
fn plain_only_repo_skips_vault_unlock() {
    let repo_cfg = RepoConfig::default();
    assert!(!has_encrypted_rules(&repo_cfg));
    let res = unlock_vault_if_needed(&repo_cfg, false, false, false).unwrap();
    assert!(res.is_none());
}

#[test]
fn test_rotate_commands_respect_use_keyring_false_and_fail_fast_on_wrong_old_pass() {
    let _guard = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("sec")).unwrap();

    let pass_v1 = SecretString::new("kr-off-pass-111".to_string());
    let (vcfg, vkey, _) = init_vault(&pass_v1).unwrap();
    write_file_safe(
        &repo.join("sec/item.e.dotler"),
        &vkey.encrypt_file(b"secret-body").unwrap().to_bytes(),
    )
    .unwrap();
    write_file_safe(
        &repo.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e *\"\n",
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
        .insert("main".to_string(), repo.to_string_lossy().to_string());

    // Populate OS keyring with pass_v1; use_keyring=false must ignore and never modify it
    OsKeyring::set(&pass_v1).unwrap();
    OsKeyring::set_for_vault(&vcfg.vault_id, &pass_v1).unwrap();

    // Non-interactive unlock_vault_if_needed gives use_keyring=false hint (not `dotler vault init`)
    let repo_cfg = RepoConfig::load(&repo.join("dotler.toml")).unwrap();
    let locked_err = unlock_vault_if_needed(&repo_cfg, false, false, true).unwrap_err();
    assert!(locked_err.hint().contains("use_keyring = false"));
    assert!(!locked_err.hint().contains("dotler vault init"));

    // Interactive wrong old passphrase fails immediately before prompting for new passphrase
    OsKeyring::push_mock_prompt_reply("wrong-pass");
    OsKeyring::push_mock_prompt_reply("should-not-be-consumed");
    assert!(rotate_vault_passphrases(&local_cfg, Some("main"), false, None, true).is_err());
    assert_eq!(
        OsKeyring::take_mock_prompt_reply().as_deref(),
        Some("should-not-be-consumed")
    );

    // 1. rotate password interactively with use_keyring=false -> keyring_updated=false
    OsKeyring::push_mock_prompt_reply("kr-off-pass-111");
    OsKeyring::push_mock_prompt_reply("kr-off-pass-222");
    let pw_report = rotate_vault_passphrases(&local_cfg, Some("main"), false, None, true).unwrap();
    assert!(!pw_report.keyring_updated);
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "kr-off-pass-111"
    );

    // 2. rotate recovery interactively with use_keyring=false
    OsKeyring::push_mock_prompt_reply("kr-off-pass-222");
    let rec_report = rotate_vault_recovery(&local_cfg, Some("main"), false, true).unwrap();
    assert_eq!(rec_report.status, "recovery_rotated");

    // 3. rotate key interactively with use_keyring=false -> keyring_updated=false & old slot untouched
    OsKeyring::push_mock_prompt_reply("kr-off-pass-222");
    OsKeyring::push_mock_prompt_reply("kr-off-pass-333");
    let key_report = rotate_vault_key(&local_cfg, Some("main"), false, None, true).unwrap();
    assert!(!key_report.keyring_updated);
    assert_eq!(key_report.rekeyed_files, 1);
    assert!(
        OsKeyring::get_for_vault(&key_report.vault_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "kr-off-pass-111"
    );
}

#[test]
fn test_try_walk_group_files_skips_tmp_and_prunes_nested_subgroups() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path();
    fs::create_dir_all(repo_dir.join("app/sub/leaf")).unwrap();
    fs::write(repo_dir.join("app/root.e.dotler"), b"root").unwrap();
    fs::write(
        repo_dir.join(format!(
            "app/{}12345.e.dotler",
            crate::config::state::TMP_FILE_PREFIX
        )),
        b"tmp",
    )
    .unwrap();
    fs::write(repo_dir.join("app/sub/leaf/child.e.dotler"), b"child").unwrap();

    fs::write(
        repo_dir.join("dotler.toml"),
        "[app]\nos-nux = \"~/.config/app\"\nfiles = \"+e *\"\n\n[app.sub.leaf]\nfiles = \"+e *\"\n",
    )
    .unwrap();
    let repo_cfg = RepoConfig::load_without_vault_check(&repo_dir.join("dotler.toml")).unwrap();

    let root_files = super::try_walk_group_files(repo_dir, &repo_cfg, "app").unwrap();
    assert_eq!(root_files, vec![repo_dir.join("app/root.e.dotler")]);

    let child_files = super::try_walk_group_files(repo_dir, &repo_cfg, "app.sub.leaf").unwrap();
    assert_eq!(
        child_files,
        vec![repo_dir.join("app/sub/leaf/child.e.dotler")]
    );
}
