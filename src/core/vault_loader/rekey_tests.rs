//! Unit tests for vault master key rotation, in-memory re-keying, and atomic rollback.

use std::fs;
use std::path::Path;

use crate::config::local::LocalConfig;
use crate::config::repo::{RepoConfig, VaultConfig};
use crate::config::state::write_file_safe;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{EncryptedFile, FullEncryptedFile, VaultSlot, init_vault};
use crate::crypto::{ExposeSecret, SecretString};

use super::rekey::{commit_rekey_and_manifests_with_writer, plan_repo_rekey_writes};
use super::rotate_vault_key;

fn write_vault_manifest(dir: &Path, vcfg: &VaultConfig, group_name: Option<&str>) {
    let mut content = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    if let Some(group) = group_name {
        content.push_str(&format!(
            "\n[{group}]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e *\"\n"
        ));
    }
    write_file_safe(&dir.join("dotler.toml"), content.as_bytes()).unwrap();
}

#[test]
fn test_rotate_vault_key_rekeys_enc_and_fenc_across_shared_repos_and_updates_keyring() {
    let _guard = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    let repo_other = tmp.path().join("repo_other");
    for dir in [&repo_a, &repo_b, &repo_other] {
        fs::create_dir_all(dir.join("sec")).unwrap();
    }

    let old_pass = SecretString::new("old-master-pass-111".to_string());
    let other_pass = SecretString::new("other-vault-pass-222".to_string());
    let (vcfg_shared, vkey_shared, old_mnemonic) = init_vault(&old_pass).unwrap();
    let (vcfg_other, _, _) = init_vault(&other_pass).unwrap();

    let enc_a = vkey_shared.encrypt_file(b"content-secret-a").unwrap();
    let (old_fenc_name, fenc_b) = vkey_shared
        .encrypt_full_file("nested/client.pem", b"full-secret-b")
        .unwrap();
    write_file_safe(&repo_a.join("sec/token.e.dotler"), &enc_a.to_bytes()).unwrap();
    write_file_safe(&repo_b.join("sec").join(&old_fenc_name), &fenc_b.to_bytes()).unwrap();

    write_vault_manifest(&repo_a, &vcfg_shared, Some("sec"));
    write_vault_manifest(&repo_b, &vcfg_shared, Some("sec"));
    write_vault_manifest(&repo_other, &vcfg_other, Some("sec"));

    let mut local_cfg = LocalConfig {
        default_repo: Some("a".to_string()),
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("a".to_string(), repo_a.to_string_lossy().to_string());
    local_cfg
        .repos
        .insert("b".to_string(), repo_b.to_string_lossy().to_string());
    local_cfg.repos.insert(
        "other".to_string(),
        repo_other.to_string_lossy().to_string(),
    );

    OsKeyring::set(&old_pass).unwrap();
    OsKeyring::set_for_vault(&vcfg_shared.vault_id, &old_pass).unwrap();
    OsKeyring::set_for_vault(&vcfg_other.vault_id, &other_pass).unwrap();

    OsKeyring::push_mock_prompt_reply("brand-new-master-pass-999");
    let report = rotate_vault_key(&local_cfg, None, false, Some("new-hint"), true).unwrap();
    assert_eq!(report.status, "key_rotated");
    assert_eq!(report.old_vault_id, vcfg_shared.vault_id);
    assert_ne!(report.vault_id, vcfg_shared.vault_id);
    assert_eq!(report.rotated_repos, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(report.skipped_repos, vec!["other".to_string()]);
    assert_eq!(report.rekeyed_files, 2);
    assert!(report.keyring_updated);
    assert_eq!(report.hint.as_deref(), Some("new-hint"));
    assert_ne!(report.new_mnemonic, old_mnemonic.phrase());

    // Keyring has new_vault_id, removed unused old_vault_id, preserved other_vault_id, updated default
    assert!(
        OsKeyring::get_for_vault(&vcfg_shared.vault_id)
            .unwrap()
            .is_none()
    );
    assert_eq!(
        OsKeyring::get_for_vault(&report.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "brand-new-master-pass-999"
    );
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_other.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "other-vault-pass-222"
    );
    assert_eq!(
        OsKeyring::get().unwrap().unwrap().expose_secret(),
        "brand-new-master-pass-999"
    );

    // Unlock new key and verify re-keyed .e.dotler and .ee.dotler
    let new_pass_sec = SecretString::new("brand-new-master-pass-999".to_string());
    let loaded_a = RepoConfig::load(&repo_a.join("dotler.toml"))
        .unwrap()
        .vault
        .unwrap();
    let loaded_b = RepoConfig::load(&repo_b.join("dotler.toml"))
        .unwrap()
        .vault
        .unwrap();
    assert_eq!(loaded_a.vault_id, report.vault_id);
    assert_eq!(loaded_b.vault_id, report.vault_id);
    assert_eq!(loaded_a.vault_hint.as_deref(), Some("new-hint"));

    let new_key = VaultSlot::from_base64(&loaded_a.password_slot)
        .unwrap()
        .unwrap(&new_pass_sec, Some(&report.vault_id))
        .unwrap();
    let rekeyed_enc =
        EncryptedFile::from_bytes(&fs::read(repo_a.join("sec/token.e.dotler")).unwrap()).unwrap();
    assert_eq!(rekeyed_enc.vault_id, new_key.vault_id_bytes());
    assert_eq!(
        new_key
            .decrypt_file(&rekeyed_enc)
            .unwrap()
            .expose_secret()
            .as_slice(),
        b"content-secret-a"
    );

    // Old .ee.dotler filename must be removed and replaced with new derived filename
    assert!(!repo_b.join("sec").join(&old_fenc_name).exists());
    let new_fenc_name = new_key.derive_full_enc_filename("nested/client.pem");
    assert_ne!(new_fenc_name, old_fenc_name);
    let rekeyed_fenc =
        FullEncryptedFile::from_bytes(&fs::read(repo_b.join("sec").join(&new_fenc_name)).unwrap())
            .unwrap();
    let (dec_rel, dec_plain) = new_key
        .decrypt_full_file(&new_fenc_name, &rekeyed_fenc)
        .unwrap();
    assert_eq!(dec_rel, "nested/client.pem");
    assert_eq!(dec_plain.expose_secret().as_slice(), b"full-secret-b");
}

#[test]
fn test_rotate_vault_key_fail_fast_on_tampered_file_leaves_disk_untouched() {
    let _guard = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    fs::create_dir_all(repo.join("sec")).unwrap();

    let old_pass = SecretString::new("old-pass-tamper-test".to_string());
    let (vcfg, vkey, _) = init_vault(&old_pass).unwrap();

    let mut enc_bytes = vkey.encrypt_file(b"intact").unwrap().to_bytes();
    let last = enc_bytes.len() - 1;
    enc_bytes[last] ^= 0xFF; // Tamper MAC tag
    write_file_safe(&repo.join("sec/corrupt.e.dotler"), &enc_bytes).unwrap();

    let manifest_content = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e *\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    write_file_safe(&repo.join("dotler.toml"), manifest_content.as_bytes()).unwrap();

    let mut local_cfg = LocalConfig {
        default_repo: Some("main".to_string()),
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("main".to_string(), repo.to_string_lossy().to_string());

    OsKeyring::set_for_vault(&vcfg.vault_id, &old_pass).unwrap();
    OsKeyring::push_mock_prompt_reply("new-pass-should-not-apply");

    let res = rotate_vault_key(&local_cfg, None, false, None, true);
    assert!(res.is_err());

    // Manifest and keyring must remain completely untouched
    assert_eq!(
        fs::read_to_string(repo.join("dotler.toml")).unwrap(),
        manifest_content
    );
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "old-pass-tamper-test"
    );
}

#[test]
fn test_commit_rekey_and_manifests_rolls_back_on_manifest_write_failure() {
    use crate::config::StateError;

    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    fs::create_dir_all(repo_a.join("sec")).unwrap();
    fs::create_dir_all(repo_b.join("sec")).unwrap();

    let old_pass = SecretString::new("rollback-old-pass-111".to_string());
    let new_pass = SecretString::new("rollback-new-pass-222".to_string());
    let (old_vcfg, old_vkey, _) = init_vault(&old_pass).unwrap();
    let (new_vcfg, new_vkey, _) = init_vault(&new_pass).unwrap();

    let enc_orig_bytes = old_vkey.encrypt_file(b"payload-enc-a").unwrap().to_bytes();
    let (old_fenc_name, old_fenc) = old_vkey
        .encrypt_full_file("nested/client.key", b"payload-fenc-b")
        .unwrap();
    let fenc_orig_bytes = old_fenc.to_bytes();

    let enc_path = repo_a.join("sec/token.e.dotler");
    let old_fenc_path = repo_b.join("sec").join(&old_fenc_name);
    let new_fenc_name = new_vkey.derive_full_enc_filename("nested/client.key");
    let new_fenc_path = repo_b.join("sec").join(&new_fenc_name);

    write_file_safe(&enc_path, &enc_orig_bytes).unwrap();
    write_file_safe(&old_fenc_path, &fenc_orig_bytes).unwrap();
    write_vault_manifest(&repo_a, &old_vcfg, Some("sec"));
    write_vault_manifest(&repo_b, &old_vcfg, Some("sec"));

    let manifest_a = repo_a.join("dotler.toml");
    let manifest_b = repo_b.join("dotler.toml");
    let manifest_a_orig = fs::read_to_string(&manifest_a).unwrap();
    let manifest_b_orig = fs::read_to_string(&manifest_b).unwrap();

    let cfg_a = RepoConfig::load(&manifest_a).unwrap();
    let cfg_b = RepoConfig::load(&manifest_b).unwrap();

    let mut writes = plan_repo_rekey_writes(&repo_a, &cfg_a, &old_vkey, &new_vkey).unwrap();
    writes.extend(plan_repo_rekey_writes(&repo_b, &cfg_b, &old_vkey, &new_vkey).unwrap());
    assert_eq!(writes.len(), 2);

    let updated_a =
        crate::config::repo::update_vault_manifest_section(&manifest_a_orig, &old_vcfg, &new_vcfg);
    let updated_b =
        crate::config::repo::update_vault_manifest_section(&manifest_b_orig, &old_vcfg, &new_vcfg);
    let manifests = vec![
        ("a".to_string(), manifest_a.clone(), updated_a),
        ("b".to_string(), manifest_b.clone(), updated_b),
    ];

    // Inject failure on repo_b manifest AFTER new .ee.dotler, overwritten .e.dotler,
    // and repo_a manifest have already been written to disk.
    let fail_target = manifest_b.clone();
    let err = commit_rekey_and_manifests_with_writer(writes, manifests, |path, bytes| {
        if path == fail_target {
            Err(StateError::Io(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "simulated manifest write failure",
            )))
        } else {
            write_file_safe(path, bytes)
        }
    })
    .expect_err("simulated manifest failure must abort commit");
    assert!(matches!(err, crate::engine::EngineError::State(_)));

    // Both manifests, .e.dotler, and original .ee.dotler must be fully rolled back,
    // and the newly created .ee.dotler must be deleted.
    assert_eq!(fs::read_to_string(&manifest_a).unwrap(), manifest_a_orig);
    assert_eq!(fs::read_to_string(&manifest_b).unwrap(), manifest_b_orig);
    assert_eq!(fs::read(&enc_path).unwrap(), enc_orig_bytes);
    assert_eq!(fs::read(&old_fenc_path).unwrap(), fenc_orig_bytes);
    assert!(
        !new_fenc_path.exists(),
        "newly created .ee.dotler must be removed on rollback"
    );

    // Original key still decrypts both files cleanly
    let dec_a = old_vkey
        .decrypt_file(&EncryptedFile::from_bytes(&fs::read(&enc_path).unwrap()).unwrap())
        .unwrap();
    assert_eq!(dec_a.expose_secret().as_slice(), b"payload-enc-a");
    let (dec_rel, dec_b) = old_vkey
        .decrypt_full_file(
            &old_fenc_name,
            &FullEncryptedFile::from_bytes(&fs::read(&old_fenc_path).unwrap()).unwrap(),
        )
        .unwrap();
    assert_eq!(dec_rel, "nested/client.key");
    assert_eq!(dec_b.expose_secret().as_slice(), b"payload-fenc-b");
}

#[cfg(unix)]
#[test]
fn test_plan_repo_rekey_writes_propagates_unreadable_dir_error() {
    use std::os::unix::fs::PermissionsExt;

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let locked_sub = repo.join("sec/unreadable");
    fs::create_dir_all(&locked_sub).unwrap();

    let old_pass = SecretString::new("walk-old-pass-111".to_string());
    let new_pass = SecretString::new("walk-new-pass-222".to_string());
    let (old_vcfg, old_vkey, _) = init_vault(&old_pass).unwrap();
    let (_, new_vkey, _) = init_vault(&new_pass).unwrap();

    write_file_safe(
        &locked_sub.join("secret.e.dotler"),
        &old_vkey.encrypt_file(b"hidden").unwrap().to_bytes(),
    )
    .unwrap();
    write_vault_manifest(&repo, &old_vcfg, Some("sec"));
    let cfg = RepoConfig::load(&repo.join("dotler.toml")).unwrap();

    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o000)).unwrap();
    // Skip assertion when running as root (CAP_DAC_OVERRIDE bypasses 0o000)
    let can_still_read = fs::read_dir(&locked_sub).is_ok();
    let res = plan_repo_rekey_writes(&repo, &cfg, &old_vkey, &new_vkey);
    fs::set_permissions(&locked_sub, fs::Permissions::from_mode(0o700)).unwrap();

    if !can_still_read {
        assert!(
            res.is_err(),
            "plan_repo_rekey_writes must propagate WalkDir permission errors instead of skipping"
        );
    }
}
