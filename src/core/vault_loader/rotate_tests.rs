//! Unit tests for vault passphrase, recovery slot, and master key rotation.

use std::fs;
use std::path::Path;

use crate::config::local::LocalConfig;
use crate::config::repo::{RepoConfig, VaultConfig};
use crate::config::state::write_file_safe;
use crate::crypto::keyring::{OsKeyring, PASSPHRASE_ENV_VAR};
use crate::crypto::vault::{EncryptedFile, FullEncryptedFile, VaultSlot, init_vault};
use crate::crypto::{ExposeSecret, SecretString};

use super::{rotate_vault_key, rotate_vault_passphrases, rotate_vault_recovery};

fn write_vault_manifest(dir: &Path, vcfg: &VaultConfig, group_name: Option<&str>) {
    let mut content = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    if let Some(group) = group_name {
        content.push_str(&format!(
            "\n[{group}]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"* enc\"\n"
        ));
    }
    write_file_safe(&dir.join("dotler.toml"), content.as_bytes()).unwrap();
}

#[test]
fn test_rotate_vault_passphrases_updates_all_matching_repos_and_keyring() {
    let _guard = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let tmp = tempfile::tempdir().unwrap();
    let (repo_a, repo_b, repo_other, repo_plain, repo_missing) = (
        tmp.path().join("repo_a"),
        tmp.path().join("repo_b"),
        tmp.path().join("repo_other"),
        tmp.path().join("repo_plain"),
        tmp.path().join("repo_missing"),
    );
    for dir in [&repo_a, &repo_b, &repo_other, &repo_plain] {
        fs::create_dir_all(dir.join("shell")).unwrap();
    }

    let old_pass = SecretString::new("shared-old-pass-111".to_string());
    let other_pass = SecretString::new("third-party-pass-222".to_string());
    let (vcfg_a, vkey_a, _) = init_vault(&old_pass).unwrap();
    let (vcfg_b, vkey_b, _) = init_vault(&old_pass).unwrap();
    let (vcfg_other, _, _) = init_vault(&other_pass).unwrap();

    let enc_a = vkey_a.encrypt_file(b"secret-a-payload").unwrap().to_bytes();
    let enc_b = vkey_b.encrypt_file(b"secret-b-payload").unwrap().to_bytes();
    write_file_safe(&repo_a.join("shell/token.dotler.enc"), &enc_a).unwrap();
    write_file_safe(&repo_b.join("shell/token.dotler.enc"), &enc_b).unwrap();

    write_vault_manifest(&repo_a, &vcfg_a, Some("shell"));
    write_vault_manifest(&repo_b, &vcfg_b, Some("shell"));
    write_vault_manifest(&repo_other, &vcfg_other, Some("shell"));
    write_file_safe(
        &repo_plain.join("dotler.toml"),
        b"[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"*\"\n",
    )
    .unwrap();

    let mut local_cfg = LocalConfig::default();
    for (name, dir) in [
        ("repo_a", &repo_a),
        ("repo_b", &repo_b),
        ("repo_other", &repo_other),
        ("repo_plain", &repo_plain),
        ("repo_missing", &repo_missing),
    ] {
        local_cfg
            .repos
            .insert(name.to_string(), dir.to_string_lossy().to_string());
    }

    OsKeyring::push_mock_prompt_reply("wrong-old-pass-000");
    assert!(rotate_vault_passphrases(&local_cfg, None, false, None, true).is_err());
    assert!(OsKeyring::get().unwrap().is_none());

    OsKeyring::set(&old_pass).unwrap();
    OsKeyring::push_mock_prompt_reply("shared-new-pass-999");
    let report =
        rotate_vault_passphrases(&local_cfg, None, false, Some("updated-hint"), true).unwrap();
    assert_eq!(report.status, "password_rotated");
    assert_eq!(
        report.rotated_repos,
        vec!["repo_a".to_string(), "repo_b".to_string()]
    );
    assert_eq!(
        report.skipped_repos,
        vec!["repo_missing", "repo_other", "repo_plain"]
    );
    assert!(report.keyring_updated);

    let keyring_secret = OsKeyring::get().unwrap().unwrap();
    assert_eq!(keyring_secret.expose_secret(), "shared-new-pass-999");
    for (repo_dir, orig_enc, expected) in [
        (&repo_a, &enc_a, b"secret-a-payload".as_slice()),
        (&repo_b, &enc_b, b"secret-b-payload".as_slice()),
    ] {
        let disk_enc = fs::read(repo_dir.join("shell/token.dotler.enc")).unwrap();
        assert_eq!(&disk_enc, orig_enc);
        let vcfg = RepoConfig::load(&repo_dir.join("dotler.toml"))
            .unwrap()
            .vault
            .unwrap();
        assert_eq!(vcfg.vault_hint.as_deref(), Some("updated-hint"));
        let slot = VaultSlot::from_base64(&vcfg.password_slot).unwrap();
        assert!(slot.unwrap(&old_pass, Some(&vcfg.vault_id)).is_err());
        let unlocked = slot.unwrap(&keyring_secret, Some(&vcfg.vault_id)).unwrap();
        let dec = unlocked
            .decrypt_file(&EncryptedFile::from_bytes(&disk_enc).unwrap())
            .unwrap();
        assert_eq!(dec.expose_secret().as_slice(), expected);
    }
    assert_eq!(
        RepoConfig::load(&repo_other.join("dotler.toml"))
            .unwrap()
            .vault
            .unwrap()
            .password_slot,
        vcfg_other.password_slot
    );
}

#[test]
fn test_rotate_vault_passphrases_preserves_other_vault_slots_and_nonmatching_default() {
    let _guard = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo_a = tmp.path().join("repo_a");
    let repo_b = tmp.path().join("repo_b");
    fs::create_dir_all(&repo_a).unwrap();
    fs::create_dir_all(&repo_b).unwrap();

    let pass_a = SecretString::new("vault-a-old-pass".to_string());
    let pass_b = SecretString::new("vault-b-stay-pass".to_string());
    let (vcfg_a, _, _) = init_vault(&pass_a).unwrap();
    let (vcfg_b, _, _) = init_vault(&pass_b).unwrap();

    write_vault_manifest(&repo_a, &vcfg_a, None);
    write_vault_manifest(&repo_b, &vcfg_b, None);

    let mut local_cfg = LocalConfig::default();
    local_cfg
        .repos
        .insert("a".to_string(), repo_a.to_string_lossy().to_string());
    local_cfg
        .repos
        .insert("b".to_string(), repo_b.to_string_lossy().to_string());

    // Set default slot to vault_b's passphrase, while vault_a has its own <vid_a> slot
    OsKeyring::set(&pass_b).unwrap();
    OsKeyring::set_for_vault(&vcfg_a.vault_id, &pass_a).unwrap();
    OsKeyring::set_for_vault(&vcfg_b.vault_id, &pass_b).unwrap();

    OsKeyring::push_mock_prompt_reply("vault-a-rotated-new");
    let report = rotate_vault_passphrases(&local_cfg, Some("a"), false, None, true).unwrap();
    assert_eq!(report.rotated_repos, vec!["a".to_string()]);
    assert!(report.keyring_updated);

    // <vid_a> updated to new pass, <vid_b> and non-matching default preserved
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_a.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "vault-a-rotated-new"
    );
    assert_eq!(
        OsKeyring::get_for_vault(&vcfg_b.vault_id)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "vault-b-stay-pass"
    );
    assert_eq!(
        OsKeyring::get().unwrap().unwrap().expose_secret(),
        "vault-b-stay-pass"
    );
}

#[test]
fn test_rotate_vault_recovery_syncs_shared_vault_id_repos_without_touching_ciphertext() {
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

    let pass = SecretString::new("shared-vault-pass-123".to_string());
    let (vcfg_shared, vkey_shared, old_mnemonic) = init_vault(&pass).unwrap();
    let (vcfg_other, _, other_mnemonic) = init_vault(&pass).unwrap();

    let enc_a = vkey_shared.encrypt_file(b"secret-a").unwrap().to_bytes();
    let (fenc_name, fenc_file) = vkey_shared
        .encrypt_full_file("sub/hidden.key", b"hidden-b")
        .unwrap();
    let fenc_bytes = fenc_file.to_bytes();
    write_file_safe(&repo_a.join("sec/a.dotler.enc"), &enc_a).unwrap();
    write_file_safe(&repo_b.join("sec").join(&fenc_name), &fenc_bytes).unwrap();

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

    OsKeyring::set_for_vault(&vcfg_shared.vault_id, &pass).unwrap();

    let report = rotate_vault_recovery(&local_cfg, None, false, false).unwrap();
    assert_eq!(report.status, "recovery_rotated");
    assert_eq!(report.vault_id, vcfg_shared.vault_id);
    assert_eq!(report.rotated_repos, vec!["a".to_string(), "b".to_string()]);
    assert_eq!(report.skipped_repos, vec!["other".to_string()]);
    assert_ne!(report.new_mnemonic, old_mnemonic.phrase());

    // Ciphertexts are untouched byte-for-byte
    assert_eq!(fs::read(repo_a.join("sec/a.dotler.enc")).unwrap(), enc_a);
    assert_eq!(
        fs::read(repo_b.join("sec").join(&fenc_name)).unwrap(),
        fenc_bytes
    );

    // Both a and b accept the new mnemonic and reject the old one; password_slot unchanged
    let new_m_secret = SecretString::new(report.new_mnemonic.clone());
    for dir in [&repo_a, &repo_b] {
        let loaded = RepoConfig::load(&dir.join("dotler.toml"))
            .unwrap()
            .vault
            .unwrap();
        assert_eq!(loaded.vault_id, vcfg_shared.vault_id);
        assert_eq!(loaded.password_slot, vcfg_shared.password_slot);
        assert_ne!(loaded.recovery_slot, vcfg_shared.recovery_slot);
        let rec_slot = VaultSlot::from_base64(&loaded.recovery_slot).unwrap();
        assert!(
            rec_slot
                .unwrap(&old_mnemonic.0, Some(&loaded.vault_id))
                .is_err()
        );
        let recovered_key = rec_slot
            .unwrap(&new_m_secret, Some(&loaded.vault_id))
            .unwrap();
        assert_eq!(recovered_key.expose(), vkey_shared.expose());
    }

    // Unrelated repo_other still uses its original mnemonic
    let other_loaded = RepoConfig::load(&repo_other.join("dotler.toml"))
        .unwrap()
        .vault
        .unwrap();
    assert_eq!(other_loaded.recovery_slot, vcfg_other.recovery_slot);
    let other_rec_slot = VaultSlot::from_base64(&other_loaded.recovery_slot).unwrap();
    assert!(
        other_rec_slot
            .unwrap(&other_mnemonic.0, Some(&other_loaded.vault_id))
            .is_ok()
    );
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
    write_file_safe(&repo_a.join("sec/token.dotler.enc"), &enc_a.to_bytes()).unwrap();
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

    // Unlock new key and verify re-keyed .dotler.enc and .dotler.fenc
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
        EncryptedFile::from_bytes(&fs::read(repo_a.join("sec/token.dotler.enc")).unwrap()).unwrap();
    assert_eq!(rekeyed_enc.vault_id, new_key.vault_id_bytes());
    assert_eq!(
        new_key
            .decrypt_file(&rekeyed_enc)
            .unwrap()
            .expose_secret()
            .as_slice(),
        b"content-secret-a"
    );

    // Old .dotler.fenc filename must be removed and replaced with new derived filename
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
    write_file_safe(&repo.join("sec/corrupt.dotler.enc"), &enc_bytes).unwrap();

    let manifest_content = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"* enc\"\n",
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
fn test_rotate_vault_passphrases_updates_hint_on_already_synced_repos() {
    let _guard = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(PASSPHRASE_ENV_VAR);
    }
    let tmp = tempfile::tempdir().unwrap();
    let repo_old = tmp.path().join("repo_old");
    let repo_synced = tmp.path().join("repo_synced");
    fs::create_dir_all(&repo_old).unwrap();
    fs::create_dir_all(&repo_synced).unwrap();

    let old_pass = SecretString::new("old-pass-hint-111".to_string());
    let new_pass = SecretString::new("new-pass-hint-222".to_string());
    let (vcfg_old, _, _) = init_vault(&old_pass).unwrap();
    let (vcfg_synced, _, _) = init_vault(&new_pass).unwrap();

    write_vault_manifest(&repo_old, &vcfg_old, None);
    write_vault_manifest(&repo_synced, &vcfg_synced, None);

    let mut local_cfg = LocalConfig::default();
    local_cfg
        .repos
        .insert("old".to_string(), repo_old.to_string_lossy().to_string());
    local_cfg.repos.insert(
        "synced".to_string(),
        repo_synced.to_string_lossy().to_string(),
    );

    OsKeyring::set(&old_pass).unwrap();
    OsKeyring::push_mock_prompt_reply("new-pass-hint-222");
    let report =
        rotate_vault_passphrases(&local_cfg, None, false, Some("shared-new-hint"), true).unwrap();
    assert_eq!(report.rotated_repos, vec!["old".to_string()]);
    assert_eq!(report.already_synced_repos, vec!["synced".to_string()]);

    let synced_loaded = RepoConfig::load(&repo_synced.join("dotler.toml"))
        .unwrap()
        .vault
        .unwrap();
    assert_eq!(synced_loaded.vault_hint.as_deref(), Some("shared-new-hint"));
}

#[test]
fn test_rotate_reports_redact_new_mnemonic_in_debug_output() {
    use super::{VaultRotateKeyReport, VaultRotateRecoveryReport};

    let secret_phrase = "alpha beta gamma delta epsilon zeta eta theta iota kappa lambda mu";
    let rec_report = VaultRotateRecoveryReport {
        status: "recovery_rotated".to_string(),
        vault_id: "0123456789abcdef".to_string(),
        rotated_repos: vec!["primary".to_string()],
        skipped_repos: vec![],
        new_mnemonic: secret_phrase.to_string(),
        hint: Some("my-hint".to_string()),
    };
    let rec_debug = format!("{rec_report:?}");
    assert!(rec_debug.contains("[REDACTED]"));
    assert!(!rec_debug.contains("alpha beta"));

    let key_report = VaultRotateKeyReport {
        status: "key_rotated".to_string(),
        old_vault_id: "0123456789abcdef".to_string(),
        vault_id: "fedcba9876543210".to_string(),
        rotated_repos: vec!["primary".to_string()],
        skipped_repos: vec![],
        rekeyed_files: 1,
        keyring_updated: true,
        new_mnemonic: secret_phrase.to_string(),
        hint: Some("my-hint".to_string()),
    };
    let key_debug = format!("{key_report:?}");
    assert!(key_debug.contains("[REDACTED]"));
    assert!(!key_debug.contains("alpha beta"));
}

#[test]
fn test_commit_rekey_and_manifests_rolls_back_on_manifest_write_failure() {
    use super::rekey::{commit_rekey_and_manifests_with_writer, plan_repo_rekey_writes};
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

    let enc_path = repo_a.join("sec/token.dotler.enc");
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

    // Inject failure on repo_b manifest AFTER new .dotler.fenc, overwritten .dotler.enc,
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

    // Both manifests, .dotler.enc, and original .dotler.fenc must be fully rolled back,
    // and the newly created .dotler.fenc must be deleted.
    assert_eq!(fs::read_to_string(&manifest_a).unwrap(), manifest_a_orig);
    assert_eq!(fs::read_to_string(&manifest_b).unwrap(), manifest_b_orig);
    assert_eq!(fs::read(&enc_path).unwrap(), enc_orig_bytes);
    assert_eq!(fs::read(&old_fenc_path).unwrap(), fenc_orig_bytes);
    assert!(
        !new_fenc_path.exists(),
        "newly created .dotler.fenc must be removed on rollback"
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

    use super::rekey::plan_repo_rekey_writes;

    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    let locked_sub = repo.join("sec/unreadable");
    fs::create_dir_all(&locked_sub).unwrap();

    let old_pass = SecretString::new("walk-old-pass-111".to_string());
    let new_pass = SecretString::new("walk-new-pass-222".to_string());
    let (old_vcfg, old_vkey, _) = init_vault(&old_pass).unwrap();
    let (_, new_vkey, _) = init_vault(&new_pass).unwrap();

    write_file_safe(
        &locked_sub.join("secret.dotler.enc"),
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
