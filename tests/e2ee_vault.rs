mod common;

use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};
use std::thread;

use common::TestKeyringGuard;
use dotler::config::{RepoConfig, VaultConfig};
use dotler::crypto::{
    EncryptedFile, ExposeSecret, KeyringError, OsKeyring, PassphraseSource, SecretString,
    VaultError, VaultSlot, change_password, init_vault, recover_vault, rotate_recovery_slot,
};

#[test]
fn test_vault_rotate_preserves_ciphertext_without_reencryption() {
    let initial_pass = SecretString::new("initial-vault-password".to_string());
    let (config, vault_key, _mnemonic) = init_vault(&initial_pass).unwrap();

    let plaintext = b"SECRET_API_KEY=live_secure_credentials_42";
    let encrypted_file = vault_key.encrypt_file(plaintext).unwrap();
    let original_enc_bytes = encrypted_file.to_bytes();

    // Change password
    let new_pass = SecretString::new("new-rotated-vault-password".to_string());
    let updated_config = change_password(&config, &initial_pass, &new_pass).unwrap();

    // Verify vault_id is invariant
    assert_eq!(updated_config.vault_id, config.vault_id);
    assert_ne!(updated_config.password_slot, config.password_slot);
    assert_eq!(updated_config.recovery_slot, config.recovery_slot);

    // Old password must fail to unlock
    let old_slot = VaultSlot::from_base64(&updated_config.password_slot).unwrap();
    assert!(matches!(
        old_slot.unwrap(&initial_pass, Some(&updated_config.vault_id)),
        Err(VaultError::InvalidSecret)
    ));

    // New password unlocks the exact same VaultKey
    let new_vault_key = old_slot
        .unwrap(&new_pass, Some(&updated_config.vault_id))
        .unwrap();
    assert_eq!(new_vault_key.expose(), vault_key.expose());

    // The original encrypted file decrypts successfully with new_vault_key
    // without any modification to the ciphertext bytes!
    let parsed_enc = EncryptedFile::from_bytes(&original_enc_bytes).unwrap();
    let decrypted = new_vault_key.decrypt_file(&parsed_enc).unwrap();
    assert_eq!(decrypted.expose_secret().as_slice(), plaintext);
}

#[test]
fn test_vault_recover_lifecycle_and_single_use_mnemonic_revocation() {
    let initial_pass = SecretString::new("forgotten-password".to_string());
    let (config, vault_key, mnemonic_v1) = init_vault(&initial_pass).unwrap();

    let plaintext = b"DATABASE_URL=postgres://admin:secret@localhost:5432/app";
    let enc_file = vault_key.encrypt_file(plaintext).unwrap();
    let enc_bytes = enc_file.to_bytes();

    // Recover using mnemonic_v1 and set new password
    let recovered_pass = SecretString::new("brand-new-recovered-password".to_string());
    let (recovered_config, mnemonic_v2) =
        recover_vault(&config, &mnemonic_v1.0, &recovered_pass).unwrap();

    assert_eq!(recovered_config.vault_id, config.vault_id);
    assert_ne!(mnemonic_v1.phrase(), mnemonic_v2.phrase());
    assert_ne!(recovered_config.password_slot, config.password_slot);
    assert_ne!(recovered_config.recovery_slot, config.recovery_slot);

    // Single-use auto-revocation: mnemonic_v1 must fail immediately
    let second_recover_attempt = recover_vault(
        &recovered_config,
        &mnemonic_v1.0,
        &SecretString::new("pw3".to_string()),
    );
    assert!(matches!(
        second_recover_attempt,
        Err(VaultError::InvalidSecret)
    ));

    // Mnemonic v2 unlocks the vault
    let third_pass = SecretString::new("third-pass-after-recovery".to_string());
    let (config_v3, mnemonic_v3) =
        recover_vault(&recovered_config, &mnemonic_v2.0, &third_pass).unwrap();
    assert_eq!(config_v3.vault_id, config.vault_id);
    assert_ne!(mnemonic_v2.phrase(), mnemonic_v3.phrase());

    // Existing encrypted files remain decryptable without re-encryption
    let rec_slot = VaultSlot::from_base64(&config_v3.password_slot).unwrap();
    let recovered_key = rec_slot
        .unwrap(&third_pass, Some(&config_v3.vault_id))
        .unwrap();
    let parsed_enc = EncryptedFile::from_bytes(&enc_bytes).unwrap();
    let decrypted = recovered_key.decrypt_file(&parsed_enc).unwrap();
    assert_eq!(decrypted.expose_secret().as_slice(), plaintext);
}

#[test]
fn test_vault_rotate_recovery_slot_preserves_ciphertext_and_revokes_old_mnemonic() {
    let pass = SecretString::new("recovery-rotate-pass-42".to_string());
    let (config, vault_key, mnemonic_v1) = init_vault(&pass).unwrap();

    let plaintext = b"SECRET_PAYLOAD_UNCHANGED=1";
    let enc_bytes = vault_key.encrypt_file(plaintext).unwrap().to_bytes();

    let (rotated_cfg, mnemonic_v2) = rotate_recovery_slot(&config, &pass).unwrap();
    assert_eq!(rotated_cfg.vault_id, config.vault_id);
    assert_eq!(rotated_cfg.password_slot, config.password_slot);
    assert_ne!(rotated_cfg.recovery_slot, config.recovery_slot);
    assert_ne!(mnemonic_v1.phrase(), mnemonic_v2.phrase());

    // Old mnemonic is immediately revoked
    assert!(matches!(
        recover_vault(
            &rotated_cfg,
            &mnemonic_v1.0,
            &SecretString::new("new-pw".to_string())
        ),
        Err(VaultError::InvalidSecret)
    ));

    // New mnemonic recovers cleanly and decrypts the original ciphertext without re-encryption
    let recovered_pass = SecretString::new("recovered-after-rotate-recovery".to_string());
    let (recovered_cfg, _mnemonic_v3) =
        recover_vault(&rotated_cfg, &mnemonic_v2.0, &recovered_pass).unwrap();
    let unlocked = VaultSlot::from_base64(&recovered_cfg.password_slot)
        .unwrap()
        .unwrap(&recovered_pass, Some(&recovered_cfg.vault_id))
        .unwrap();
    let decrypted = unlocked
        .decrypt_file(&EncryptedFile::from_bytes(&enc_bytes).unwrap())
        .unwrap();
    assert_eq!(decrypted.expose_secret().as_slice(), plaintext);
}

#[test]
fn test_keyring_standalone_set_get_delete_without_repo() {
    let _guard = TestKeyringGuard::new();

    // Verify initial empty state
    assert!(OsKeyring::get().unwrap().is_none());

    // Key set
    let secret = SecretString::new("system-wide-default-passphrase".to_string());
    OsKeyring::set(&secret).unwrap();

    let fetched = OsKeyring::get().unwrap().expect("credential should exist");
    assert_eq!(fetched.expose_secret(), "system-wide-default-passphrase");

    // Key del
    OsKeyring::delete().unwrap();
    assert!(OsKeyring::get().unwrap().is_none());

    // Deleting again is idempotent
    assert!(OsKeyring::delete().is_ok());
}

#[test]
fn test_passphrase_supply_cascade_precedence() {
    let _guard = TestKeyringGuard::new();

    // When Keyring has a password, it beats stdin and env var
    let pw_keyring = SecretString::new("keyring-pass".to_string());
    OsKeyring::set(&pw_keyring).unwrap();

    let resolved = OsKeyring::resolve(false, Some("stdin-pass")).unwrap();
    assert_eq!(resolved.source, PassphraseSource::OsKeyring);
    assert_eq!(resolved.secret.expose_secret(), "keyring-pass");

    // Clear keyring
    OsKeyring::clear_mock();

    // Stdin pipe beats environment variable
    unsafe {
        std::env::set_var("DOTLER_PASSPHRASE", "env-pass");
    }
    let resolved = OsKeyring::resolve(false, Some("stdin-pass")).unwrap();
    assert_eq!(resolved.source, PassphraseSource::StdinPipe);
    assert_eq!(resolved.secret.expose_secret(), "stdin-pass");

    // Without stdin, environment variable is used
    let resolved = OsKeyring::resolve(false, None).unwrap();
    assert_eq!(resolved.source, PassphraseSource::EnvVar);
    assert_eq!(resolved.secret.expose_secret(), "env-pass");

    unsafe {
        std::env::remove_var("DOTLER_PASSPHRASE");
    }

    // Without any source, non-interactive mode returns error
    let res = OsKeyring::resolve(false, None);
    assert!(matches!(
        res,
        Err(KeyringError::PassphraseRequiredInNonInteractiveMode)
    ));
    if let Err(e) = res {
        assert_eq!(e.exit_code(), 4);
    }
}

#[test]
fn test_mock_keyring_multithreaded_concurrency() {
    let _guard = TestKeyringGuard::new();

    let initial = SecretString::new("concurrent-base-pass".to_string());
    OsKeyring::set(&initial).unwrap();

    let handles: Vec<_> = (0..8)
        .map(|i| {
            thread::spawn(move || {
                for _ in 0..100 {
                    let pw = OsKeyring::get().unwrap();
                    assert!(pw.is_some());
                    if i % 2 == 0 {
                        let updated = SecretString::new(format!("pass-worker-{}", i));
                        OsKeyring::set(&updated).unwrap();
                    }
                }
            })
        })
        .collect();

    for h in handles {
        h.join().unwrap();
    }

    assert!(OsKeyring::get().unwrap().is_some());
}

#[test]
fn test_external_vault_payload_toml_and_json_fallback_parsing() {
    let pass = SecretString::new("shared-vault-passphrase-42".to_string());
    let (orig_cfg, orig_key, _mnemonic) = init_vault(&pass).unwrap();

    // 1. Full dotler.toml with [group] sections must ignore groups and extract vault keys
    let full_toml = format!(
        r#"vault_id = "{}"
password_slot = "{}"
recovery_slot = "{}"
vault_hint = "work-laptop"

[shell]
os-nux = "~"
files = "+ .zshrc"
"#,
        orig_cfg.vault_id, orig_cfg.password_slot, orig_cfg.recovery_slot
    );
    let parsed_toml = VaultConfig::parse_external_payload(&full_toml).unwrap();
    assert_eq!(parsed_toml.vault_id, orig_cfg.vault_id);
    assert_eq!(parsed_toml.password_slot, orig_cfg.password_slot);
    assert_eq!(parsed_toml.recovery_slot, orig_cfg.recovery_slot);
    assert_eq!(parsed_toml.vault_hint.as_deref(), Some("work-laptop"));

    // 2. JSON fallback without vault_id (derived on unwrap) and with extra unrelated fields
    let json_payload = serde_json::json!({
        "password_slot": orig_cfg.password_slot,
        "recovery_slot": orig_cfg.recovery_slot,
        "vault_hint": "json-endpoint",
        "extra_group": { "os-nux": "~" }
    })
    .to_string();
    let parsed_json = VaultConfig::parse_external_payload(&json_payload).unwrap();
    assert_eq!(parsed_json.vault_id, "");
    assert_eq!(parsed_json.password_slot, orig_cfg.password_slot);
    assert_eq!(parsed_json.recovery_slot, orig_cfg.recovery_slot);
    assert_eq!(parsed_json.vault_hint.as_deref(), Some("json-endpoint"));

    let slot = VaultSlot::from_base64(&parsed_json.password_slot).unwrap();
    let unwrapped_key = slot.unwrap(&pass, None).unwrap();
    assert_eq!(unwrapped_key.vault_id(), orig_key.vault_id());
}

#[test]
fn test_e2e_multi_vault_keyring_isolation_shared_init_and_fallback() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home_dir = root.join("home");
    let dotler_dir = home_dir.join(".config").join("dotler");
    let repo_pub = home_dir.join("my-dotler");
    let repo_priv = home_dir.join("my-life-vault");
    let repo_shared = home_dir.join("shared-work-dots");
    fs::create_dir_all(&dotler_dir).unwrap();
    fs::create_dir_all(&repo_pub).unwrap();
    fs::create_dir_all(&repo_priv).unwrap();
    fs::create_dir_all(&repo_shared).unwrap();

    let run_dotler_with_stdin =
        |cwd: &std::path::Path, args: &[&str], env_pass: Option<&str>, stdin_data: Option<&str>| {
            let mut cmd = Command::new(env!("CARGO_BIN_EXE_dotler"));
            cmd.env("HOME", &home_dir)
                .env("USERPROFILE", &home_dir)
                .env("DOTLER_MOCK_KEYRING", "1")
                .current_dir(cwd)
                .args(args);
            if let Some(p) = env_pass {
                cmd.env("DOTLER_PASSPHRASE", p);
            } else {
                cmd.env_remove("DOTLER_PASSPHRASE");
            }
            if let Some(input) = stdin_data {
                cmd.stdin(Stdio::piped());
                cmd.stdout(Stdio::piped());
                cmd.stderr(Stdio::piped());
                let mut child = cmd.spawn().unwrap();
                if let Some(mut s) = child.stdin.take() {
                    let _ = s.write_all(input.as_bytes());
                }
                child.wait_with_output().unwrap()
            } else {
                cmd.stdin(Stdio::null());
                cmd.output().unwrap()
            }
        };

    // 1. Initialize two independent repositories + one repo sharing the public vault
    assert_eq!(
        run_dotler_with_stdin(
            &repo_pub,
            &["init", "--label", "my-dotler", "--json"],
            None,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_dotler_with_stdin(
            &repo_priv,
            &["init", "--label", "my-life-vault", "--json"],
            None,
            None,
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_dotler_with_stdin(
            &repo_shared,
            &["init", "--label", "shared-work", "--json"],
            None,
            None,
        )
        .status
        .code(),
        Some(0)
    );

    assert_eq!(
        run_dotler_with_stdin(
            &repo_pub,
            &["vault", "init", "--password-stdin", "--json"],
            None,
            Some("public-vault-pw-111\n"),
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_dotler_with_stdin(
            &repo_priv,
            &["vault", "init", "--password-stdin", "--json"],
            None,
            Some("private-life-pw-222\n"),
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_dotler_with_stdin(
            &repo_shared,
            &[
                "vault",
                "from",
                "file",
                "my-dotler",
                "--password-stdin",
                "--json"
            ],
            None,
            Some("public-vault-pw-111\n"),
        )
        .status
        .code(),
        Some(0)
    );

    // 2. Verify two distinct vault_ids and shared vault_id
    let cfg_pub = RepoConfig::load(&repo_pub.join("dotler.toml")).unwrap();
    let cfg_priv = RepoConfig::load(&repo_priv.join("dotler.toml")).unwrap();
    let cfg_shared = RepoConfig::load(&repo_shared.join("dotler.toml")).unwrap();
    let vid_pub = cfg_pub.vault.as_ref().unwrap().vault_id.clone();
    let vid_priv = cfg_priv.vault.as_ref().unwrap().vault_id.clone();
    assert_ne!(vid_pub, vid_priv);
    assert_eq!(cfg_shared.vault.as_ref().unwrap().vault_id, vid_pub);

    // Add encrypted group rules and secret source files
    let os_secret_pub = home_dir.join(".pub_token");
    let os_secret_priv = home_dir.join(".priv_note");
    fs::write(&os_secret_pub, b"PUBLIC_REPO_TOKEN=abc\n").unwrap();
    fs::write(&os_secret_priv, b"PRIVATE_LIFE_SECRET=xyz\n").unwrap();

    let append_group = |dir: &std::path::Path, file: &str| {
        let mut s = fs::read_to_string(dir.join("dotler.toml")).unwrap();
        s.push_str(&format!(
            "\n[secrets]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e {file}\"\n"
        ));
        fs::write(dir.join("dotler.toml"), s).unwrap();
    };
    append_group(&repo_pub, ".pub_token");
    append_group(&repo_shared, ".pub_token");
    append_group(&repo_priv, ".priv_note");

    // 3. In-process verification of non-interactive multi-vault unlocking & shared vault unlock
    let _guard = TestKeyringGuard::new();
    unsafe {
        std::env::remove_var(dotler::crypto::keyring::PASSPHRASE_ENV_VAR);
    }
    OsKeyring::set_with_fallback(
        Some(&vid_pub),
        &SecretString::new("public-vault-pw-111".to_string()),
    )
    .unwrap();
    OsKeyring::set_with_fallback(
        Some(&vid_priv),
        &SecretString::new("private-life-pw-222".to_string()),
    )
    .unwrap();

    let loaded_pub = RepoConfig::load(&repo_pub.join("dotler.toml")).unwrap();
    let loaded_shared = RepoConfig::load(&repo_shared.join("dotler.toml")).unwrap();
    let loaded_priv = RepoConfig::load(&repo_priv.join("dotler.toml")).unwrap();

    let k_pub = dotler::core::unlock_vault_if_needed(&loaded_pub, true, false, true)
        .unwrap()
        .unwrap();
    let k_shared = dotler::core::unlock_vault_if_needed(&loaded_shared, true, false, true)
        .unwrap()
        .unwrap();
    let k_priv = dotler::core::unlock_vault_if_needed(&loaded_priv, true, false, true)
        .unwrap()
        .unwrap();

    assert_eq!(k_pub.vault_id(), vid_pub);
    assert_eq!(k_shared.vault_id(), vid_pub);
    assert_eq!(k_priv.vault_id(), vid_priv);
}
