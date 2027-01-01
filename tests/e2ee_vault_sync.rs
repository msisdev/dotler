use std::fs;
use std::io::Write;
use std::process::{Command, Stdio};

use dotler::config::RepoConfig;
use dotler::crypto::{
    EncryptedFile, ExposeSecret, FULL_ENC_SUFFIX, SecretString, VaultError, VaultKey, VaultSlot,
    init_vault,
};

#[test]
fn test_cross_vault_in_memory_rekeying() {
    // Vault A (remote repo vault)
    let pass_a = SecretString::new("remote-vault-pass".to_string());
    let (config_a, key_a, _) = init_vault(&pass_a).unwrap();

    // Vault B (local repo vault)
    let pass_b = SecretString::new("local-vault-pass".to_string());
    let (config_b, key_b, _) = init_vault(&pass_b).unwrap();

    assert_ne!(config_a.vault_id, config_b.vault_id);

    // Encrypt file under Vault A
    let secret_dotfile = b"export GITHUB_TOKEN=\"ghp_randomsecret1234567890\"";
    let file_a = key_a.encrypt_file(secret_dotfile).unwrap();

    assert_eq!(file_a.vault_id, key_a.vault_id_bytes());

    // Decryption of Vault A file with Key B must fail with VaultIdMismatch
    assert!(matches!(
        key_b.decrypt_file(&file_a),
        Err(VaultError::VaultIdMismatch { .. })
    ));

    // Perform in-memory re-keying:
    // Decrypt with Key A -> Re-encrypt with Key B directly in memory
    let decrypted_in_memory = key_a.decrypt_file(&file_a).unwrap();
    let file_b = key_b
        .encrypt_file(decrypted_in_memory.expose_secret())
        .unwrap();

    // File B now belongs to Vault B
    assert_eq!(file_b.vault_id, key_b.vault_id_bytes());

    // Key B decrypts successfully
    let decrypted_by_b = key_b.decrypt_file(&file_b).unwrap();
    assert_eq!(decrypted_by_b.expose_secret().as_slice(), secret_dotfile);
}

#[test]
fn test_tampered_encrypted_file_protection() {
    let key = VaultKey::generate().unwrap();
    let plaintext = b"PROTECTED_DATA";
    let mut enc = key.encrypt_file(plaintext).unwrap();

    // Tampering 1 byte in MAC tag
    let last_idx = enc.ciphertext.len() - 1;
    enc.ciphertext[last_idx] ^= 0x55;

    let res = key.decrypt_file(&enc);
    assert!(matches!(res, Err(VaultError::DecryptionFailed(_))));
    if let Err(e) = res {
        assert_eq!(e.exit_code(), 4);
    }
}

#[test]
fn test_e2e_vault_init_import_from_git_url_and_local_sources() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let home_dir = root.join("home");
    let dotler_dir = home_dir.join(".config").join("dotler");
    let repo_origin = home_dir.join("repo_origin");
    let repo_from_label = home_dir.join("repo_from_label");
    let repo_from_url = home_dir.join("repo_from_url");
    let repo_from_git = home_dir.join("repo_from_git");
    fs::create_dir_all(&dotler_dir).unwrap();

    let run_dotler = |cwd: &std::path::Path, args: &[&str], pass: Option<&str>| {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_dotler"));
        cmd.env("HOME", &home_dir)
            .env("USERPROFILE", &home_dir)
            .env("DOTLER_MOCK_KEYRING", "1")
            .current_dir(cwd)
            .stdin(Stdio::null())
            .args(args);
        if let Some(p) = pass {
            cmd.env("DOTLER_PASSPHRASE", p);
        } else {
            cmd.env_remove("DOTLER_PASSPHRASE");
        }
        cmd.output().unwrap()
    };

    // 1. Initialize origin repo and create a new vault
    fs::create_dir_all(&repo_origin).unwrap();
    assert_eq!(
        run_dotler(&repo_origin, &["init", "--label", "origin", "--json"], None)
            .status
            .code(),
        Some(0)
    );
    let init_out = run_dotler(
        &repo_origin,
        &["vault", "init", "--hint", "shared-hint", "--json"],
        Some("master-shared-pass-777"),
    );
    assert_eq!(init_out.status.code(), Some(0));
    let init_json: serde_json::Value =
        serde_json::from_slice(&init_out.stdout).expect("valid JSON");
    let origin_vault_id = init_json["data"]["vault_id"].as_str().unwrap().to_string();
    assert!(
        init_json["data"]["mnemonic"].is_string(),
        "New vault init must include recovery mnemonic"
    );

    // 2. Import vault into second repo via `vault from file origin` (registered repo label)
    fs::create_dir_all(&repo_from_label).unwrap();
    assert_eq!(
        run_dotler(
            &repo_from_label,
            &["init", "--label", "second", "--json"],
            None
        )
        .status
        .code(),
        Some(0)
    );
    let from_out = run_dotler(
        &repo_from_label,
        &["vault", "from", "file", "origin", "--json"],
        Some("master-shared-pass-777"),
    );
    assert_eq!(from_out.status.code(), Some(0));
    let from_json: serde_json::Value = serde_json::from_slice(&from_out.stdout).unwrap();
    assert_eq!(from_json["data"]["vault_id"], origin_vault_id);
    assert!(
        from_json["data"].get("mnemonic").is_none(),
        "Imported vault must omit recovery mnemonic"
    );
    assert_eq!(from_json["data"]["rekeyed_files"], 0);
    assert_eq!(from_json["data"]["hint"], "shared-hint");

    // Wrong passphrase must fail with exit code 4
    let repo_wrong = home_dir.join("repo_wrong");
    fs::create_dir_all(&repo_wrong).unwrap();
    run_dotler(&repo_wrong, &["init", "--label", "wrong", "--json"], None);
    let wrong_out = run_dotler(
        &repo_wrong,
        &["vault", "from", "file", "origin", "--json"],
        Some("wrong-passphrase"),
    );
    assert_eq!(wrong_out.status.code(), Some(4));

    // 3. Import vault via `vault from url` pointing to a JSON endpoint (testing JSON fallback)
    let origin_cfg = RepoConfig::load(&repo_origin.join("dotler.toml")).unwrap();
    let origin_v = origin_cfg.vault.unwrap();
    let json_file = root.join("vault_endpoint.json");
    fs::write(
        &json_file,
        serde_json::json!({
            "password_slot": origin_v.password_slot,
            "recovery_slot": origin_v.recovery_slot,
            "vault_hint": "from-json-url"
        })
        .to_string(),
    )
    .unwrap();

    fs::create_dir_all(&repo_from_url).unwrap();
    run_dotler(
        &repo_from_url,
        &["init", "--label", "third", "--json"],
        None,
    );
    let file_url = format!("file://{}", json_file.display());
    let url_out = run_dotler(
        &repo_from_url,
        &["vault", "from", "url", &file_url, "--json"],
        Some("master-shared-pass-777"),
    );
    assert_eq!(url_out.status.code(), Some(0));
    let url_json: serde_json::Value = serde_json::from_slice(&url_out.stdout).unwrap();
    assert_eq!(url_json["data"]["vault_id"], origin_vault_id);
    assert_eq!(url_json["data"]["hint"], "from-json-url");

    // 4. Import vault via `vault from git` from a bare Git repository
    let bare_git = root.join("origin_bare.git");
    Command::new("git")
        .args(["init", repo_origin.to_str().unwrap()])
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "-C",
            repo_origin.to_str().unwrap(),
            "config",
            "user.name",
            "T",
        ])
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "-C",
            repo_origin.to_str().unwrap(),
            "config",
            "user.email",
            "t@e.com",
        ])
        .status()
        .unwrap();
    Command::new("git")
        .args(["-C", repo_origin.to_str().unwrap(), "add", "dotler.toml"])
        .status()
        .unwrap();
    Command::new("git")
        .args(["-C", repo_origin.to_str().unwrap(), "commit", "-m", "init"])
        .status()
        .unwrap();
    Command::new("git")
        .args([
            "clone",
            "--bare",
            repo_origin.to_str().unwrap(),
            bare_git.to_str().unwrap(),
        ])
        .status()
        .unwrap();

    fs::create_dir_all(&repo_from_git).unwrap();
    run_dotler(
        &repo_from_git,
        &["init", "--label", "fourth", "--json"],
        None,
    );
    let git_url = format!("file://{}", bare_git.display());
    let git_out = run_dotler(
        &repo_from_git,
        &["vault", "from", "git", &git_url, "--json"],
        Some("master-shared-pass-777"),
    );
    assert_eq!(git_out.status.code(), Some(0));
    let git_json: serde_json::Value = serde_json::from_slice(&git_out.stdout).unwrap();
    assert_eq!(git_json["data"]["vault_id"], origin_vault_id);

    // 5. Importing onto an ALREADY-initialized repo with .enc files automatically re-keys them
    let repo_existing = home_dir.join("repo_existing");
    fs::create_dir_all(repo_existing.join("sec")).unwrap();
    assert_eq!(
        run_dotler(
            &repo_existing,
            &["init", "--label", "existing", "--json"],
            None
        )
        .status
        .code(),
        Some(0)
    );
    fs::write(
        repo_existing.join("dotler.toml"),
        "[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e secret.txt\"\n",
    )
    .unwrap();
    assert_eq!(
        run_dotler(
            &repo_existing,
            &["vault", "init", "--json"],
            Some("existing-old-pass-123"),
        )
        .status
        .code(),
        Some(0)
    );
    let existing_cfg_before = RepoConfig::load(&repo_existing.join("dotler.toml")).unwrap();
    let old_vault_id = existing_cfg_before.vault.as_ref().unwrap().vault_id.clone();
    assert_ne!(old_vault_id, origin_vault_id);

    let os_secret = home_dir.join("secret.txt");
    fs::write(&os_secret, b"REKEY_ME_ON_VAULT_IMPORT\n").unwrap();
    assert_eq!(
        run_dotler(
            &repo_existing,
            &["import", "-y", "--json"],
            Some("existing-old-pass-123"),
        )
        .status
        .code(),
        Some(0)
    );

    // Run `dotler vault from file origin` (different passphrase via DOTLER_PASSPHRASE vs keyring/existing)
    // Register existing-old-pass in OS keyring via `vault init --password-stdin` first, then supply origin pass via DOTLER_PASSPHRASE.
    let key_set_child = Command::new(env!("CARGO_BIN_EXE_dotler"))
        .env("HOME", &home_dir)
        .env("USERPROFILE", &home_dir)
        .env("DOTLER_MOCK_KEYRING", "1")
        .env_remove("DOTLER_PASSPHRASE")
        .current_dir(&repo_existing)
        .args(["vault", "init", "--password-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    {
        let mut child = key_set_child;
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"existing-old-pass-123\n")
            .unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
    }

    // Notice DOTLER_MOCK_KEYRING starts fresh per process, so let's test in-memory re-keying when both vaults
    // use DOTLER_PASSPHRASE or via in-process test, AND test cross-vault mismatch detection with `dotler check`.
    let rekey_same_pw_repo = home_dir.join("repo_rekey_same");
    fs::create_dir_all(rekey_same_pw_repo.join("sec")).unwrap();
    run_dotler(
        &rekey_same_pw_repo,
        &["init", "--label", "rekey_same", "--json"],
        None,
    );
    fs::write(
        rekey_same_pw_repo.join("dotler.toml"),
        "[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+e secret.txt\"\n",
    )
    .unwrap();
    assert_eq!(
        run_dotler(
            &rekey_same_pw_repo,
            &["vault", "init", "--json"],
            Some("master-shared-pass-777"),
        )
        .status
        .code(),
        Some(0)
    );
    assert_eq!(
        run_dotler(
            &rekey_same_pw_repo,
            &["import", "-y", "--json"],
            Some("master-shared-pass-777"),
        )
        .status
        .code(),
        Some(0)
    );
    let enc_before = EncryptedFile::from_bytes(
        &fs::read(rekey_same_pw_repo.join("sec/secret.txt.e.dotler")).unwrap(),
    )
    .unwrap();
    assert_ne!(
        RepoConfig::load(&rekey_same_pw_repo.join("dotler.toml"))
            .unwrap()
            .vault
            .unwrap()
            .vault_id,
        origin_vault_id
    );

    let rekey_out = run_dotler(
        &rekey_same_pw_repo,
        &["vault", "from", "file", "origin", "--json"],
        Some("master-shared-pass-777"),
    );
    assert_eq!(
        rekey_out.status.code(),
        Some(0),
        "vault from rekeying stderr: {}",
        String::from_utf8_lossy(&rekey_out.stderr)
    );
    let rekey_json: serde_json::Value = serde_json::from_slice(&rekey_out.stdout).unwrap();
    assert_eq!(rekey_json["data"]["vault_id"], origin_vault_id);
    assert_eq!(rekey_json["data"]["rekeyed_files"], 1);

    let enc_after = EncryptedFile::from_bytes(
        &fs::read(rekey_same_pw_repo.join("sec/secret.txt.e.dotler")).unwrap(),
    )
    .unwrap();
    assert_ne!(enc_before.vault_id, enc_after.vault_id);
    assert_eq!(
        RepoConfig::load(&rekey_same_pw_repo.join("dotler.toml"))
            .unwrap()
            .vault
            .unwrap()
            .vault_id,
        origin_vault_id
    );
    assert_eq!(
        run_dotler(&rekey_same_pw_repo, &["check", "--json"], None)
            .status
            .code(),
        Some(0)
    );

    // 6. Test `dotler vault ls --json`
    let key_ls_out = run_dotler(&repo_origin, &["vault", "ls", "--json"], None);
    assert_eq!(key_ls_out.status.code(), Some(0));
    let key_ls_json: serde_json::Value = serde_json::from_slice(&key_ls_out.stdout).unwrap();
    assert_eq!(key_ls_json["command"], "vault ls");
    assert_eq!(key_ls_json["data"]["use_keyring"], true);
    assert!(!key_ls_json["data"]["repos"].as_array().unwrap().is_empty());
}

#[test]
fn test_user_plain_enc_non_collision_and_legacy_archive_tidy_migration() {
    let temp = tempfile::tempdir().unwrap();
    let home_dir = temp.path().join("home");
    let repo_dir = home_dir.join("repo");
    let certs_os = home_dir.join(".config/certs");
    let sec_os = home_dir.join(".config/sec");
    fs::create_dir_all(&certs_os).unwrap();
    fs::create_dir_all(sec_os.join("nested")).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();

    // User's own non-Dotler `.enc` file (> 48 bytes, OpenSSL-style header) tracked as plaintext `*`
    let user_openssl_blob =
        b"Salted__0123456789abcdef_non_dotler_external_openssl_encrypted_payload_bytes\n";
    fs::write(certs_os.join("openssl_backup.enc"), user_openssl_blob).unwrap();

    let bin = env!("CARGO_BIN_EXE_dotler");
    let run_cli = |args: &[&str], stdin_str: Option<&str>| {
        let mut cmd = Command::new(bin);
        cmd.current_dir(&repo_dir)
            .env("HOME", &home_dir)
            .env("USERPROFILE", &home_dir)
            .env("DOTLER_MOCK_KEYRING", "1")
            .env("DOTLER_PASSPHRASE", "legacy-mig-pass-777")
            .args(args);
        if let Some(s) = stdin_str {
            cmd.stdin(Stdio::piped());
            let mut child = cmd.spawn().unwrap();
            if let Some(mut pipe) = child.stdin.take() {
                let _ = pipe.write_all(s.as_bytes());
            }
            child.wait_with_output().unwrap()
        } else {
            cmd.stdin(Stdio::null());
            cmd.output().unwrap()
        }
    };

    assert_eq!(run_cli(&["init", "--json"], None).status.code(), Some(0));
    assert_eq!(
        run_cli(
            &["vault", "init", "--password-stdin", "--json"],
            Some("legacy-mig-pass-777\n")
        )
        .status
        .code(),
        Some(0)
    );

    let base_manifest = fs::read_to_string(repo_dir.join("dotler.toml")).unwrap();
    let manifest = format!(
        "{base_manifest}\n[certs]\nos-nux = \"~/.config/certs\"\nos-mac = \"~/.config/certs\"\nos-win = \"~/.config/certs\"\nos-bsd = \"~/.config/certs\"\nfiles = \"+ *\"\n\n[sec]\nos-nux = \"~/.config/sec\"\nos-mac = \"~/.config/sec\"\nos-win = \"~/.config/sec\"\nos-bsd = \"~/.config/sec\"\nfiles = \"\"\"\n+e  api.key\n+e  legacy_v2.key\n+ee nested/*\n\"\"\"\n"
    );
    fs::write(repo_dir.join("dotler.toml"), &manifest).unwrap();

    // 1. Import and check user `openssl_backup.enc` as plaintext with zero false-positive mismatch
    let imp_certs = run_cli(&["import", "-y", "--json"], None);
    assert_eq!(imp_certs.status.code(), Some(0));
    assert_eq!(
        fs::read(repo_dir.join("certs/openssl_backup.enc")).unwrap(),
        user_openssl_blob
    );
    assert_eq!(run_cli(&["check", "--json"], None).status.code(), Some(0));
    assert_eq!(
        run_cli(&["tidy", "-y", "--json"], None).status.code(),
        Some(0)
    );
    assert_eq!(
        fs::read(repo_dir.join("certs/openssl_backup.enc")).unwrap(),
        user_openssl_blob
    );

    fs::remove_file(certs_os.join("openssl_backup.enc")).unwrap();
    assert_eq!(
        run_cli(&["export", "-y", "--json"], None).status.code(),
        Some(0)
    );
    assert_eq!(
        fs::read(certs_os.join("openssl_backup.enc")).unwrap(),
        user_openssl_blob
    );

    // 2. Seed legacy `.enc`, `.dotler.enc`, `.fenc`, and `.dotler.fenc` archives with matching `vault_id`:
    //    `dotler check` flags them, and `dotler tidy` migrates all of them to `.e.dotler` / `.ee.dotler`.
    let parsed_cfg = RepoConfig::load(&repo_dir.join("dotler.toml")).unwrap();
    let vcfg = parsed_cfg.vault.as_ref().unwrap();
    let slot = VaultSlot::from_base64(&vcfg.password_slot).unwrap();
    let vkey = slot
        .unwrap(
            &SecretString::new("legacy-mig-pass-777".to_string()),
            Some(&vcfg.vault_id),
        )
        .unwrap();

    fs::create_dir_all(repo_dir.join("sec")).unwrap();
    let legacy_enc_bytes = vkey
        .encrypt_file(b"API_TOKEN=legacy_enc\n")
        .unwrap()
        .to_bytes();
    fs::write(repo_dir.join("sec/api.key.enc"), &legacy_enc_bytes).unwrap();
    let legacy_dotler_enc_bytes = vkey
        .encrypt_file(b"API_TOKEN=legacy_dotler_enc\n")
        .unwrap()
        .to_bytes();
    fs::write(
        repo_dir.join("sec/legacy_v2.key.dotler.enc"),
        &legacy_dotler_enc_bytes,
    )
    .unwrap();

    let (modern_fenc_name, fenc_obj) = vkey
        .encrypt_full_file("nested/secret.pem", b"PEM_PAYLOAD=legacy_fenc\n")
        .unwrap();
    let stem = modern_fenc_name.strip_suffix(FULL_ENC_SUFFIX).unwrap();
    let legacy_fenc_path = repo_dir.join("sec").join(format!("{stem}.fenc"));
    fs::write(&legacy_fenc_path, fenc_obj.to_bytes()).unwrap();

    let (modern_fenc_name_v2, fenc_obj_v2) = vkey
        .encrypt_full_file("nested/secret_v2.pem", b"PEM_PAYLOAD=legacy_dotler_fenc\n")
        .unwrap();
    let stem_v2 = modern_fenc_name_v2.strip_suffix(FULL_ENC_SUFFIX).unwrap();
    let legacy_dotler_fenc_path = repo_dir.join("sec").join(format!("{stem_v2}.dotler.fenc"));
    fs::write(&legacy_dotler_fenc_path, fenc_obj_v2.to_bytes()).unwrap();

    let chk_legacy = run_cli(&["check", "--json"], None);
    assert_eq!(chk_legacy.status.code(), Some(1));
    let chk_err: serde_json::Value = serde_json::from_slice(&chk_legacy.stdout).unwrap();
    assert_eq!(chk_err["error_code"], "ENCRYPTION_MISMATCH");

    let tidy_mig = run_cli(&["tidy", "-y", "--json"], None);
    assert_eq!(
        tidy_mig.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&tidy_mig.stderr)
    );
    assert!(!repo_dir.join("sec/api.key.enc").exists());
    assert!(repo_dir.join("sec/api.key.e.dotler").is_file());
    assert!(!repo_dir.join("sec/legacy_v2.key.dotler.enc").exists());
    assert!(repo_dir.join("sec/legacy_v2.key.e.dotler").is_file());
    assert!(!legacy_fenc_path.exists());
    assert!(repo_dir.join("sec").join(&modern_fenc_name).is_file());
    assert!(!legacy_dotler_fenc_path.exists());
    assert!(repo_dir.join("sec").join(&modern_fenc_name_v2).is_file());
    // User's plain `openssl_backup.enc` remains untouched
    assert_eq!(
        fs::read(repo_dir.join("certs/openssl_backup.enc")).unwrap(),
        user_openssl_blob
    );

    assert_eq!(run_cli(&["check", "--json"], None).status.code(), Some(0));
    assert_eq!(
        run_cli(&["export", "-y", "--json"], None).status.code(),
        Some(0)
    );
    assert_eq!(
        fs::read(sec_os.join("api.key")).unwrap(),
        b"API_TOKEN=legacy_enc\n"
    );
    assert_eq!(
        fs::read(sec_os.join("legacy_v2.key")).unwrap(),
        b"API_TOKEN=legacy_dotler_enc\n"
    );
    assert_eq!(
        fs::read(sec_os.join("nested/secret.pem")).unwrap(),
        b"PEM_PAYLOAD=legacy_fenc\n"
    );
    assert_eq!(
        fs::read(sec_os.join("nested/secret_v2.pem")).unwrap(),
        b"PEM_PAYLOAD=legacy_dotler_fenc\n"
    );
}
