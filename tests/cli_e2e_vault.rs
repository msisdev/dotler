mod common;

use std::fs;
use std::io::Write;
use std::process::Stdio;

use common::E2eSandbox;
use serde_json::Value;

#[test]
fn test_e2e_tidy_default_keep_and_multi_group_filter() {
    let sandbox = E2eSandbox::new();

    let init_out = sandbox
        .cmd()
        .args(["init", "--label", "main"])
        .output()
        .unwrap();
    assert_eq!(init_out.status.code(), Some(0));

    let dir_a = sandbox.home_dir.join(".config").join("app_a");
    let dir_b = sandbox.home_dir.join(".config").join("app_b");
    let dir_c = sandbox.home_dir.join(".config").join("app_c");
    fs::create_dir_all(&dir_a).unwrap();
    fs::create_dir_all(&dir_b).unwrap();
    fs::create_dir_all(&dir_c).unwrap();

    fs::write(dir_a.join("a.conf"), "a\n").unwrap();
    fs::write(dir_b.join("b.conf"), "b\n").unwrap();
    fs::write(dir_c.join("c.conf"), "c\n").unwrap();

    let toml_v1 = r#"[grp_a]
os-nux = "~/.config/app_a"
os-mac = "~/.config/app_a"
os-win = "~/.config/app_a"
files = "*"

[grp_b]
os-nux = "~/.config/app_b"
os-mac = "~/.config/app_b"
os-win = "~/.config/app_b"
files = "*"

[grp_c]
os-nux = "~/.config/app_c"
os-mac = "~/.config/app_c"
os-win = "~/.config/app_c"
files = "*"
"#;
    fs::write(sandbox.repo_dir.join("dotler.toml"), toml_v1).unwrap();

    let imp_out = sandbox.cmd().args(["import", "-y"]).output().unwrap();
    assert_eq!(imp_out.status.code(), Some(0));

    // Exclude all three files so each becomes an orphan in its respective group
    let toml_v2 = r#"[grp_a]
os-nux = "~/.config/app_a"
os-mac = "~/.config/app_a"
os-win = "~/.config/app_a"
files = "!*"

[grp_b]
os-nux = "~/.config/app_b"
os-mac = "~/.config/app_b"
os-win = "~/.config/app_b"
files = "!*"

[grp_c]
os-nux = "~/.config/app_c"
os-mac = "~/.config/app_c"
os-win = "~/.config/app_c"
files = "!*"
"#;
    fs::write(sandbox.repo_dir.join("dotler.toml"), toml_v2).unwrap();

    // Run `dotler tidy grp_a grp_b` with NO --purge flag (must keep OS files and filter both groups)
    let tidy_out = sandbox
        .cmd()
        .args(["tidy", "grp_a", "grp_b", "--json"])
        .output()
        .unwrap();
    assert_eq!(tidy_out.status.code(), Some(0));

    let parsed: Value = serde_json::from_slice(&tidy_out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    let kept = parsed["data"]["untracked_kept_orphans"].as_array().unwrap();
    let removed = parsed["data"]["removed_os_orphans"].as_array().unwrap();
    assert_eq!(
        kept.len(),
        2,
        "Both grp_a and grp_b orphans must be untracked while preserving OS files by default"
    );
    assert_eq!(removed.len(), 0);

    // OS files must remain intact under default behavior
    assert!(dir_a.join("a.conf").is_file());
    assert!(dir_b.join("b.conf").is_file());
    assert!(dir_c.join("c.conf").is_file());

    // grp_c was NOT passed to tidy, so running `tidy grp_c --purge` now must find and delete c.conf
    let tidy_c = sandbox
        .cmd()
        .args(["tidy", "grp_c", "--purge", "--json"])
        .output()
        .unwrap();
    assert_eq!(tidy_c.status.code(), Some(0));
    let parsed_c: Value = serde_json::from_slice(&tidy_c.stdout).unwrap();
    assert_eq!(
        parsed_c["data"]["removed_os_orphans"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(!dir_c.join("c.conf").exists());
}

#[test]
fn test_e2e_vault_rotate_rotates_all_matching_registered_repos() {
    let sandbox = E2eSandbox::new();

    let repo_personal = sandbox.home_dir.join("personal-dots");
    let repo_work = sandbox.home_dir.join("work-dots");
    let repo_other = sandbox.home_dir.join("other-dots");
    let repo_plain = sandbox.home_dir.join("plain-dots");

    for (dir, label) in [
        (&repo_personal, "personal"),
        (&repo_work, "work"),
        (&repo_other, "other"),
        (&repo_plain, "plain"),
    ] {
        fs::create_dir_all(dir).unwrap();
        let out = sandbox
            .cmd()
            .current_dir(dir)
            .args(["init", "--label", label])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }

    // Initialize personal and work with shared_old_pass, and other with separate_pass
    for (dir, pass) in [
        (&repo_personal, "shared_old_pass_123"),
        (&repo_work, "shared_old_pass_123"),
        (&repo_other, "separate_foreign_pass_456"),
    ] {
        let mut child = sandbox
            .cmd()
            .current_dir(dir)
            .args(["vault", "init", "--password-stdin"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        if let Some(mut stdin) = child.stdin.take() {
            writeln!(stdin, "{pass}").unwrap();
        }
        let out = child.wait_with_output().unwrap();
        assert_eq!(out.status.code(), Some(0));
    }

    let other_before = fs::read_to_string(repo_other.join("dotler.toml")).unwrap();

    // Run `dotler vault rotate password` from outside all repo directories (`home_dir`)
    let mut rotate_child = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "shared_old_pass_123")
        .current_dir(&sandbox.home_dir)
        .args(["vault", "rotate", "password", "--password-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = rotate_child.stdin.take() {
        writeln!(stdin, "shared_new_pass_789").unwrap();
    }
    let rotate_out = rotate_child.wait_with_output().unwrap();
    assert_eq!(
        rotate_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rotate_out.stderr)
    );

    let parsed: Value = serde_json::from_slice(&rotate_out.stdout).unwrap();
    assert_eq!(parsed["ok"], true);
    assert_eq!(parsed["command"], "vault rotate password");
    assert_eq!(
        parsed["data"]["rotated_repos"],
        serde_json::json!(["personal", "work"])
    );
    assert_eq!(
        parsed["data"]["skipped_repos"],
        serde_json::json!(["other", "plain"])
    );

    // `other` repo with separate password must be byte-for-byte untouched
    let other_after = fs::read_to_string(repo_other.join("dotler.toml")).unwrap();
    assert_eq!(other_before, other_after);

    // Subsequent rotation using `shared_new_pass_789` must succeed on both `personal` and `work`
    let mut rotate_child2 = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "shared_new_pass_789")
        .current_dir(&sandbox.home_dir)
        .args(["vault", "rotate", "password", "--password-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = rotate_child2.stdin.take() {
        writeln!(stdin, "shared_final_pass_000").unwrap();
    }
    let rotate_out2 = rotate_child2.wait_with_output().unwrap();
    assert_eq!(rotate_out2.status.code(), Some(0));
    let parsed2: Value = serde_json::from_slice(&rotate_out2.stdout).unwrap();
    assert_eq!(
        parsed2["data"]["rotated_repos"],
        serde_json::json!(["personal", "work"])
    );
}

#[test]
fn test_e2e_ancestor_dotler_toml_detection_and_vault_init_with_encrypt_rule() {
    let sandbox = E2eSandbox::new();

    // 1. Initialize repository
    let init_out = sandbox.cmd().args(["init", "--json"]).output().unwrap();
    assert_eq!(init_out.status.code(), Some(0));

    // 2. Write dotler.toml with `enc` BEFORE `dotler vault init`
    let toml_with_enc = r#"[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = """
secret.txt enc
"""
"#;
    fs::write(sandbox.repo_dir.join("dotler.toml"), toml_with_enc).unwrap();
    fs::write(sandbox.home_dir.join("secret.txt"), "top-secret\n").unwrap();

    // 3. Running `dotler import` before `dotler vault init` must fail with code 2 and hint 'dotler vault init'
    let subdir = sandbox.repo_dir.join("shell").join("nested");
    fs::create_dir_all(&subdir).unwrap();

    let import_before_vault = sandbox
        .cmd()
        .current_dir(&subdir)
        .args(["import", "--json"])
        .output()
        .unwrap();
    assert_eq!(import_before_vault.status.code(), Some(2));
    let err_json: Value = serde_json::from_slice(&import_before_vault.stdout).unwrap();
    assert!(
        err_json["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("dotler vault init"),
        "hint must instruct user to run 'dotler vault init': {err_json}"
    );

    // 4. Running `dotler vault init` from nested subdirectory must detect ancestor dotler.toml
    //    AND succeed even though `encrypt` rule is already in dotler.toml!
    let mut vault_child = sandbox
        .cmd()
        .current_dir(&subdir)
        .args(["vault", "init", "--password-stdin", "--json"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = vault_child.stdin.take() {
        writeln!(stdin, "ancestor_vault_pass_123").unwrap();
    }
    let vault_out = vault_child.wait_with_output().unwrap();
    assert_eq!(
        vault_out.status.code(),
        Some(0),
        "vault init must succeed when encrypt rule is already present: {}",
        String::from_utf8_lossy(&vault_out.stdout)
    );

    // 5. Running `dotler import` from nested subdirectory now succeeds using ancestor dotler.toml
    let import_after = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "ancestor_vault_pass_123")
        .current_dir(&subdir)
        .args(["import", "--json"])
        .output()
        .unwrap();
    assert_eq!(import_after.status.code(), Some(0));
    assert!(
        sandbox
            .repo_dir
            .join("shell")
            .join("secret.txt.dotler.enc")
            .is_file()
    );
}

#[test]
fn test_e2e_vault_hint_and_use_keyring_optout() {
    let sandbox = E2eSandbox::new();

    // 1. Initialize repo and set `use_keyring = false` in local config.toml
    let init_out = sandbox.cmd().args(["init", "--json"]).output().unwrap();
    assert_eq!(init_out.status.code(), Some(0));

    let config_toml_path = sandbox.dotler_dir.join("config.toml");
    let config_raw = fs::read_to_string(&config_toml_path).unwrap();
    assert!(config_raw.contains(
        "# Priority-ordered device profile names for path matching\ndefault_devices = [\"default\"]"
    ));
    assert!(
        config_raw
            .contains("# Default repository label used when --repo is omitted\ndefault_repo = ")
    );
    assert!(config_raw.contains(
        "# Persistent passphrase store backend (\"keyring\", \"file\", or \"none\")\nkey_store = \"keyring\""
    ));
    assert!(config_raw.contains(
        "# Optional read-only external passphrase file path\n# password_file = \"~/.secrets/dotler.pass\""
    ));
    assert!(
        config_raw.contains("# Registered dotfile repositories (<label> = \"~/path\")\n[repos]")
    );
    let updated_config = config_raw.replace("key_store = \"keyring\"", "use_keyring = false");
    fs::write(&config_toml_path, updated_config).unwrap();

    // 2. Initialize vault with `--hint`
    let mut vault_init = sandbox
        .cmd()
        .args([
            "vault",
            "init",
            "--hint",
            "first pet name",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = vault_init.stdin.take() {
        writeln!(stdin, "pass_init_111").unwrap();
    }
    let vault_init_out = vault_init.wait_with_output().unwrap();
    assert_eq!(vault_init_out.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&vault_init_out.stdout).unwrap();
    let mnemonic = init_json["data"]["mnemonic"].as_str().unwrap().to_string();

    let dotler_toml = fs::read_to_string(sandbox.repo_dir.join("dotler.toml")).unwrap();
    assert!(
        dotler_toml.contains("vault_hint = \"first pet name\""),
        "dotler.toml should contain initial vault_hint: {dotler_toml}"
    );
    let banner_end = dotler_toml
        .find("# ──────────────────────────────────────────────────────────────────")
        .unwrap();
    let vault_id_pos = dotler_toml.find("vault_id = ").unwrap();
    let bash_comment_pos = dotler_toml.find("# [bash]").unwrap();
    assert!(
        banner_end < vault_id_pos && vault_id_pos < bash_comment_pos,
        "vault root keys must be inserted right below header comment banner and above group comments: {dotler_toml}"
    );

    // 3. Rotate passphrase with `--hint` updated
    let mut rotate_child = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "pass_init_111")
        .args([
            "vault",
            "rotate",
            "password",
            "--hint",
            "second pet name",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = rotate_child.stdin.take() {
        writeln!(stdin, "pass_rot_222").unwrap();
    }
    let rotate_out = rotate_child.wait_with_output().unwrap();
    assert_eq!(rotate_out.status.code(), Some(0));

    let dotler_toml_after_rotate =
        fs::read_to_string(sandbox.repo_dir.join("dotler.toml")).unwrap();
    assert!(
        dotler_toml_after_rotate.contains("vault_hint = \"second pet name\""),
        "dotler.toml should contain updated vault_hint: {dotler_toml_after_rotate}"
    );

    // 4. Recover vault with `--hint` updated
    let mut recover_child = sandbox
        .cmd()
        .args([
            "vault",
            "recover",
            "--mnemonic",
            &mnemonic,
            "--hint",
            "recovered hint",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = recover_child.stdin.take() {
        writeln!(stdin, "pass_rec_333").unwrap();
    }
    let recover_out = recover_child.wait_with_output().unwrap();
    assert_eq!(recover_out.status.code(), Some(0));

    let dotler_toml_after_recover =
        fs::read_to_string(sandbox.repo_dir.join("dotler.toml")).unwrap();
    assert!(
        dotler_toml_after_recover.contains("vault_hint = \"recovered hint\""),
        "dotler.toml should contain recovered vault_hint: {dotler_toml_after_recover}"
    );

    // Ensure local config still has use_keyring = false
    let final_local_cfg = fs::read_to_string(&config_toml_path).unwrap();
    assert!(final_local_cfg.contains("use_keyring = false"));

    // 5. `dotler init` on an already-vault-initialized repo with `use_keyring = false`
    //    must succeed non-interactively without requiring any passphrase.
    let reinit_out = sandbox.cmd().args(["init", "--json"]).output().unwrap();
    assert_eq!(
        reinit_out.status.code(),
        Some(0),
        "dotler init with use_keyring=false must not require vault passphrase: {}",
        String::from_utf8_lossy(&reinit_out.stdout)
    );

    // 6. `dotler vault init` on an already-initialized repo with `use_keyring = false`
    //    must fail with exit code 2 even when DOTLER_PASSPHRASE is set.
    let vault_reinit = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "pass_rec_333")
        .args(["vault", "init", "--json"])
        .output()
        .unwrap();
    assert_eq!(vault_reinit.status.code(), Some(2));

    // 7. `dotler vault ls --json` must report use_keyring=false and keyring_status=disabled
    let ls_out = sandbox
        .cmd()
        .args(["vault", "ls", "--json"])
        .output()
        .unwrap();
    assert_eq!(ls_out.status.code(), Some(0));
    let ls_json: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    assert_eq!(ls_json["data"]["use_keyring"], false);
    assert_eq!(ls_json["data"]["repos"][0]["keyring_status"], "disabled");

    // 8. `dotler vault rotate password` JSON report must have keyring_updated=false
    let rotate_json: Value = serde_json::from_slice(&rotate_out.stdout).unwrap();
    assert_eq!(rotate_json["data"]["keyring_updated"], false);

    // 9. `dotler vault recover` with DOTLER_PASSPHRASE exported but without `--password-stdin`
    //    must fail with `--password-stdin` hint instead of adopting DOTLER_PASSPHRASE.
    let rec_json: Value = serde_json::from_slice(&recover_out.stdout).unwrap();
    let new_mnemonic = rec_json["data"]["new_mnemonic"]
        .as_str()
        .unwrap()
        .to_string();
    let recover_no_stdin = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "stale_shell_secret")
        .args(["vault", "recover", "--mnemonic", &new_mnemonic, "--json"])
        .output()
        .unwrap();
    assert_eq!(recover_no_stdin.status.code(), Some(4));
    let rec_err: Value = serde_json::from_slice(&recover_no_stdin.stdout).unwrap();
    assert!(
        rec_err["hint"]
            .as_str()
            .unwrap_or_default()
            .contains("--password-stdin"),
        "expected --password-stdin hint: {rec_err}"
    );

    // 10. `dotler vault from file` re-keying with distinct passphrases under `use_keyring = false`
    //     succeeds via DOTLER_PASSPHRASE (current) + --password-stdin (imported), and
    //     missing passphrase on `dotler import` reports a `use_keyring = false` hint.
    let repo_other = sandbox.home_dir.join("other-vault-repo");
    fs::create_dir_all(&repo_other).unwrap();
    assert_eq!(
        sandbox
            .cmd()
            .current_dir(&repo_other)
            .args(["init", "--label", "other", "--json"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );
    let init_other = sandbox
        .cmd()
        .current_dir(&repo_other)
        .env("DOTLER_PASSPHRASE", "other_vault_pass_999")
        .args(["vault", "init", "--json"])
        .output()
        .unwrap();
    assert_eq!(init_other.status.code(), Some(0));

    let mut primary_toml = fs::read_to_string(sandbox.repo_dir.join("dotler.toml")).unwrap();
    primary_toml.push_str(
        "\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"secret.env enc\"\n",
    );
    fs::write(sandbox.repo_dir.join("dotler.toml"), primary_toml).unwrap();
    fs::write(sandbox.home_dir.join("secret.env"), b"KEY=optout\n").unwrap();

    // Missing passphrase on `dotler import` must report `use_keyring = false` (not `dotler vault init`)
    let locked_imp = sandbox
        .cmd()
        .args(["import", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(locked_imp.status.code(), Some(4));
    let locked_json: Value = serde_json::from_slice(&locked_imp.stdout).unwrap();
    let locked_hint = locked_json["hint"].as_str().unwrap_or_default();
    assert!(
        locked_hint.contains("use_keyring = false") && !locked_hint.contains("dotler vault init"),
        "unexpected locked hint: {locked_json}"
    );

    assert_eq!(
        sandbox
            .cmd()
            .env("DOTLER_PASSPHRASE", "pass_rec_333")
            .args(["import", "-y", "--json"])
            .output()
            .unwrap()
            .status
            .code(),
        Some(0)
    );

    let mut from_child = sandbox
        .cmd()
        .env("DOTLER_PASSPHRASE", "pass_rec_333")
        .args([
            "vault",
            "from",
            "file",
            "other",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = from_child.stdin.take() {
        writeln!(stdin, "other_vault_pass_999").unwrap();
    }
    let from_out = from_child.wait_with_output().unwrap();
    assert_eq!(
        from_out.status.code(),
        Some(0),
        "vault from rekeying under use_keyring=false failed: {}",
        String::from_utf8_lossy(&from_out.stderr)
    );
    let from_json: Value = serde_json::from_slice(&from_out.stdout).unwrap();
    assert_eq!(from_json["data"]["rekeyed_files"], 1);
}

#[test]
fn test_e2e_vault_rotate_recovery_and_rotate_key_full_lifecycle() {
    let sandbox = E2eSandbox::new();

    let repo_primary = sandbox.home_dir.join("repo-primary");
    let repo_shared = sandbox.home_dir.join("repo-shared");
    let repo_other = sandbox.home_dir.join("repo-other");
    for (dir, label) in [
        (&repo_primary, "primary"),
        (&repo_shared, "shared"),
        (&repo_other, "other"),
    ] {
        fs::create_dir_all(dir).unwrap();
        let out = sandbox
            .cmd()
            .current_dir(dir)
            .args(["init", "--label", label])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }

    // Configure encrypted groups (both enc=cont and enc=full) on primary
    let secret_src_dir = sandbox.home_dir.join(".mysecrets");
    fs::create_dir_all(secret_src_dir.join("nested")).unwrap();
    fs::write(secret_src_dir.join("token.env"), b"API_TOKEN=v1_secret\n").unwrap();
    fs::write(
        secret_src_dir.join("nested/client.key"),
        b"PRIVATE_KEY=full_enc_secret\n",
    )
    .unwrap();
    fs::write(
        repo_primary.join("dotler.toml"),
        "[sec]\nos-nux = \"~/.mysecrets\"\nos-mac = \"~/.mysecrets\"\nos-win = \"~/.mysecrets\"\nfiles = \"\"\"\ntoken.env enc\nnested/* enc=full\n\"\"\"\n",
    )
    .unwrap();

    // Initialize vault on primary, share with shared via `vault from file`, and create distinct vault on other
    let init_primary = sandbox
        .cmd()
        .current_dir(&repo_primary)
        .env("DOTLER_PASSPHRASE", "pass_v1")
        .args(["vault", "init", "--hint", "v1-hint", "--json"])
        .output()
        .unwrap();
    assert_eq!(init_primary.status.code(), Some(0));
    let init_json: Value = serde_json::from_slice(&init_primary.stdout).unwrap();
    let orig_vid = init_json["data"]["vault_id"].as_str().unwrap().to_string();
    let orig_mnemonic = init_json["data"]["mnemonic"].as_str().unwrap().to_string();

    let from_shared = sandbox
        .cmd()
        .current_dir(&repo_shared)
        .env("DOTLER_PASSPHRASE", "pass_v1")
        .args(["vault", "from", "file", "primary", "--json"])
        .output()
        .unwrap();
    assert_eq!(from_shared.status.code(), Some(0));

    let init_other = sandbox
        .cmd()
        .current_dir(&repo_other)
        .env("DOTLER_PASSPHRASE", "pass_v1")
        .args(["vault", "init", "--json"])
        .output()
        .unwrap();
    assert_eq!(init_other.status.code(), Some(0));
    let other_before = fs::read_to_string(repo_other.join("dotler.toml")).unwrap();

    // Import encrypted files into primary
    let import_out = sandbox
        .cmd()
        .current_dir(&repo_primary)
        .env("DOTLER_PASSPHRASE", "pass_v1")
        .args(["import", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(import_out.status.code(), Some(0));
    let enc_before = fs::read(repo_primary.join("sec/token.env.dotler.enc")).unwrap();

    // 1. Rotate recovery mnemonic across repos sharing orig_vid without re-encrypting files
    let rot_rec_out = sandbox
        .cmd()
        .current_dir(&repo_primary)
        .env("DOTLER_PASSPHRASE", "pass_v1")
        .args(["vault", "rotate", "recovery", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        rot_rec_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rot_rec_out.stderr)
    );
    let rot_rec_json: Value = serde_json::from_slice(&rot_rec_out.stdout).unwrap();
    assert_eq!(rot_rec_json["ok"], true);
    assert_eq!(rot_rec_json["command"], "vault rotate recovery");
    assert_eq!(rot_rec_json["data"]["status"], "recovery_rotated");
    assert_eq!(rot_rec_json["data"]["vault_id"], orig_vid);
    assert_eq!(
        rot_rec_json["data"]["rotated_repos"],
        serde_json::json!(["primary", "shared"])
    );
    assert_eq!(
        rot_rec_json["data"]["skipped_repos"],
        serde_json::json!(["other"])
    );
    let rotated_mnemonic = rot_rec_json["data"]["new_mnemonic"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(rotated_mnemonic, orig_mnemonic);
    assert_eq!(
        fs::read(repo_primary.join("sec/token.env.dotler.enc")).unwrap(),
        enc_before,
        "rotate recovery must not modify encrypted files"
    );
    assert_eq!(
        fs::read_to_string(repo_other.join("dotler.toml")).unwrap(),
        other_before,
        "unrelated vault_id repo must be untouched"
    );

    // Old mnemonic must be rejected on shared repo
    let mut bad_recover = sandbox
        .cmd()
        .current_dir(&repo_shared)
        .args([
            "vault",
            "recover",
            "--mnemonic",
            &orig_mnemonic,
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = bad_recover.stdin.take() {
        writeln!(stdin, "should_fail").unwrap();
    }
    assert_eq!(
        bad_recover.wait_with_output().unwrap().status.code(),
        Some(4)
    );

    // 2. Rotate master key across repos sharing orig_vid (re-keying .dotler.enc and .dotler.fenc)
    let mut rot_key_child = sandbox
        .cmd()
        .current_dir(&repo_primary)
        .env("DOTLER_PASSPHRASE", "pass_v1")
        .args([
            "vault",
            "rotate",
            "key",
            "--hint",
            "v2-key-hint",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    if let Some(mut stdin) = rot_key_child.stdin.take() {
        writeln!(stdin, "pass_v2_new_master").unwrap();
    }
    let rot_key_out = rot_key_child.wait_with_output().unwrap();
    assert_eq!(
        rot_key_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&rot_key_out.stderr)
    );
    let rot_key_json: Value = serde_json::from_slice(&rot_key_out.stdout).unwrap();
    assert_eq!(rot_key_json["ok"], true);
    assert_eq!(rot_key_json["command"], "vault rotate key");
    assert_eq!(rot_key_json["data"]["status"], "key_rotated");
    assert_eq!(rot_key_json["data"]["old_vault_id"], orig_vid);
    let new_vid = rot_key_json["data"]["vault_id"]
        .as_str()
        .unwrap()
        .to_string();
    assert_ne!(new_vid, orig_vid);
    assert_eq!(rot_key_json["data"]["rekeyed_files"], 2);
    assert_eq!(
        rot_key_json["data"]["rotated_repos"],
        serde_json::json!(["primary", "shared"])
    );
    assert_eq!(
        rot_key_json["data"]["skipped_repos"],
        serde_json::json!(["other"])
    );
    assert_eq!(rot_key_json["data"]["hint"], "v2-key-hint");

    // `check` passes and deleting local OS files + `export` restores both .dotler.enc and .dotler.fenc cleanly
    let check_out = sandbox
        .cmd()
        .current_dir(&repo_primary)
        .args(["check", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        check_out.status.code(),
        Some(0),
        "check stderr: {}",
        String::from_utf8_lossy(&check_out.stderr)
    );

    fs::remove_dir_all(&secret_src_dir).unwrap();
    let export_out = sandbox
        .cmd()
        .current_dir(&repo_primary)
        .env("DOTLER_PASSPHRASE", "pass_v2_new_master")
        .args(["export", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        export_out.status.code(),
        Some(0),
        "export stderr: {}",
        String::from_utf8_lossy(&export_out.stderr)
    );
    assert_eq!(
        fs::read(secret_src_dir.join("token.env")).unwrap(),
        b"API_TOKEN=v1_secret\n"
    );
    assert_eq!(
        fs::read(secret_src_dir.join("nested/client.key")).unwrap(),
        b"PRIVATE_KEY=full_enc_secret\n"
    );
}

#[test]
fn test_e2e_key_store_file_headless_multi_vault_and_permissions() {
    let sandbox = E2eSandbox::new();
    let repo_pub = sandbox.home_dir.join("repo_file_pub");
    let repo_priv = sandbox.home_dir.join("repo_file_priv");
    fs::create_dir_all(&repo_pub).unwrap();
    fs::create_dir_all(&repo_priv).unwrap();

    // 1. Initialize two repositories and opt in to `key_store = "file"` in config.toml
    for (label, dir) in [("pub", &repo_pub), ("priv", &repo_priv)] {
        let out = sandbox
            .cmd()
            .current_dir(dir)
            .args(["init", "--label", label, "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(0));
    }

    let config_toml_path = sandbox.dotler_dir.join("config.toml");
    let cfg_raw = fs::read_to_string(&config_toml_path).unwrap();
    fs::write(
        &config_toml_path,
        cfg_raw.replace("key_store = \"keyring\"", "key_store = \"file\""),
    )
    .unwrap();

    // 2. Initialize vaults with distinct passphrases (no OS keyring or env vars required afterward)
    for (dir, pass) in [
        (&repo_pub, "file_pub_pass_111"),
        (&repo_priv, "file_priv_pass_222"),
    ] {
        let mut child = sandbox
            .cmd()
            .current_dir(dir)
            .env_remove("DOTLER_MOCK_KEYRING")
            .env_remove("DOTLER_PASSPHRASE")
            .args(["vault", "init", "--password-stdin", "--json"])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        writeln!(child.stdin.take().unwrap(), "{pass}").unwrap();
        let out = child.wait_with_output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(0),
            "vault init stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    // Verify ~/.config/dotler/keys.toml exists with strict 0600 permissions
    let keys_file = sandbox.dotler_dir.join("keys.toml");
    assert!(
        keys_file.is_file(),
        "keys.toml must be created under ~/.config/dotler"
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(&keys_file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "keys.toml must have 0600 permissions");
    }

    // 3. `vault ls --json` reports `key_store = "file"` and `vault_slot` for both independent vaults
    let ls_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args(["vault", "ls", "--json"])
        .output()
        .unwrap();
    assert_eq!(ls_out.status.code(), Some(0));
    let ls_json: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    assert_eq!(ls_json["data"]["key_store"], "file");
    assert_eq!(ls_json["data"]["use_keyring"], false);
    assert_eq!(ls_json["data"]["default_slot_set"], true);
    let repos = ls_json["data"]["repos"].as_array().unwrap();
    assert_eq!(repos.len(), 2);
    for entry in repos {
        assert_eq!(entry["keyring_status"], "vault_slot");
    }

    // 4. Configure encrypted files and verify zero-prompt import & export without env vars or keyring
    let secret_dir = sandbox.home_dir.join("file_store_secrets");
    fs::create_dir_all(&secret_dir).unwrap();
    fs::write(secret_dir.join("api.key"), "TOKEN=headless_file_store\n").unwrap();
    let manifest_path = repo_priv.join("dotler.toml");
    let mut manifest = fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str(
        "\n[sec]\nos-nux = \"~/file_store_secrets\"\nos-mac = \"~/file_store_secrets\"\nos-win = \"~/file_store_secrets\"\nfiles = \"api.key enc\"\n",
    );
    fs::write(&manifest_path, manifest).unwrap();

    let imp_out = sandbox
        .cmd()
        .current_dir(&repo_priv)
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args(["import", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        imp_out.status.code(),
        Some(0),
        "import stderr: {}",
        String::from_utf8_lossy(&imp_out.stderr)
    );
    assert!(repo_priv.join("sec/api.key.dotler.enc").is_file());

    fs::remove_file(secret_dir.join("api.key")).unwrap();
    let exp_out = sandbox
        .cmd()
        .current_dir(&repo_priv)
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args(["export", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(
        exp_out.status.code(),
        Some(0),
        "export stderr: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    assert_eq!(
        fs::read_to_string(secret_dir.join("api.key")).unwrap(),
        "TOKEN=headless_file_store\n"
    );

    // 5. Rotate password updates keys.toml automatically so subsequent export works without prompt
    let mut rot_child = sandbox
        .cmd()
        .current_dir(&repo_priv)
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args([
            "vault",
            "rotate",
            "password",
            "-r",
            "priv",
            "--password-stdin",
            "--json",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    writeln!(
        rot_child.stdin.take().unwrap(),
        "file_priv_pass_rotated_333"
    )
    .unwrap();
    let rot_out = rot_child.wait_with_output().unwrap();
    assert_eq!(
        rot_out.status.code(),
        Some(0),
        "rotate stderr: {}",
        String::from_utf8_lossy(&rot_out.stderr)
    );
    let rot_json: Value = serde_json::from_slice(&rot_out.stdout).unwrap();
    assert_eq!(rot_json["data"]["keyring_updated"], true);

    fs::remove_file(secret_dir.join("api.key")).unwrap();
    let exp_after_rot = sandbox
        .cmd()
        .current_dir(&repo_priv)
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args(["export", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(exp_after_rot.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(secret_dir.join("api.key")).unwrap(),
        "TOKEN=headless_file_store\n"
    );

    // 6. Loosening keys.toml permissions to 0644 must be rejected with exit code 3 (SECURITY_BLOCKED)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&keys_file, fs::Permissions::from_mode(0o644)).unwrap();
        let blocked_out = sandbox
            .cmd()
            .current_dir(&repo_priv)
            .env_remove("DOTLER_MOCK_KEYRING")
            .env_remove("DOTLER_PASSPHRASE")
            .args(["export", "-y", "--json"])
            .output()
            .unwrap();
        assert_eq!(blocked_out.status.code(), Some(3));
        let err_json: Value = serde_json::from_slice(&blocked_out.stdout).unwrap();
        assert_eq!(err_json["error_code"], "SECURITY_BLOCKED");
    }
}

#[test]
fn test_e2e_external_password_file_cli_env_config_and_security_blocks() {
    let sandbox = E2eSandbox::new();

    // 1. Initialize repo and set key_store = "none"
    let init_out = sandbox.cmd().args(["init", "--json"]).output().unwrap();
    assert_eq!(init_out.status.code(), Some(0));
    let config_toml_path = sandbox.dotler_dir.join("config.toml");
    let cfg_raw = fs::read_to_string(&config_toml_path).unwrap();
    fs::write(
        &config_toml_path,
        cfg_raw.replace("key_store = \"keyring\"", "key_store = \"none\""),
    )
    .unwrap();

    // Prepare external 0600 password file outside the repo
    let secrets_dir = sandbox.home_dir.join(".secrets");
    fs::create_dir_all(&secrets_dir).unwrap();
    let ext_pw_file = secrets_dir.join("dotler.pass");
    fs::write(&ext_pw_file, "ext_file_pass_987\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_pw_file, fs::Permissions::from_mode(0o600)).unwrap();
    }

    // 2. Initialize vault via CLI `--password-file`
    let vinit_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args([
            "--password-file",
            ext_pw_file.to_str().unwrap(),
            "vault",
            "init",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(
        vinit_out.status.code(),
        Some(0),
        "vault init stderr: {}",
        String::from_utf8_lossy(&vinit_out.stderr)
    );
    assert!(
        !sandbox.dotler_dir.join("keys.toml").exists(),
        "key_store = none must never create keys.toml"
    );

    // Configure an encrypted file
    let src_dir = sandbox.home_dir.join("ext_pw_src");
    fs::create_dir_all(&src_dir).unwrap();
    fs::write(src_dir.join("creds.env"), "DB_PASS=super_secret\n").unwrap();
    let manifest_path = sandbox.repo_dir.join("dotler.toml");
    let mut manifest = fs::read_to_string(&manifest_path).unwrap();
    manifest.push_str(
        "\n[creds]\nos-nux = \"~/ext_pw_src\"\nos-mac = \"~/ext_pw_src\"\nos-win = \"~/ext_pw_src\"\nfiles = \"creds.env enc\"\n",
    );
    fs::write(&manifest_path, manifest).unwrap();

    // 3. Import via CLI `--password-file`
    let imp_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args([
            "--password-file",
            ext_pw_file.to_str().unwrap(),
            "import",
            "-y",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(imp_out.status.code(), Some(0));

    // 4. Export via DOTLER_PASSPHRASE_FILE environment variable
    fs::remove_file(src_dir.join("creds.env")).unwrap();
    let exp_env_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .env("DOTLER_PASSPHRASE_FILE", &ext_pw_file)
        .args(["export", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(exp_env_out.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(src_dir.join("creds.env")).unwrap(),
        "DB_PASS=super_secret\n"
    );

    // 5. Configure `password_file = "~/.secrets/dotler.pass"` in config.toml and verify `vault ls` + `export`
    let cfg_with_pw = fs::read_to_string(&config_toml_path).unwrap().replace(
        "# password_file = \"~/.secrets/dotler.pass\"",
        "password_file = \"~/.secrets/dotler.pass\"",
    );
    fs::write(&config_toml_path, cfg_with_pw).unwrap();

    let ls_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args(["vault", "ls", "--json"])
        .output()
        .unwrap();
    assert_eq!(ls_out.status.code(), Some(0));
    let ls_json: Value = serde_json::from_slice(&ls_out.stdout).unwrap();
    assert_eq!(ls_json["data"]["key_store"], "none");
    assert_eq!(ls_json["data"]["password_file"], "~/.secrets/dotler.pass");
    assert_eq!(
        ls_json["data"]["repos"][0]["keyring_status"],
        "password_file"
    );

    fs::remove_file(src_dir.join("creds.env")).unwrap();
    let exp_cfg_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args(["export", "-y", "--json"])
        .output()
        .unwrap();
    assert_eq!(exp_cfg_out.status.code(), Some(0));
    assert_eq!(
        fs::read_to_string(src_dir.join("creds.env")).unwrap(),
        "DB_PASS=super_secret\n"
    );

    // 6. Security checks: password file inside dotfile repo -> exit code 3 (SECURITY_BLOCKED)
    let repo_pw_file = sandbox.repo_dir.join("leak.pass");
    fs::write(&repo_pw_file, "ext_file_pass_987\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&repo_pw_file, fs::Permissions::from_mode(0o600)).unwrap();
    }
    let inside_repo_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args([
            "--password-file",
            repo_pw_file.to_str().unwrap(),
            "export",
            "-y",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(inside_repo_out.status.code(), Some(3));
    let inside_json: Value = serde_json::from_slice(&inside_repo_out.stdout).unwrap();
    assert_eq!(inside_json["error_code"], "SECURITY_BLOCKED");

    // 7. Security check: insecure 0644 permissions -> exit code 3 (SECURITY_BLOCKED)
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ext_pw_file, fs::Permissions::from_mode(0o644)).unwrap();
        let bad_perm_out = sandbox
            .cmd()
            .env_remove("DOTLER_MOCK_KEYRING")
            .env_remove("DOTLER_PASSPHRASE")
            .args([
                "--password-file",
                ext_pw_file.to_str().unwrap(),
                "export",
                "-y",
                "--json",
            ])
            .output()
            .unwrap();
        assert_eq!(bad_perm_out.status.code(), Some(3));
        let perm_json: Value = serde_json::from_slice(&bad_perm_out.stdout).unwrap();
        assert_eq!(perm_json["error_code"], "SECURITY_BLOCKED");
    }

    // 8. Missing password file -> exit code 4 (PASSWORD_FILE_NOT_FOUND)
    let missing_out = sandbox
        .cmd()
        .env_remove("DOTLER_MOCK_KEYRING")
        .env_remove("DOTLER_PASSPHRASE")
        .args([
            "--password-file",
            secrets_dir.join("does_not_exist.pass").to_str().unwrap(),
            "export",
            "-y",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(missing_out.status.code(), Some(4));
    let missing_json: Value = serde_json::from_slice(&missing_out.stdout).unwrap();
    assert_eq!(missing_json["error_code"], "PASSWORD_FILE_NOT_FOUND");
}
