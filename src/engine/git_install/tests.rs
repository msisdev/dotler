//! Unit tests for WAL-backed remote installation (`git install`) and rollback (`git uninstall`).

use std::fs;
use std::path::Path;
use std::process::Command;
use std::time::Duration;

use super::*;
use crate::config::state::DotlerLock;
use crate::crypto::SecretString;
use crate::crypto::vault::init_vault;

fn create_test_bare_repo(
    dotler_toml: &str,
    files: &[(&str, &[u8])],
) -> (tempfile::TempDir, RemoteRepoUrl) {
    let tmp = tempfile::tempdir().unwrap();
    let wt = tmp.path().join("wt");
    let bare = tmp.path().join("bare.git");
    fs::create_dir_all(&wt).unwrap();
    let run = |args: &[&str], dir: &Path| {
        let st = Command::new("git")
            .args(args)
            .current_dir(dir)
            .status()
            .unwrap();
        assert!(st.success(), "git {:?} failed", args);
    };
    run(&["init", "-b", "main"], &wt);
    run(&["config", "user.name", "Tester"], &wt);
    run(&["config", "user.email", "test@dotler.dev"], &wt);
    fs::write(wt.join("dotler.toml"), dotler_toml).unwrap();
    for (rel, body) in files {
        let p = wt.join(rel);
        if let Some(parent) = p.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(p, body).unwrap();
    }
    run(&["add", "."], &wt);
    run(&["commit", "-m", "seed"], &wt);
    run(
        &[
            "clone",
            "--bare",
            wt.to_str().unwrap(),
            bare.to_str().unwrap(),
        ],
        tmp.path(),
    );
    let url = parse_url(&format!("file://{}", bare.display())).unwrap();
    (tmp, url)
}

#[test]
fn install_remote_decrypts_enc_and_enc_tpl_and_rejects_locked_vault() {
    let _mock = crate::crypto::keyring::MockKeyringGuard::new();
    unsafe {
        std::env::remove_var(crate::crypto::keyring::PASSPHRASE_ENV_VAR);
    }

    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let dotler_dir = home.join(".config").join("dotler");
    fs::create_dir_all(&dotler_dir).unwrap();
    let state = StateDb::open(&dotler_dir.join("state.db")).unwrap();
    let lock = DotlerLock::new(dotler_dir.join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let pass = SecretString::new("remote-install-pass-123".to_string());
    let (vcfg, vkey, _) = init_vault(&pass).unwrap();
    let enc_plain = vkey.encrypt_file(b"API_KEY=xyz\n").unwrap().to_bytes();
    let enc_tpl = vkey
        .encrypt_file(b"HOME_DIR={{ $HOME }}/bin\n")
        .unwrap()
        .to_bytes();

    let remote_toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"\"\"\n+e  .env\n+et .path_env\n\"\"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let (_git_tmp, url) = create_test_bare_repo(
        &remote_toml,
        &[
            ("sec/.env.e.dotler", &enc_plain),
            ("sec/.path_env.e.dotler", &enc_tpl),
        ],
    );

    // Non-interactive without keyring or passphrase must fail with VaultLocked
    let mut obs = NoopObserver;
    let locked_err = install_remote_with_options(
        &url,
        &["sec".to_string()],
        None,
        None,
        &[],
        &state,
        &lock,
        false,
        true,
        false,
        None,
        &mut obs,
    )
    .unwrap_err();
    assert_eq!(locked_err.exit_code(), 4);

    // With vault key unlocked (e.g. keyring), both `.enc` and `enc tpl` deploy as plaintext
    crate::crypto::keyring::OsKeyring::set_for_vault(&vcfg.vault_id, &pass).unwrap();
    let rep = install_remote(&url, &["sec".to_string()], None, None, &[], &state, &lock).unwrap();
    assert_eq!(rep.installed_files.len(), 2);
    assert_eq!(fs::read(home.join(".env")).unwrap(), b"API_KEY=xyz\n");
    assert_eq!(
        fs::read_to_string(home.join(".path_env")).unwrap(),
        format!(
            "HOME_DIR={}/bin\n",
            home.to_string_lossy().replace('\\', "/")
        )
    );
}

#[test]
fn install_isolates_same_second_cross_group_backups_and_uninstall_prunes_empty_dirs() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let dotler_dir = home.join(".config").join("dotler");
    fs::create_dir_all(home.join(".config/app1")).unwrap();
    fs::create_dir_all(home.join(".config/app2")).unwrap();
    fs::create_dir_all(&dotler_dir).unwrap();
    fs::write(home.join(".config/app1/config.toml"), b"app1-original\n").unwrap();
    fs::write(home.join(".config/app2/config.toml"), b"app2-original\n").unwrap();

    let state = StateDb::open(&dotler_dir.join("state.db")).unwrap();
    let lock = DotlerLock::new(dotler_dir.join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let remote_toml = r#"
[app1]
os-nux = "~/.config/app1"
os-mac = "~/.config/app1"
os-win = "~/.config/app1"
os-bsd = "~/.config/app1"
files = "+ config.toml"

[app2]
os-nux = "~/.config/app2"
os-mac = "~/.config/app2"
os-win = "~/.config/app2"
os-bsd = "~/.config/app2"
files = "+ config.toml"

[fresh]
os-nux = "~/.config/fresh"
os-mac = "~/.config/fresh"
os-win = "~/.config/fresh"
os-bsd = "~/.config/fresh"
files = "+ nested/new.conf"
"#;
    let (_git_tmp, url) = create_test_bare_repo(
        remote_toml,
        &[
            ("app1/config.toml", b"app1-remote\n"),
            ("app2/config.toml", b"app2-remote\n"),
            ("fresh/nested/new.conf", b"fresh-remote\n"),
        ],
    );

    let rep = install_remote(&url, &[], None, None, &[], &state, &lock).unwrap();
    assert_eq!(rep.installed_files.len(), 3);
    assert_eq!(rep.backed_up_files.len(), 2);
    assert_ne!(rep.backed_up_files[0], rep.backed_up_files[1]);

    let uninst = uninstall_remote(&[], &state, &lock, false).unwrap();
    assert_eq!(uninst.restored_backups.len(), 2);
    assert_eq!(uninst.removed_files.len(), 1);
    assert_eq!(
        fs::read(home.join(".config/app1/config.toml")).unwrap(),
        b"app1-original\n"
    );
    assert_eq!(
        fs::read(home.join(".config/app2/config.toml")).unwrap(),
        b"app2-original\n"
    );
    assert!(!home.join(".config/fresh/nested").exists());
    assert_eq!(
        fs::read_dir(dotler_dir.join(BACKUPS_DIR_NAME))
            .unwrap()
            .count(),
        0
    );
}

#[test]
fn install_remote_and_uninstall_support_cwd_group_and_relative_path_override() {
    let tmp = tempfile::tempdir().unwrap();
    let home = tmp.path().join("home");
    let dotler_dir = home.join(".config").join("dotler");
    let project_dir = tmp.path().join("project_outside_home");
    fs::create_dir_all(&dotler_dir).unwrap();
    fs::create_dir_all(project_dir.join("sub")).unwrap();
    fs::write(project_dir.join("sub/existing.env"), b"OLD_VAL=1\n").unwrap();

    let state = StateDb::open(&dotler_dir.join("state.db")).unwrap();
    let lock = DotlerLock::new(dotler_dir.join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let remote_toml = r#"
[proj]
os-nux = "."
os-mac = "."
os-win = "."
os-bsd = "."
files = """
+ sub/existing.env
+ fresh/nested/new.env
"""
"#;
    let (_git_tmp, url) = create_test_bare_repo(
        remote_toml,
        &[
            ("proj/sub/existing.env", b"NEW_VAL=2\n"),
            ("proj/fresh/nested/new.env", b"FRESH=1\n"),
        ],
    );

    let mut obs = NoopObserver;
    let rep = install_remote_with_cwd(
        &url,
        &["proj".to_string()],
        None,
        None,
        &[],
        &state,
        &lock,
        false,
        false,
        false,
        None,
        Some(&project_dir),
        &mut obs,
    )
    .unwrap();
    assert_eq!(rep.installed_files.len(), 2);
    assert_eq!(
        fs::read(project_dir.join("sub/existing.env")).unwrap(),
        b"NEW_VAL=2\n"
    );
    assert_eq!(
        fs::read(project_dir.join("fresh/nested/new.env")).unwrap(),
        b"FRESH=1\n"
    );

    // Escaping cwd via `-p ./../escape` must be blocked with HardBlockedPath.
    let escape_err = install_remote_with_cwd(
        &url,
        &["proj".to_string()],
        Some(Path::new("./../escape")),
        None,
        &[],
        &state,
        &lock,
        false,
        false,
        false,
        None,
        Some(&project_dir),
        &mut obs,
    )
    .unwrap_err();
    assert_eq!(escape_err.exit_code(), 3);

    // Uninstall restores backed-up file, deletes fresh file, and prunes empty nested dirs up to `project_dir`.
    let uninst = uninstall_remote(&["proj".to_string()], &state, &lock, false).unwrap();
    assert_eq!(uninst.restored_backups.len(), 1);
    assert_eq!(uninst.removed_files.len(), 1);
    assert_eq!(
        fs::read(project_dir.join("sub/existing.env")).unwrap(),
        b"OLD_VAL=1\n"
    );
    assert!(!project_dir.join("fresh").exists());
    assert!(project_dir.is_dir());

    // Explicit `-p ./override_sub` deploys relative to `cwd`.
    let rep2 = install_remote_with_cwd(
        &url,
        &["proj".to_string()],
        Some(Path::new("./override_sub")),
        None,
        &[],
        &state,
        &lock,
        false,
        false,
        false,
        None,
        Some(&project_dir),
        &mut obs,
    )
    .unwrap();
    assert_eq!(rep2.installed_files.len(), 2);
    assert_eq!(
        fs::read(project_dir.join("override_sub/sub/existing.env")).unwrap(),
        b"NEW_VAL=2\n"
    );

    // Verify uninstall prunes nested backup directories up to `backups/` root.
    let uninst2 = uninstall_remote(&["proj".to_string()], &state, &lock, false).unwrap();
    assert_eq!(uninst2.removed_files.len(), 2);
    let backups_root = dotler_dir.join(BACKUPS_DIR_NAME);
    if backups_root.exists() {
        assert_eq!(
            fs::read_dir(&backups_root).unwrap().count(),
            0,
            "backups/ must contain no leftover empty timestamp/group directories after uninstall"
        );
    }
}
