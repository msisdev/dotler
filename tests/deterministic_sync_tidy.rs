mod common;

use std::fs;

use common::SyncTestSandbox;
use dotler::config::repo::RepoConfig;
use dotler::config::state::{InstalledFileRecord, SyncedFileRecord};
use dotler::crypto::ExposeSecret;
use dotler::crypto::vault::EncryptedFile;
use dotler::engine::sync::TidyOrphanPolicy;

// ============================================================================
// Domain D: Deterministic Tidy, Table Isolation & Pruning (`tidy`)
// ============================================================================

#[test]
fn test_tidy_converts_plaintext_to_encrypted_in_place() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let (vault_cfg, vault_key) = sandbox.create_vault("tidy-key");
    let toml = format!(
        r#"
vault_id = "{}"
password_slot = "{}"
recovery_slot = "{}"

[secret]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "secret.txt enc"
"#,
        vault_cfg.vault_id, vault_cfg.password_slot, vault_cfg.recovery_slot
    );
    sandbox.write_dotler_toml(&toml);
    let config = RepoConfig::parse(&toml).unwrap();

    sandbox.write_repo_file("secret/secret.txt", b"secret-plain\n");

    let engine = sandbox.sync_engine(&config, Some(&vault_key));
    let report = engine
        .tidy(None, &lock, TidyOrphanPolicy::KeepOnOs, false)
        .unwrap();
    assert_eq!(report.encrypted_in_repo, 1);

    assert!(sandbox.read_repo_file("secret/secret.txt").is_none());
    let enc_bytes = sandbox
        .read_repo_file("secret/secret.txt.dotler.enc")
        .unwrap();
    let enc_file = EncryptedFile::from_bytes(&enc_bytes).unwrap();
    let dec = vault_key.decrypt_file(&enc_file).unwrap();
    assert_eq!(dec.expose_secret(), b"secret-plain\n");
}

#[test]
fn test_tidy_converts_encrypted_to_plaintext_in_place() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let (vault_cfg, vault_key) = sandbox.create_vault("tidy-decrypt");
    let toml = format!(
        r#"
vault_id = "{}"
password_slot = "{}"
recovery_slot = "{}"

[secret]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "secret.txt"
"#,
        vault_cfg.vault_id, vault_cfg.password_slot, vault_cfg.recovery_slot
    );
    sandbox.write_dotler_toml(&toml);
    let config = RepoConfig::parse(&toml).unwrap();

    let enc = vault_key.encrypt_file(b"secret-plain\n").unwrap();
    sandbox.write_repo_file("secret/secret.txt.dotler.enc", &enc.to_bytes());

    let engine = sandbox.sync_engine(&config, Some(&vault_key));
    let report = engine
        .tidy(None, &lock, TidyOrphanPolicy::KeepOnOs, false)
        .unwrap();
    assert_eq!(report.decrypted_in_repo, 1);

    assert!(
        sandbox
            .read_repo_file("secret/secret.txt.dotler.enc")
            .is_none()
    );
    let plain = sandbox.read_repo_file("secret/secret.txt").unwrap();
    assert_eq!(plain, b"secret-plain\n");
}

#[test]
fn test_tidy_orphan_keep_policy_preserves_os_file() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "active.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let orphan_os_path = sandbox.write_home_file("orphan.sh", b"leave-me\n");
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: orphan_os_path.to_string_lossy().to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "orphan.sh".to_string(),
            file_hash: "1234".to_string(),
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let report = engine
        .tidy(None, &lock, TidyOrphanPolicy::KeepOnOs, false)
        .unwrap();

    assert_eq!(report.untracked_kept_orphans.len(), 1);
    assert_eq!(report.removed_os_orphans.len(), 0);
    assert!(orphan_os_path.is_file());

    let record = sandbox
        .state_db
        .get_synced_file(&orphan_os_path.to_string_lossy())
        .unwrap();
    assert!(record.is_none());
}

#[test]
fn test_tidy_orphan_purge_policy_deletes_os_file() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "active.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let orphan_os_path = sandbox.write_home_file("orphan.sh", b"delete-me\n");
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: orphan_os_path.to_string_lossy().to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "orphan.sh".to_string(),
            file_hash: "1234".to_string(),
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let report = engine
        .tidy(None, &lock, TidyOrphanPolicy::PurgeFromOs, false)
        .unwrap();

    assert_eq!(report.removed_os_orphans.len(), 1);
    assert!(!orphan_os_path.exists());

    let record = sandbox
        .state_db
        .get_synced_file(&orphan_os_path.to_string_lossy())
        .unwrap();
    assert!(record.is_none());
}

#[test]
fn test_tidy_strict_physical_isolation_from_installed_files() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "active.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    sandbox
        .state_db
        .upsert_installed_file(&InstalledFileRecord {
            target_path: "/dummy/target".to_string(),
            repo_url: "https://example.com/repo.git".to_string(),
            group_name: "installed_group".to_string(),
            relative_path: "file.txt".to_string(),
            file_hash: "hash".to_string(),
            updated_at: 1000,
            backup_path: Some("/dummy/backup".to_string()),
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    engine
        .tidy(None, &lock, TidyOrphanPolicy::PurgeFromOs, false)
        .unwrap();

    let installed = sandbox
        .state_db
        .get_installed_file("/dummy/target")
        .unwrap();
    assert!(installed.is_some());
}

#[test]
fn test_tidy_prunes_empty_parent_directories_within_group_boundaries() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml_partial = r#"
[editor]
os-nux = "~/.config/editor"
os-mac = "~/.config/editor"
os-win = "~/.config/editor"
os-bsd = "~/.config/editor"
files = """
!*
lua/core/options.lua
"""
"#;
    sandbox.write_dotler_toml(toml_partial);
    let config_partial = RepoConfig::parse(toml_partial).unwrap();

    sandbox.write_repo_file("editor/lua/core/options.lua", b"-- core\n");
    sandbox.write_repo_file("editor/lua/user/plugins/alpha.lua", b"-- alpha\n");
    let os_orphan_path =
        sandbox.write_home_file(".config/editor/lua/user/plugins/alpha.lua", b"-- alpha\n");

    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: os_orphan_path.to_string_lossy().to_string(),
            repo_label: "default".to_string(),
            group_name: "editor".to_string(),
            relative_path: "lua/user/plugins/alpha.lua".to_string(),
            file_hash: "deadbeef".to_string(),
            updated_at: 1000,
        })
        .unwrap();

    let engine_partial = sandbox.sync_engine(&config_partial, None);
    let report_keep = engine_partial
        .tidy(None, &lock, TidyOrphanPolicy::KeepOnOs, false)
        .unwrap();

    assert_eq!(report_keep.removed_from_repo, 1);
    assert_eq!(report_keep.untracked_kept_orphans.len(), 1);
    assert!(!sandbox.repo_dir.join("editor/lua/user/plugins").exists());
    assert!(!sandbox.repo_dir.join("editor/lua/user").exists());
    assert!(
        sandbox
            .repo_dir
            .join("editor/lua/core/options.lua")
            .is_file()
    );
    assert!(sandbox.repo_dir.join("editor/lua").is_dir());
    assert!(sandbox.repo_dir.join("editor").is_dir());
    assert!(os_orphan_path.is_file());

    // Now exclude everything so both repo and OS group directories lose all nested files
    let toml_empty = r#"
[editor]
os-nux = "~/.config/editor"
os-mac = "~/.config/editor"
os-win = "~/.config/editor"
os-bsd = "~/.config/editor"
files = "!*"
"#;
    sandbox.write_dotler_toml(toml_empty);
    let config_empty = RepoConfig::parse(toml_empty).unwrap();

    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: os_orphan_path.to_string_lossy().to_string(),
            repo_label: "default".to_string(),
            group_name: "editor".to_string(),
            relative_path: "lua/user/plugins/alpha.lua".to_string(),
            file_hash: "deadbeef".to_string(),
            updated_at: 2000,
        })
        .unwrap();

    let engine_empty = sandbox.sync_engine(&config_empty, None);
    let report_purge = engine_empty
        .tidy(None, &lock, TidyOrphanPolicy::PurgeFromOs, false)
        .unwrap();

    assert_eq!(report_purge.removed_from_repo, 1);
    assert_eq!(report_purge.removed_os_orphans.len(), 1);
    assert!(!sandbox.repo_dir.join("editor/lua").exists());
    assert!(sandbox.repo_dir.join("editor").is_dir());

    let group_base = sandbox.home_dir.join(".config/editor");
    assert!(!os_orphan_path.exists());
    assert!(!group_base.join("lua/user/plugins").exists());
    assert!(!group_base.join("lua/user").exists());
    assert!(!group_base.join("lua").exists());
    assert!(group_base.is_dir());
}

#[test]
fn test_wildcard_tidy_prunes_locally_deleted_repo_copies_and_preserves_remote_additions() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();
    let (vault_cfg, vault_key) = sandbox.create_vault("wildcard-tidy-prune");

    let toml = format!(
        r#"
vault_id = "{}"
password_slot = "{}"
recovery_slot = "{}"

[notes]
os-nux = "~/.config/notes"
os-mac = "~/.config/notes"
os-win = "~/.config/notes"
os-bsd = "~/.config/notes"
files = "*"

[secrets]
os-nux = "~/.config/secrets"
os-mac = "~/.config/secrets"
os-win = "~/.config/secrets"
os-bsd = "~/.config/secrets"
files = "* enc"
"#,
        vault_cfg.vault_id, vault_cfg.password_slot, vault_cfg.recovery_slot
    );
    sandbox.write_dotler_toml(&toml);
    let config = RepoConfig::parse(&toml).unwrap();

    sandbox.write_home_file(".config/notes/keep.md", b"# keep\n");
    sandbox.write_home_file(".config/notes/deep/deleted.md", b"# gone\n");
    sandbox.write_home_file(".config/secrets/gone.key", b"gone-secret\n");

    let engine = sandbox.sync_engine(&config, Some(&vault_key));
    let plans = engine.plan(None, &lock).unwrap();
    assert_eq!(
        engine.import_files(&plans, &lock, false).unwrap().processed,
        3
    );

    // Delete files locally and simulate an un-exported file added from another device.
    fs::remove_file(sandbox.home_dir.join(".config/notes/deep/deleted.md")).unwrap();
    fs::remove_file(sandbox.home_dir.join(".config/secrets/gone.key")).unwrap();
    sandbox.write_repo_file("notes/remote_new.md", b"# new from remote\n");

    let tidy_report = engine
        .tidy(None, &lock, TidyOrphanPolicy::KeepOnOs, false)
        .unwrap();
    assert_eq!(tidy_report.removed_from_repo, 2);
    assert!(tidy_report.untracked_kept_orphans.is_empty());

    assert!(!sandbox.repo_dir.join("notes/deep/deleted.md").exists());
    assert!(!sandbox.repo_dir.join("notes/deep").exists());
    assert!(
        !sandbox
            .repo_dir
            .join("secrets/gone.key.dotler.enc")
            .exists()
    );
    assert!(sandbox.repo_dir.join("notes/keep.md").is_file());
    assert!(sandbox.repo_dir.join("notes/remote_new.md").is_file());

    // Subsequent export must deploy remote_new.md without resurrecting deleted files.
    let exp_plans = engine.plan(None, &lock).unwrap();
    let exp_report = engine
        .export_files(&exp_plans, &lock, false, false)
        .unwrap();
    assert_eq!(exp_report.processed, 1);
    assert!(
        sandbox
            .home_dir
            .join(".config/notes/remote_new.md")
            .is_file()
    );
    assert!(
        !sandbox
            .home_dir
            .join(".config/notes/deep/deleted.md")
            .exists()
    );
    assert!(!sandbox.home_dir.join(".config/secrets/gone.key").exists());
}

#[cfg(unix)]
#[test]
fn test_tidy_purge_blocks_symlink_boundary_escape() {
    use std::os::unix::fs::symlink;

    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let outside_dir = sandbox.root.path().join("outside_tidy_boundary");
    fs::create_dir_all(&outside_dir).unwrap();
    let outside_file = outside_dir.join("orphan.conf");
    fs::write(&outside_file, b"DO_NOT_PURGE_OUTSIDE\n").unwrap();

    let toml = r#"
[app]
os-nux = "~/.config/app"
os-mac = "~/.config/app"
os-win = "~/.config/app"
os-bsd = "~/.config/app"
files = "!*"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    // Case 1: Ancestor directory inside $HOME swapped with a symlink escaping $HOME.
    let config_dir = sandbox.home_dir.join(".config");
    fs::create_dir_all(&config_dir).unwrap();
    let app_dir = config_dir.join("app");
    symlink(&outside_dir, &app_dir).unwrap();

    let escaped_orphan = app_dir.join("orphan.conf");
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: escaped_orphan.to_string_lossy().to_string(),
            repo_label: "default".to_string(),
            group_name: "app".to_string(),
            relative_path: "orphan.conf".to_string(),
            file_hash: "deadbeef".to_string(),
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let err1 = engine
        .tidy(None, &lock, TidyOrphanPolicy::PurgeFromOs, false)
        .expect_err("tidy --purge must reject ancestor symlink escaping home boundary");
    assert_eq!(err1.exit_code(), 3);
    assert_eq!(err1.error_code(), "SECURITY_BLOCKED");
    assert_eq!(fs::read(&outside_file).unwrap(), b"DO_NOT_PURGE_OUTSIDE\n");
    assert!(
        sandbox
            .state_db
            .get_synced_file(&escaped_orphan.to_string_lossy())
            .unwrap()
            .is_some()
    );

    // Case 2: Orphan target file itself swapped with a symlink pointing outside $HOME.
    fs::remove_file(&app_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();
    symlink(&outside_file, &escaped_orphan).unwrap();

    let err2 = engine
        .tidy(None, &lock, TidyOrphanPolicy::PurgeFromOs, false)
        .expect_err("tidy --purge must reject target symlink escaping home boundary");
    assert_eq!(err2.exit_code(), 3);
    assert_eq!(err2.error_code(), "SECURITY_BLOCKED");
    assert_eq!(fs::read(&outside_file).unwrap(), b"DO_NOT_PURGE_OUTSIDE\n");
    assert!(
        sandbox
            .state_db
            .get_synced_file(&escaped_orphan.to_string_lossy())
            .unwrap()
            .is_some()
    );
}
