mod common;

use common::SyncTestSandbox;
use dotler::config::repo::RepoConfig;
use dotler::config::state::SyncedFileRecord;
use dotler::engine::sync::FileSyncStatus;

// ============================================================================
// Domain A: 3-Way Hash Reconciliation & Planning (`plan`)
// ============================================================================

#[test]
fn test_plan_all_synced_happy_path() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+ test.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let content = b"echo hello\n";
    sandbox.write_home_file("test.sh", content);
    sandbox.write_repo_file("shell/test.sh", content);

    let hash = blake3::hash(content).to_hex().to_string();
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sandbox
                .home_dir
                .join("test.sh")
                .to_string_lossy()
                .to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "test.sh".to_string(),
            file_hash: hash,
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let plans = engine.plan(None, &lock).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].status, FileSyncStatus::Synced);
    assert_eq!(plans[0].relative_path, "test.sh");
}

#[test]
fn test_plan_detects_modified_locally() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+ test.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let old_content = b"echo original\n";
    let new_local_content = b"echo local edit\n";
    sandbox.write_repo_file("shell/test.sh", old_content);
    sandbox.write_home_file("test.sh", new_local_content);

    let old_hash = blake3::hash(old_content).to_hex().to_string();
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sandbox
                .home_dir
                .join("test.sh")
                .to_string_lossy()
                .to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "test.sh".to_string(),
            file_hash: old_hash,
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let plans = engine.plan(None, &lock).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].status, FileSyncStatus::ModifiedLocally);
}

#[test]
fn test_plan_detects_modified_in_repo() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+ test.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let old_content = b"echo original\n";
    let new_repo_content = b"echo repo update\n";
    sandbox.write_home_file("test.sh", old_content);
    sandbox.write_repo_file("shell/test.sh", new_repo_content);

    let old_hash = blake3::hash(old_content).to_hex().to_string();
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sandbox
                .home_dir
                .join("test.sh")
                .to_string_lossy()
                .to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "test.sh".to_string(),
            file_hash: old_hash,
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let plans = engine.plan(None, &lock).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].status, FileSyncStatus::ModifiedInRepo);
}

#[test]
fn test_plan_detects_missing_locally() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+ test.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let content = b"echo hello\n";
    sandbox.write_repo_file("shell/test.sh", content);

    let hash = blake3::hash(content).to_hex().to_string();
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sandbox
                .home_dir
                .join("test.sh")
                .to_string_lossy()
                .to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "test.sh".to_string(),
            file_hash: hash,
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let plans = engine.plan(None, &lock).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].status, FileSyncStatus::MissingLocally);
}

#[test]
fn test_plan_detects_missing_in_repo() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+ test.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    let content = b"echo hello\n";
    sandbox.write_home_file("test.sh", content);

    let hash = blake3::hash(content).to_hex().to_string();
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sandbox
                .home_dir
                .join("test.sh")
                .to_string_lossy()
                .to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "test.sh".to_string(),
            file_hash: hash,
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let plans = engine.plan(None, &lock).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].status, FileSyncStatus::MissingInRepo);
}

#[test]
fn test_plan_detects_encryption_mismatch() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let (vault_cfg, vault_key) = sandbox.create_vault("correct-passphrase-1234");
    let toml = format!(
        r#"
vault_id = "{}"
password_slot = "{}"
recovery_slot = "{}"

[secret]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+e secret.txt"
"#,
        vault_cfg.vault_id, vault_cfg.password_slot, vault_cfg.recovery_slot
    );
    sandbox.write_dotler_toml(&toml);
    let config = RepoConfig::parse(&toml).unwrap();

    // Plaintext in repo, but rule requests encrypted
    sandbox.write_repo_file("secret/secret.txt", b"my-plain-secret");
    sandbox.write_home_file("secret.txt", b"my-plain-secret");

    let engine = sandbox.sync_engine(&config, Some(&vault_key));
    let plans = engine.plan(None, &lock).unwrap();

    assert_eq!(plans.len(), 1);
    assert_eq!(plans[0].status, FileSyncStatus::EncryptionMismatch);
}

#[test]
fn test_plan_detects_orphaned_synced_files() {
    let sandbox = SyncTestSandbox::new();
    let lock = sandbox.acquire_lock();

    let toml = r#"
[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = "+ new.sh"
"#;
    sandbox.write_dotler_toml(toml);
    let config = RepoConfig::parse(toml).unwrap();

    // DB has old.sh which is not in files rule
    sandbox
        .state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sandbox
                .home_dir
                .join("old.sh")
                .to_string_lossy()
                .to_string(),
            repo_label: "default".to_string(),
            group_name: "shell".to_string(),
            relative_path: "old.sh".to_string(),
            file_hash: "abcd".to_string(),
            updated_at: 1000,
        })
        .unwrap();

    let engine = sandbox.sync_engine(&config, None);
    let plans = engine.plan(None, &lock).unwrap();

    let orphan = plans.iter().find(|p| p.relative_path == "old.sh");
    assert!(orphan.is_some());
    assert_eq!(orphan.unwrap().status, FileSyncStatus::Orphaned);
}

#[test]
fn test_unicode_space_paths_and_crlf_byte_preservation_roundtrip() {
    use dotler::config::repo::OsInfo;
    use dotler::engine::sync::SyncEngine;
    use std::fs;

    let root = tempfile::tempdir().expect("create unicode tempdir");
    let home_dir = root.path().join("사용자 홈").join("My Profile");
    let dotler_dir = home_dir.join(".config").join("dotler");
    let repo_dir = home_dir.join("dotfiles");
    let app_dir = home_dir.join(".config").join("한글 앱");
    fs::create_dir_all(&dotler_dir).unwrap();
    fs::create_dir_all(&repo_dir).unwrap();
    fs::create_dir_all(&app_dir).unwrap();

    let state_db = dotler::config::state::StateDb::open(&dotler_dir.join("state.db")).unwrap();
    let lock = dotler::config::state::DotlerLock::new(dotler_dir.join("dotler.lock"))
        .acquire(
            std::time::Duration::from_millis(5000),
            std::time::Duration::from_millis(50),
        )
        .unwrap();

    let crlf_bytes = b"line1=alpha\r\nline2=beta\r\n";
    let tpl_content = format!("home={}/bin\r\n", home_dir.display());
    fs::write(app_dir.join("crlf.txt"), crlf_bytes).unwrap();
    fs::write(app_dir.join("설정.conf"), tpl_content.as_bytes()).unwrap();

    let manifest = r#"[koapp]
default = "~/.config/한글 앱"
files = """
+  crlf.txt
+t 설정.conf
"""
"#;
    let config = RepoConfig::parse(manifest).unwrap();
    let engine = SyncEngine::new(
        "default",
        &repo_dir,
        &config,
        &state_db,
        vec!["default".to_string()],
        OsInfo::detect(),
        None,
    )
    .with_home_dir(&home_dir);

    let import_plans = engine.plan(None, &lock).unwrap();
    let imp = engine.import_files(&import_plans, &lock, false).unwrap();
    assert_eq!(imp.processed, 2);

    assert_eq!(
        fs::read(repo_dir.join("koapp").join("crlf.txt")).unwrap(),
        crlf_bytes,
        "import must preserve exact CRLF byte sequence"
    );

    fs::remove_dir_all(&app_dir).unwrap();
    let export_plans = engine.plan(None, &lock).unwrap();
    let exp = engine
        .export_files(&export_plans, &lock, false, false)
        .unwrap();
    assert_eq!(exp.processed, 2);

    assert_eq!(
        fs::read(app_dir.join("crlf.txt")).unwrap(),
        crlf_bytes,
        "export must restore exact CRLF byte sequence"
    );
    let expected_tpl_repo = "home={{ $HOME }}/bin\r\n";
    let expected_tpl_os = format!(
        "home={}/bin\r\n",
        home_dir.to_string_lossy().replace('\\', "/")
    );
    assert_eq!(
        fs::read_to_string(repo_dir.join("koapp").join("설정.conf")).unwrap(),
        expected_tpl_repo,
        "import must templatize Unicode+space home path while preserving CRLF"
    );
    assert_eq!(
        fs::read_to_string(app_dir.join("설정.conf")).unwrap(),
        expected_tpl_os,
        "templated Unicode file under Unicode+space home must roundtrip cleanly"
    );
}
