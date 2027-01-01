use super::*;
use tempfile::tempdir;

fn synced_rec(target: &str, repo: &str, group: &str, rel: &str, hash: &str) -> SyncedFileRecord {
    SyncedFileRecord {
        target_path: target.to_string(),
        repo_label: repo.to_string(),
        group_name: group.to_string(),
        relative_path: rel.to_string(),
        file_hash: hash.to_string(),
        updated_at: 1700000000,
    }
}

fn installed_rec(
    target: &str,
    url: &str,
    group: &str,
    rel: &str,
    hash: &str,
    backup: Option<&str>,
) -> InstalledFileRecord {
    InstalledFileRecord {
        target_path: target.to_string(),
        repo_url: url.to_string(),
        group_name: group.to_string(),
        relative_path: rel.to_string(),
        file_hash: hash.to_string(),
        updated_at: 1700000000,
        backup_path: backup.map(str::to_string),
    }
}

#[test]
fn test_state_db_initialization_schema_and_pragmas() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("state.db");
    let db = StateDb::open(&db_path).expect("open should succeed");
    assert!(!db_path.exists());
    assert!(db.list_synced_files(None).expect("list empty").is_empty());
    assert!(!db_path.exists());

    let record = synced_rec(
        "/home/user/.zshrc",
        "main",
        "zsh",
        ".zshrc",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    db.upsert_synced_file(&record).expect("upsert");
    assert!(db_path.exists());

    {
        let guard = db.conn.lock().unwrap();
        let conn = guard.as_ref().expect("connection initialized");
        let mode: String = conn
            .query_row("PRAGMA journal_mode;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_uppercase(), "WAL");
        let user_version: u32 = conn
            .query_row("PRAGMA user_version;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(user_version, STATE_DB_SCHEMA_VERSION);
    }
    assert_eq!(
        db.schema_version().expect("schema_version"),
        STATE_DB_SCHEMA_VERSION
    );
}

#[test]
fn test_state_db_upgrades_legacy_zero_version_and_preserves_records() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("state.db");
    {
        let raw = Connection::open(&db_path).expect("open raw sqlite");
        raw.execute_batch(
            "CREATE TABLE synced_files (
                target_path TEXT PRIMARY KEY NOT NULL, repo_label TEXT NOT NULL,
                group_name TEXT NOT NULL, relative_path TEXT NOT NULL,
                file_hash TEXT NOT NULL, updated_at INTEGER NOT NULL
            );
            INSERT INTO synced_files VALUES ('/home/user/.gitconfig', 'main', 'git', '.gitconfig', 'legacy_hash', 1700000000);
            PRAGMA user_version = 0;",
        )
        .expect("seed legacy v0 db");
    }
    let db = StateDb::open(&db_path).expect("open legacy v0 db");
    assert_eq!(
        db.schema_version().expect("schema_version"),
        STATE_DB_SCHEMA_VERSION
    );
    assert_eq!(
        db.get_synced_file("/home/user/.gitconfig")
            .unwrap()
            .unwrap()
            .file_hash,
        "legacy_hash"
    );
}

#[test]
fn test_state_db_rejects_future_unsupported_schema_version() {
    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("state.db");
    Connection::open(&db_path)
        .unwrap()
        .execute_batch("PRAGMA user_version = 2;")
        .unwrap();
    let err = match StateDb::open(&db_path) {
        Err(e) => e,
        Ok(_) => panic!("opening state.db with future user_version must fail"),
    };
    assert!(matches!(
        err,
        StateError::UnsupportedSchemaVersion { found: 2, max_supported }
            if max_supported == STATE_DB_SCHEMA_VERSION
    ));
    assert_eq!(err.exit_code(), 2);
}

#[test]
fn test_state_db_open_error_propagation_on_invalid_target() {
    let dir = tempdir().expect("tempdir");
    assert!(matches!(
        StateDb::open(dir.path()),
        Err(StateError::Sqlite(_) | StateError::Io(_))
    ));
}

#[test]
fn test_synced_files_crud() {
    let dir = tempdir().expect("tempdir");
    let db = StateDb::open(&dir.path().join("state.db")).expect("open");
    let record = synced_rec(
        "/home/user/.config/nvim/init.lua",
        "main",
        "nvim",
        "init.lua",
        "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    );
    db.upsert_synced_file(&record).expect("upsert");
    assert_eq!(
        db.get_synced_file("/home/user/.config/nvim/init.lua")
            .unwrap(),
        Some(record)
    );
    assert_eq!(db.list_synced_files(Some("main")).unwrap().len(), 1);
    assert_eq!(db.list_synced_files(Some("other")).unwrap().len(), 0);
    assert!(
        db.remove_synced_file("/home/user/.config/nvim/init.lua")
            .unwrap()
    );
    assert!(
        db.get_synced_file("/home/user/.config/nvim/init.lua")
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_installed_files_preserves_original_backup_path_on_reinstall() {
    let dir = tempdir().expect("tempdir");
    let db = StateDb::open(&dir.path().join("state.db")).expect("open");
    let backup = "/home/user/.config/dotler/backups/zshrc.bak";
    db.upsert_installed_file(&installed_rec(
        "/home/user/.zshrc",
        "https://github.com/example/dots.git",
        "zsh",
        ".zshrc",
        "hash_v1",
        Some(backup),
    ))
    .expect("initial install");
    db.upsert_installed_file(&installed_rec(
        "/home/user/.zshrc",
        "https://github.com/example/dots.git",
        "zsh",
        ".zshrc",
        "hash_v2",
        None,
    ))
    .expect("reinstall");
    let fetched = db.get_installed_file("/home/user/.zshrc").unwrap().unwrap();
    assert_eq!(fetched.file_hash, "hash_v2");
    assert_eq!(fetched.backup_path.as_deref(), Some(backup));
}

#[test]
fn test_synced_and_installed_tables_are_isolated() {
    let dir = tempdir().expect("tempdir");
    let db = StateDb::open(&dir.path().join("state.db")).expect("open");
    db.upsert_synced_file(&synced_rec(
        "/home/user/.bashrc",
        "personal",
        "bash",
        ".bashrc",
        "personal_hash",
    ))
    .unwrap();
    db.upsert_installed_file(&installed_rec(
        "/home/user/.bashrc",
        "https://github.com/community/dots.git",
        "bash",
        ".bashrc",
        "community_hash",
        Some("/home/user/.config/dotler/backups/bashrc.bak"),
    ))
    .unwrap();
    assert_eq!(
        db.get_synced_file("/home/user/.bashrc")
            .unwrap()
            .unwrap()
            .file_hash,
        "personal_hash"
    );
    assert!(
        db.remove_installed_file("/home/user/.bashrc")
            .unwrap()
            .is_some()
    );
    assert_eq!(
        db.get_synced_file("/home/user/.bashrc")
            .unwrap()
            .unwrap()
            .file_hash,
        "personal_hash"
    );
}

#[test]
fn test_find_orphaned_synced_files() {
    let dir = tempdir().expect("tempdir");
    let db = StateDb::open(&dir.path().join("state.db")).expect("open");
    for (path, repo, rel, hash) in [
        ("/home/user/active.txt", "main", "active.txt", "h1"),
        ("/home/user/orphaned.txt", "main", "orphaned.txt", "h2"),
        ("/home/user/other_repo.txt", "other", "other_repo.txt", "h3"),
    ] {
        db.upsert_synced_file(&synced_rec(path, repo, "docs", rel, hash))
            .unwrap();
    }
    let orphaned = db
        .find_orphaned_synced_files("main", &["/home/user/active.txt".to_string()])
        .unwrap();
    assert_eq!(orphaned, vec!["/home/user/orphaned.txt".to_string()]);
}

#[cfg(unix)]
#[test]
fn test_state_db_enforces_0600_permissions_and_busy_timeout() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempdir().expect("tempdir");
    let db_path = dir.path().join("state.db");
    let db = StateDb::open(&db_path).expect("open");
    db.upsert_synced_file(&synced_rec(
        "/home/user/.ssh/config",
        "main",
        "ssh",
        "config",
        "h1",
    ))
    .expect("upsert");

    let mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        mode, 0o600,
        "newly created state.db must have 0o600 permissions"
    );
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = db_path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = PathBuf::from(sidecar);
        if sidecar_path.exists() {
            let smode = fs::metadata(&sidecar_path).unwrap().permissions().mode() & 0o777;
            assert_eq!(smode, 0o600, "SQLite sidecar {suffix} must have 0o600 mode");
        }
    }

    {
        let guard = db.conn.lock().unwrap();
        let conn = guard.as_ref().expect("conn initialized");
        let busy_timeout: i64 = conn
            .query_row("PRAGMA busy_timeout;", [], |r| r.get(0))
            .unwrap();
        assert_eq!(busy_timeout, SQLITE_BUSY_TIMEOUT_MS as i64);
    }
    drop(db);

    // Pre-existing permissive 0o644 state.db must be tightened to 0o600 on reopen
    fs::set_permissions(&db_path, fs::Permissions::from_mode(0o644)).unwrap();
    let _reopened = StateDb::open(&db_path).expect("reopen");
    let tightened_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        tightened_mode, 0o600,
        "reopened state.db must be tightened to 0o600"
    );
}
