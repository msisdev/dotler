//! Unit tests for 3-way synchronization status reconciliation (`status`).

use std::fs;
use std::path::PathBuf;
use std::time::Duration;

use super::*;
use crate::config::repo::{OsInfo, RepoConfig};
use crate::config::state::{DotlerLock, StateDb};

struct PlanEnv {
    _tmp: tempfile::TempDir,
    home_dir: PathBuf,
    repo_dir: PathBuf,
    state_db: StateDb,
    lock: DotlerLockGuard,
}

impl PlanEnv {
    fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).unwrap();
        let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
        let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
            .acquire(Duration::from_millis(500), Duration::from_millis(10))
            .unwrap();
        Self {
            _tmp: tmp,
            home_dir,
            repo_dir,
            state_db,
            lock,
        }
    }

    fn run_plan(&self, toml: &str) -> Vec<FileActionPlan> {
        let repo_cfg = RepoConfig::parse(toml).unwrap();
        let engine = SyncEngine::new(
            "main",
            &self.repo_dir,
            &repo_cfg,
            &self.state_db,
            vec![],
            OsInfo::detect(),
            None,
        )
        .with_home_dir(&self.home_dir);
        plan(&engine, None, &self.lock).unwrap()
    }
}

#[test]
fn plan_is_read_only_and_idempotent() {
    let env = PlanEnv::new();
    fs::create_dir_all(env.repo_dir.join("shell")).unwrap();
    fs::write(env.home_dir.join(".bashrc"), b"export A=1\n").unwrap();
    fs::write(env.repo_dir.join("shell/.bashrc"), b"export A=1\n").unwrap();

    let toml = "[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \".bashrc\"\n";
    let plans1 = env.run_plan(toml);
    let plans2 = env.run_plan(toml);
    assert_eq!(plans1, plans2);
    assert_eq!(plans1[0].status, FileSyncStatus::Synced);
    assert!(env.state_db.list_synced_files(None).unwrap().is_empty());
}

#[test]
fn plan_handles_directory_include_and_exclude_rules_without_wildcard_suffix() {
    let env = PlanEnv::new();
    let nvim_os = env.home_dir.join(".config").join("nvim");
    fs::create_dir_all(nvim_os.join("lua").join("plugins")).unwrap();
    fs::create_dir_all(nvim_os.join("cache").join("sub")).unwrap();
    fs::create_dir_all(nvim_os.join("tmp_dir")).unwrap();
    fs::create_dir_all(env.repo_dir.join("nvim")).unwrap();

    fs::write(nvim_os.join("init.lua"), b"-- root\n").unwrap();
    fs::write(nvim_os.join("lua/core.lua"), b"-- core\n").unwrap();
    fs::write(nvim_os.join("lua/plugins/lsp.lua"), b"-- lsp\n").unwrap();
    fs::write(nvim_os.join("cache/a.txt"), b"cached a\n").unwrap();
    fs::write(nvim_os.join("cache/sub/b.txt"), b"cached b\n").unwrap();
    fs::write(nvim_os.join("tmp_dir/c.txt"), b"temp c\n").unwrap();

    let toml_exclude = "[nvim]\nos-nux = \"~/.config/nvim\"\nos-mac = \"~/.config/nvim\"\nos-win = \"~/.config/nvim\"\nfiles = \"\"\"\n*\n!cache\n!tmp_dir/\n\"\"\"\n";
    let plans1 = env.run_plan(toml_exclude);
    let rel1: Vec<&str> = plans1.iter().map(|p| p.relative_path.as_str()).collect();
    assert_eq!(
        rel1,
        vec!["init.lua", "lua/core.lua", "lua/plugins/lsp.lua"]
    );

    let toml_include_dir = "[nvim]\nos-nux = \"~/.config/nvim\"\nos-mac = \"~/.config/nvim\"\nos-win = \"~/.config/nvim\"\nfiles = \"\"\"\nlua\n!lua/plugins\n\"\"\"\n";
    let plans2 = env.run_plan(toml_include_dir);
    let rel2: Vec<&str> = plans2.iter().map(|p| p.relative_path.as_str()).collect();
    assert_eq!(rel2, vec!["lua/core.lua"]);

    let toml_nested = "[nvim]\nos-nux = \"~/.config/nvim\"\nos-mac = \"~/.config/nvim\"\nos-win = \"~/.config/nvim\"\nfiles = \"\"\"\n*\n!cache\ncache/keep.txt\n!cache/sub\n!tmp_dir/\n!lua\n\"\"\"\n";
    let plans3 = env.run_plan(toml_nested);
    let rel3: Vec<(&str, FileSyncStatus)> = plans3
        .iter()
        .map(|p| (p.relative_path.as_str(), p.status))
        .collect();
    assert_eq!(
        rel3,
        vec![
            ("cache/keep.txt", FileSyncStatus::MissingInRepo),
            ("init.lua", FileSyncStatus::ModifiedLocally),
        ]
    );

    let toml_nonexistent = "[nvim]\nos-nux = \"~/.config/nvim\"\nos-mac = \"~/.config/nvim\"\nos-win = \"~/.config/nvim\"\nfiles = \"\"\"\nnonexistent_dir\n!nonexistent_dir/sub\n\"\"\"\n";
    let plans4 = env.run_plan(toml_nonexistent);
    assert!(
        plans4.is_empty(),
        "non-existent directory with sub-rule must not be planned as a single file: {plans4:?}"
    );
}

#[test]
fn plan_in_project_cwd_skips_manifest_and_group_storage_and_scopes_db_records() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let project_a = tmp.path().join("project_a");
    let project_b = tmp.path().join("project_b");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(project_a.join("secrets")).unwrap();
    fs::create_dir_all(project_a.join("other")).unwrap();
    fs::create_dir_all(project_a.join("nested")).unwrap();
    fs::create_dir_all(&project_b).unwrap();

    fs::write(project_a.join(".env"), b"A=1\n").unwrap();
    fs::write(project_a.join("nested/app.env"), b"B=2\n").unwrap();
    fs::write(project_a.join("other/ignored_storage_file"), b"cipher\n").unwrap();
    fs::write(project_b.join(".env"), b"B_ONLY=1\n").unwrap();

    let toml = "[secrets]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \"*\"\n\n[other]\nos-nux = \"./other_target\"\nos-mac = \"./other_target\"\nos-win = \"./other_target\"\nos-bsd = \"./other_target\"\nfiles = \"*.conf\"\n";
    fs::write(project_a.join("dotler.toml"), toml).unwrap();
    let repo_cfg = RepoConfig::parse(toml).unwrap();

    let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    state_db
        .upsert_synced_file(&crate::config::state::SyncedFileRecord {
            target_path: project_a
                .join("only_in_a.env")
                .to_string_lossy()
                .to_string(),
            repo_label: "proj".to_string(),
            group_name: "secrets".to_string(),
            relative_path: "only_in_a.env".to_string(),
            file_hash: "deadbeef".to_string(),
            updated_at: 100,
        })
        .unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    // Planning in project_a ignores `dotler.toml` and group storage (`other/`), while keeping `project_a` DB record.
    let engine_a = SyncEngine::new(
        "proj",
        &project_a,
        &repo_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        None,
    )
    .with_home_dir(&home_dir)
    .with_cwd(&project_a);
    let plans_a = plan(&engine_a, Some("secrets"), &lock).unwrap();
    let rel_a: Vec<&str> = plans_a.iter().map(|p| p.relative_path.as_str()).collect();
    assert_eq!(rel_a, vec![".env", "nested/app.env", "only_in_a.env"]);

    // Planning in project_b scopes out `project_a`'s DB record (`only_in_a.env`).
    let engine_b = SyncEngine::new(
        "proj",
        &project_a,
        &repo_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        None,
    )
    .with_home_dir(&home_dir)
    .with_cwd(&project_b);
    let plans_b = plan(&engine_b, Some("secrets"), &lock).unwrap();
    let rel_b: Vec<&str> = plans_b.iter().map(|p| p.relative_path.as_str()).collect();
    assert_eq!(rel_b, vec![".env"]);
}

#[test]
fn plan_detects_dual_format_and_corrupt_ciphertext_as_encryption_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(repo_dir.join("sec")).unwrap();
    fs::write(home_dir.join("dual.env"), b"SECRET=1\n").unwrap();
    fs::write(home_dir.join("corrupt.env"), b"SECRET=2\n").unwrap();

    let pass = crate::crypto::SecretString::new("status-mismatch-pass-123".to_string());
    let (vcfg, vkey, _) = crate::crypto::vault::init_vault(&pass).unwrap();
    let enc_dual = vkey.encrypt_file(b"SECRET=1\n").unwrap().to_bytes();

    // Both expected `.dotler.enc` AND conflicting plain file exist simultaneously:
    fs::write(repo_dir.join("sec/dual.env.dotler.enc"), &enc_dual).unwrap();
    fs::write(repo_dir.join("sec/dual.env"), b"SECRET=1\n").unwrap();
    // Corrupt `.dotler.enc` while vault key is unlocked:
    fs::write(
        repo_dir.join("sec/corrupt.env.dotler.enc"),
        b"corrupt-bytes",
    )
    .unwrap();

    let toml_str = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"\"\"\ndual.env enc\ncorrupt.env enc\n\"\"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let repo_cfg = RepoConfig::parse(&toml_str).unwrap();
    let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let engine = SyncEngine::new(
        "main",
        &repo_dir,
        &repo_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        Some(&vkey),
    )
    .with_home_dir(&home_dir);

    let plans = plan(&engine, None, &lock).unwrap();
    let dual_plan = plans
        .iter()
        .find(|p| p.relative_path == "dual.env")
        .unwrap();
    assert_eq!(dual_plan.status, FileSyncStatus::EncryptionMismatch);
    let corrupt_plan = plans
        .iter()
        .find(|p| p.relative_path == "corrupt.env")
        .unwrap();
    assert_eq!(corrupt_plan.status, FileSyncStatus::EncryptionMismatch);
}

#[test]
fn is_reserved_dotler_or_git_handles_unix_and_windows_separators() {
    assert!(is_reserved_dotler_or_git(".config/dotler/config.toml"));
    assert!(is_reserved_dotler_or_git(".config\\dotler\\config.toml"));
    assert!(is_reserved_dotler_or_git("sub/.git/HEAD"));
    assert!(is_reserved_dotler_or_git("sub\\.git\\HEAD"));
    assert!(!is_reserved_dotler_or_git(".config/nvim/init.lua"));
    assert!(!is_reserved_dotler_or_git(".config\\nvim\\init.lua"));
}
