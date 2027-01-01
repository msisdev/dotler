//! Unit tests for `tidy` orphan policies, cwd isolation, cancellation safety, and `--skip-encrypted`.

use std::fs;
use std::time::Duration;

use super::tests::{RejectTidyObserver, TidyTestEnv};
use super::*;
use crate::config::repo::{OsInfo, RepoConfig};
use crate::config::state::{DotlerLock, StateDb, SyncedFileRecord};
use crate::engine::check::plan;

#[test]
fn tidy_keep_on_os_vs_purge_from_os() {
    let env = TidyTestEnv::new();
    let orphan_file = env.home_dir.join("orphan.conf");
    fs::write(&orphan_file, b"keep me").unwrap();

    let toml = "[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nfiles = \"- *\"\n";
    env.record_orphan(&orphan_file, 1);
    let rep_keep = env.run(toml, None, TidyOrphanPolicy::KeepOnOs);
    assert_eq!(rep_keep.untracked_kept_orphans.len(), 1);
    assert!(orphan_file.is_file());
    assert!(env.state_db.list_synced_files(None).unwrap().is_empty());

    env.record_orphan(&orphan_file, 2);
    let rep_purge = env.run(toml, None, TidyOrphanPolicy::PurgeFromOs);
    assert_eq!(rep_purge.removed_os_orphans.len(), 1);
    assert!(!orphan_file.exists());
}

#[test]
fn tidy_prunes_empty_subdirectories_in_repo_and_os_preserving_group_roots() {
    let env = TidyTestEnv::new();
    let active_repo = env.repo_dir.join("nvim/init.lua");
    let excluded_repo = env.repo_dir.join("nvim/lua/plugins/unused/init.lua");
    fs::create_dir_all(excluded_repo.parent().unwrap()).unwrap();
    fs::write(&active_repo, b"-- init\n").unwrap();
    fs::write(&excluded_repo, b"-- unused\n").unwrap();

    let os_base = env.home_dir.join(".config/nvim");
    let orphan_os = os_base.join("lua/legacy/old.lua");
    fs::create_dir_all(orphan_os.parent().unwrap()).unwrap();
    fs::write(&orphan_os, b"-- old\n").unwrap();

    let toml = "[nvim]\nos-nux = \"~/.config/nvim\"\nos-mac = \"~/.config/nvim\"\nos-win = \"~/.config/nvim\"\nos-bsd = \"~/.config/nvim\"\nfiles = \"- *\\n+ init.lua\"\n";

    env.state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: orphan_os.to_string_lossy().to_string(),
            repo_label: "main".to_string(),
            group_name: "nvim".to_string(),
            relative_path: "lua/legacy/old.lua".to_string(),
            file_hash: "00".to_string(),
            updated_at: 1,
        })
        .unwrap();

    let rep_keep = env.run(toml, None, TidyOrphanPolicy::KeepOnOs);
    assert_eq!(rep_keep.removed_from_repo, 1);
    assert_eq!(rep_keep.untracked_kept_orphans.len(), 1);
    assert!(!excluded_repo.exists());
    assert!(!env.repo_dir.join("nvim/lua").exists());
    assert!(env.repo_dir.join("nvim").is_dir());
    assert!(active_repo.is_file());
    assert!(orphan_os.is_file());

    env.state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: orphan_os.to_string_lossy().to_string(),
            repo_label: "main".to_string(),
            group_name: "nvim".to_string(),
            relative_path: "lua/legacy/old.lua".to_string(),
            file_hash: "00".to_string(),
            updated_at: 2,
        })
        .unwrap();

    let rep_purge = env.run(toml, None, TidyOrphanPolicy::PurgeFromOs);
    assert_eq!(rep_purge.removed_os_orphans.len(), 1);
    assert!(!orphan_os.exists());
    assert!(!os_base.join("lua/legacy").exists());
    assert!(!os_base.join("lua").exists());
    assert!(os_base.is_dir());
}

#[test]
fn tidy_purge_on_cwd_group_isolates_other_projects_and_prunes_empty_subdirs() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    let project_a = tmp.path().join("project_a");
    let project_b = tmp.path().join("project_b");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(repo_dir.join("proj/nested")).unwrap();
    fs::create_dir_all(repo_dir.join("proj/old")).unwrap();
    fs::create_dir_all(&project_a).unwrap();
    fs::create_dir_all(&project_b).unwrap();

    fs::write(repo_dir.join("proj/nested/app.env"), b"KEEP=1\n").unwrap();
    fs::write(repo_dir.join("proj/old/legacy.env"), b"OLD=1\n").unwrap();

    let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let initial_toml = "[proj]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \"\"\"\n+ nested/app.env\n+ old/legacy.env\n\"\"\"\n";
    let initial_cfg = RepoConfig::parse(initial_toml).unwrap();

    // Export in project_a and project_b.
    for proj_dir in [&project_a, &project_b] {
        let eng = SyncEngine::new(
            "shared",
            &repo_dir,
            &initial_cfg,
            &state_db,
            vec![],
            OsInfo::detect(),
            None,
        )
        .with_home_dir(&home_dir)
        .with_cwd(proj_dir);
        let plans = plan(&eng, None, &lock).unwrap();
        eng.export_files(&plans, &lock, false, false).unwrap();
    }
    assert!(project_a.join("old/legacy.env").is_file());
    assert!(project_b.join("old/legacy.env").is_file());

    // Remove `old/legacy.env` from rules and run `tidy --purge` inside `project_b`.
    let updated_toml = "[proj]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \"+ nested/app.env\"\n";
    let updated_cfg = RepoConfig::parse(updated_toml).unwrap();
    let eng_b = SyncEngine::new(
        "shared",
        &repo_dir,
        &updated_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        None,
    )
    .with_home_dir(&home_dir)
    .with_cwd(&project_b);

    let rep = eng_b
        .tidy(None, &lock, TidyOrphanPolicy::PurgeFromOs, false)
        .unwrap();
    assert_eq!(rep.removed_from_repo, 1);
    assert_eq!(
        rep.removed_os_orphans,
        vec![project_b.join("old").join("legacy.env")]
    );

    // `project_b/old` was pruned cleanly while `project_b` and `project_a` remain intact.
    assert!(!project_b.join("old").exists());
    assert!(project_b.join("nested/app.env").is_file());
    assert!(project_a.join("old/legacy.env").is_file());
    assert!(
        state_db
            .get_synced_file(&project_a.join("old").join("legacy.env").to_string_lossy())
            .unwrap()
            .is_some()
    );
    assert!(
        state_db
            .get_synced_file(&project_b.join("old").join("legacy.env").to_string_lossy())
            .unwrap()
            .is_none()
    );
}

#[test]
fn tidy_cancellation_preserves_state_db_on_hierarchy_noop_reassignment() {
    let env = TidyTestEnv::new();
    let target_os = env.home_dir.join("notes").join("sleep").join("log.md");
    let excluded_repo = env.repo_dir.join("notes").join("drop.md");
    fs::create_dir_all(target_os.parent().unwrap()).unwrap();
    fs::create_dir_all(env.repo_dir.join("notes").join("sleep")).unwrap();
    fs::write(&target_os, b"sleep-log\n").unwrap();
    fs::write(
        env.repo_dir.join("notes").join("sleep").join("log.md"),
        b"sleep-log\n",
    )
    .unwrap();
    fs::write(&excluded_repo, b"drop-me\n").unwrap();

    env.state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: target_os.to_string_lossy().to_string(),
            repo_label: "main".to_string(),
            group_name: "notes".to_string(),
            relative_path: "sleep/log.md".to_string(),
            file_hash: "aa".to_string(),
            updated_at: 10,
        })
        .unwrap();

    // Add `[notes.sleep]` while `notes/sleep/log.md` is already in place (no-op file move)
    // alongside a pending `RemoveExcluded` (`drop.md`) so confirmation is triggered.
    let toml = "[notes]\nos-nux = \"~/notes\"\nos-mac = \"~/notes\"\nos-win = \"~/notes\"\nos-bsd = \"~/notes\"\nfiles = \"\"\n\n[notes.sleep]\nfiles = \"+ *\"\n";
    let repo_cfg = RepoConfig::parse(toml).unwrap();
    let engine = SyncEngine::new(
        "main",
        &env.repo_dir,
        &repo_cfg,
        &env.state_db,
        vec![],
        OsInfo::detect(),
        None,
    )
    .with_home_dir(&env.home_dir);

    let mut rej = RejectTidyObserver;
    let rep = tidy_groups_with_observer(
        &engine,
        &[],
        &env.lock,
        TidyOrphanPolicy::KeepOnOs,
        false,
        &mut rej,
    )
    .unwrap();
    assert_eq!(rep.removed_from_repo, 0);
    assert!(excluded_repo.is_file());

    // Declining confirmation must leave `state.db` completely unchanged.
    let rec = env
        .state_db
        .get_synced_file(&target_os.to_string_lossy())
        .unwrap()
        .unwrap();
    assert_eq!(rec.group_name, "notes");
    assert_eq!(rec.relative_path, "sleep/log.md");
}

#[test]
fn tidy_skip_encrypted_preserves_full_enc_orphans() {
    let env = TidyTestEnv::new();
    let pass = crate::crypto::SecretString::new("skip-fenc-orphan-pass".to_string());
    let (vcfg, vkey, _) = crate::crypto::vault::init_vault(&pass).unwrap();

    let sec_os = env.home_dir.join(".config").join("sec").join("api.key");
    fs::create_dir_all(sec_os.parent().unwrap()).unwrap();
    fs::create_dir_all(env.repo_dir.join("sec")).unwrap();
    fs::write(&sec_os, b"secret-key\n").unwrap();

    let (fname, fenc) = vkey.encrypt_full_file("api.key", b"secret-key\n").unwrap();
    fs::write(env.repo_dir.join("sec").join(&fname), fenc.to_bytes()).unwrap();
    env.state_db
        .upsert_synced_file(&SyncedFileRecord {
            target_path: sec_os.to_string_lossy().to_string(),
            repo_label: "main".to_string(),
            group_name: "sec".to_string(),
            relative_path: "api.key".to_string(),
            file_hash: "aa".to_string(),
            updated_at: 10,
        })
        .unwrap();

    // Remove the `+ee` rule so `api.key` becomes an orphan while its `.ee.dotler` remains.
    let toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~/.config/sec\"\nos-mac = \"~/.config/sec\"\nos-win = \"~/.config/sec\"\nos-bsd = \"~/.config/sec\"\nfiles = \"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let repo_cfg = RepoConfig::parse(&toml).unwrap();
    let engine = SyncEngine::new(
        "main",
        &env.repo_dir,
        &repo_cfg,
        &env.state_db,
        vec![],
        OsInfo::detect(),
        None,
    )
    .with_home_dir(&env.home_dir)
    .with_skip_encrypted(true);

    // Status plan marks it as encrypted/full-encrypted so `--skip-encrypted` filters it out.
    let plans = engine.plan(None, &env.lock).unwrap();
    assert_eq!(plans.len(), 1);
    assert!(plans[0].is_encrypted);
    assert!(plans[0].is_full_encrypted);

    // `tidy --purge --skip-encrypted` must not delete the OS file or untrack the DB record.
    let rep = engine
        .tidy(None, &env.lock, TidyOrphanPolicy::PurgeFromOs, false)
        .unwrap();
    assert!(rep.removed_os_orphans.is_empty());
    assert!(rep.untracked_kept_orphans.is_empty());
    assert!(sec_os.is_file());
    assert!(
        env.state_db
            .get_synced_file(&sec_os.to_string_lossy())
            .unwrap()
            .is_some()
    );
}
