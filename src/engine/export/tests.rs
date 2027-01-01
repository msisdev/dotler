//! Unit tests for dotfile deployment (`export`).

use std::fs;
use std::time::Duration;

use super::*;
use crate::config::repo::{OsInfo, RepoConfig};
use crate::config::state::{DotlerLock, StateDb};

#[test]
fn export_dry_run_and_conflict_guard_behave_deterministically() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(repo_dir.join("shell")).unwrap();
    fs::write(repo_dir.join("shell/.bashrc"), b"repo v1\n").unwrap();

    let repo_cfg = RepoConfig::parse(
        "[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \"+ .bashrc\"\n",
    )
    .unwrap();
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
        None,
    )
    .with_home_dir(&home_dir);

    let plans = engine.plan(None, &lock).unwrap();
    let dry = export_files(&engine, &plans, &lock, false, true).unwrap();
    assert_eq!(dry.processed, 1);
    assert!(!home_dir.join(".bashrc").exists());

    fs::write(home_dir.join(".bashrc"), b"local edit\n").unwrap();
    let plans_conflict = engine.plan(None, &lock).unwrap();
    let err = export_files(&engine, &plans_conflict, &lock, false, false).unwrap_err();
    assert_eq!(err.error_code(), "LOCAL_EDIT_CONFLICT");
}
