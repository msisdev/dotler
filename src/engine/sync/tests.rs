//! Unit tests for local dotfile collection (`import`) and synchronization engine.

use std::fs;
use std::path::Path;
use std::time::Duration;

use super::*;
use crate::config::state::DotlerLock;
use crate::crypto::ExposeSecret;
use crate::crypto::vault::EncryptedFile;
use crate::engine::observer::{CommandObserver, NoopObserver, PlanActionKind, PlanPreviewEntry};

struct RejectObserver;
impl CommandObserver for RejectObserver {
    fn confirm_plan(&mut self, _: &[PlanPreviewEntry], _: bool) -> Result<bool, EngineError> {
        Ok(false)
    }
    fn on_file_progress(&mut self, _: &str, _: &Path, _: &str, _: Option<u64>) {}
    fn finish_progress(&mut self) {}
}

#[test]
fn observer_cancellation_guarantees_zero_disk_mutation() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(repo_dir.join("shell")).unwrap();

    fs::write(home_dir.join(".bashrc"), b"local content\n").unwrap();
    fs::write(repo_dir.join("shell/.bashrc"), b"repo content\n").unwrap();

    let toml = "[shell]\nos-nux = \"~\"\nos-mac = \"~\"\nfiles = \".bashrc\"\n";
    let repo_cfg = RepoConfig::parse(toml).unwrap();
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
    let mut obs = RejectObserver;

    let imp_rep = engine
        .import_files_with_observer(&plans, &lock, false, &mut obs)
        .unwrap();
    assert_eq!(imp_rep.processed, 0);
    assert_eq!(
        fs::read(repo_dir.join("shell/.bashrc")).unwrap(),
        b"repo content\n"
    );

    let exp_rep = engine
        .export_files_with_observer(&plans, &lock, true, false, &mut obs)
        .unwrap();
    assert_eq!(exp_rep.processed, 0);
    assert_eq!(
        fs::read(home_dir.join(".bashrc")).unwrap(),
        b"local content\n"
    );
}

struct CaptureApproveObserver {
    entries: Vec<PlanPreviewEntry>,
}
impl CommandObserver for CaptureApproveObserver {
    fn confirm_plan(
        &mut self,
        entries: &[PlanPreviewEntry],
        _dry_run: bool,
    ) -> Result<bool, EngineError> {
        self.entries = entries.to_vec();
        Ok(true)
    }
    fn on_file_progress(&mut self, _: &str, _: &Path, _: &str, _: Option<u64>) {}
    fn finish_progress(&mut self) {}
}

#[test]
fn import_prunes_locally_deleted_files_and_preserves_unexported_remote_files() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    let notes_dir = home_dir.join(".config").join("notes");
    fs::create_dir_all(notes_dir.join("sub")).unwrap();
    fs::create_dir_all(repo_dir.join("notes")).unwrap();

    fs::write(notes_dir.join("keep.md"), b"keep\n").unwrap();
    fs::write(notes_dir.join("sub/old.md"), b"old\n").unwrap();

    let toml = "[notes]\nos-nux = \"~/.config/notes\"\nos-mac = \"~/.config/notes\"\nos-win = \"~/.config/notes\"\nos-bsd = \"~/.config/notes\"\nfiles = \"*\"\n";
    let repo_cfg = RepoConfig::parse(toml).unwrap();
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

    // Initial import populates repo and state.db.
    let initial_plans = engine.plan(None, &lock).unwrap();
    let initial_rep = engine.import_files(&initial_plans, &lock, false).unwrap();
    assert_eq!(initial_rep.processed, 2);

    // Locally rename sub/old.md -> sub/new.md, and add un-exported remote file in repo.
    fs::remove_file(notes_dir.join("sub/old.md")).unwrap();
    fs::write(notes_dir.join("sub/new.md"), b"new\n").unwrap();
    fs::write(repo_dir.join("notes/remote.md"), b"from another device\n").unwrap();

    let plans = engine.plan(None, &lock).unwrap();

    // Dry-run and observer rejection must not mutate repo or state.db.
    let dry_rep = engine.import_files(&plans, &lock, true).unwrap();
    assert_eq!(dry_rep.processed, 2);
    assert_eq!(dry_rep.skipped, 1);
    assert!(repo_dir.join("notes/sub/old.md").is_file());
    assert!(
        state_db
            .get_synced_file(&notes_dir.join("sub").join("old.md").to_string_lossy())
            .unwrap()
            .is_some()
    );

    let mut reject_obs = RejectObserver;
    let rej_rep = engine
        .import_files_with_observer(&plans, &lock, false, &mut reject_obs)
        .unwrap();
    assert_eq!(rej_rep.processed, 0);
    assert!(repo_dir.join("notes/sub/old.md").is_file());

    // Approved import collects sub/new.md, prunes sub/old.md + DB record, preserves remote.md.
    let mut cap_obs = CaptureApproveObserver {
        entries: Vec::new(),
    };
    let imp_rep = engine
        .import_files_with_observer(&plans, &lock, false, &mut cap_obs)
        .unwrap();
    assert_eq!(imp_rep.processed, 2);
    assert_eq!(imp_rep.skipped, 1);

    let delete_entry = cap_obs
        .entries
        .iter()
        .find(|e| e.repo_path == repo_dir.join("notes/sub/old.md"))
        .expect("preview must include delete entry for locally deleted file");
    assert_eq!(delete_entry.repo_action, PlanActionKind::Delete);

    assert!(!repo_dir.join("notes/sub/old.md").exists());
    assert!(repo_dir.join("notes/sub/new.md").is_file());
    assert!(repo_dir.join("notes/remote.md").is_file());
    assert!(
        state_db
            .get_synced_file(&notes_dir.join("sub").join("old.md").to_string_lossy())
            .unwrap()
            .is_none()
    );

    // Subsequent export deploys remote.md and never resurrects sub/old.md.
    let exp_plans = engine.plan(None, &lock).unwrap();
    let exp_rep = engine
        .export_files(&exp_plans, &lock, false, false)
        .unwrap();
    assert_eq!(exp_rep.processed, 1);
    assert!(notes_dir.join("remote.md").is_file());
    assert!(!notes_dir.join("sub/old.md").exists());
}

#[test]
fn import_force_and_corrupted_or_foreign_enc_reencrypt_even_when_db_hash_matches() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(repo_dir.join("sec")).unwrap();

    let pass_a = crate::crypto::SecretString::new("vault-a-pass-111".to_string());
    let pass_b = crate::crypto::SecretString::new("vault-b-pass-222".to_string());
    let (vcfg_a, vkey_a, _) = crate::crypto::vault::init_vault(&pass_a).unwrap();
    let (_, vkey_b, _) = crate::crypto::vault::init_vault(&pass_b).unwrap();

    let toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"secret.env enc\"\n",
        vcfg_a.vault_id, vcfg_a.password_slot, vcfg_a.recovery_slot
    );
    let repo_cfg = RepoConfig::parse(&toml).unwrap();
    let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let secret_bytes = b"TOKEN=super_secret\n";
    fs::write(home_dir.join("secret.env"), secret_bytes).unwrap();

    let engine = SyncEngine::new(
        "main",
        &repo_dir,
        &repo_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        Some(&vkey_a),
    )
    .with_home_dir(&home_dir);

    // 1. Initial import succeeds and records db_hash
    let plans1 = engine.plan(None, &lock).unwrap();
    let rep1 = engine.import_files(&plans1, &lock, false).unwrap();
    assert_eq!(rep1.processed, 1);

    // 2. Normal import skips unchanged file
    let plans2 = engine.plan(None, &lock).unwrap();
    let rep2 = engine.import_files(&plans2, &lock, false).unwrap();
    assert_eq!(rep2.skipped, 1);
    assert_eq!(rep2.processed, 0);

    // 3. `force = true` forces re-encryption even with identical db_hash
    let before_bytes = fs::read(repo_dir.join("sec/secret.env.dotler.enc")).unwrap();
    let mut obs = NoopObserver;
    let rep_force = engine
        .import_files_with_options(&plans2, &lock, true, false, &mut obs)
        .unwrap();
    assert_eq!(rep_force.processed, 1);
    assert_eq!(rep_force.skipped, 0);
    let after_force_bytes = fs::read(repo_dir.join("sec/secret.env.dotler.enc")).unwrap();
    assert_ne!(before_bytes, after_force_bytes);

    // 4. Replace repo .dotler.enc with foreign-vault ciphertext while db_hash still matches OS file:
    //    normal import preserves O(1) db_hash bypass, while `--force` re-encrypts under vkey_a.
    let foreign_enc = vkey_b.encrypt_file(secret_bytes).unwrap().to_bytes();
    fs::write(repo_dir.join("sec/secret.env.dotler.enc"), &foreign_enc).unwrap();
    let plans_foreign = engine.plan(None, &lock).unwrap();
    let rep_foreign_normal = engine.import_files(&plans_foreign, &lock, false).unwrap();
    assert_eq!(rep_foreign_normal.skipped, 1);
    assert_eq!(rep_foreign_normal.processed, 0);
    let rep_foreign_force = engine
        .import_files_with_options(&plans_foreign, &lock, true, false, &mut obs)
        .unwrap();
    assert_eq!(rep_foreign_force.processed, 1);
    let healed_foreign =
        EncryptedFile::from_bytes(&fs::read(repo_dir.join("sec/secret.env.dotler.enc")).unwrap())
            .unwrap();
    assert_eq!(healed_foreign.vault_id, vkey_a.vault_id_bytes());

    // 5. Corrupt repo .dotler.enc header while db_hash matches OS file:
    //    `--force` restores a valid .dotler.enc archive decryptable under vkey_a.
    fs::write(repo_dir.join("sec/secret.env.dotler.enc"), b"corrupt-data").unwrap();
    let plans_corrupt = engine.plan(None, &lock).unwrap();
    let rep_corrupt = engine
        .import_files_with_options(&plans_corrupt, &lock, true, false, &mut obs)
        .unwrap();
    assert_eq!(rep_corrupt.processed, 1);
    let healed_corrupt =
        EncryptedFile::from_bytes(&fs::read(repo_dir.join("sec/secret.env.dotler.enc")).unwrap())
            .unwrap();
    assert_eq!(
        vkey_a
            .decrypt_file(&healed_corrupt)
            .unwrap()
            .expose_secret(),
        secret_bytes
    );
}

#[test]
fn import_preview_does_not_misclassify_multi_dot_filename_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(repo_dir.join("app")).unwrap();

    // Unrelated file `config` exists in repo, while `config.toml` does not.
    fs::write(repo_dir.join("app/config"), b"unrelated\n").unwrap();
    fs::write(home_dir.join("config.toml"), b"key = 1\n").unwrap();

    let toml = "[app]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"config.toml\"\n";
    let repo_cfg = RepoConfig::parse(toml).unwrap();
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
    let mut cap_obs = CaptureApproveObserver {
        entries: Vec::new(),
    };
    engine
        .import_files_with_observer(&plans, &lock, false, &mut cap_obs)
        .unwrap();
    assert_eq!(cap_obs.entries.len(), 1);
    assert_eq!(cap_obs.entries[0].repo_action, PlanActionKind::Create);
}

#[test]
fn in_project_cwd_import_and_export_roundtrip_with_content_and_full_encryption() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let project_dir = tmp.path().join("my-app");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(project_dir.join("private")).unwrap();

    let pass = crate::crypto::SecretString::new("project-local-enc-pass".to_string());
    let (vcfg, vkey, _) = crate::crypto::vault::init_vault(&pass).unwrap();
    let toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[secrets]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \"\"\"\n.env enc\nprivate/* enc=full\n\"\"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    fs::write(project_dir.join("dotler.toml"), &toml).unwrap();
    fs::write(project_dir.join(".env"), b"DB_PASS=secret123\n").unwrap();
    fs::write(project_dir.join("private/api.key"), b"KEY_XYZ\n").unwrap();

    let repo_cfg = RepoConfig::parse(&toml).unwrap();
    let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let engine = SyncEngine::new(
        "my-app",
        &project_dir,
        &repo_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        Some(&vkey),
    )
    .with_home_dir(&home_dir)
    .with_cwd(&project_dir);

    let plans = engine.plan(None, &lock).unwrap();
    assert_eq!(plans.len(), 2);
    let imp = engine.import_files(&plans, &lock, false).unwrap();
    assert_eq!(imp.processed, 2);
    assert!(project_dir.join("secrets/.env.dotler.enc").is_file());
    let expected_fenc = project_dir
        .join("secrets")
        .join(vkey.derive_full_enc_filename("private/api.key"));
    assert!(expected_fenc.is_file());

    // Remove local plaintext files and restore them cleanly via export.
    fs::remove_file(project_dir.join(".env")).unwrap();
    fs::remove_file(project_dir.join("private/api.key")).unwrap();
    fs::remove_dir(project_dir.join("private")).unwrap();

    let export_plans = engine.plan(None, &lock).unwrap();
    let exp = engine
        .export_files(&export_plans, &lock, false, false)
        .unwrap();
    assert_eq!(exp.processed, 2);
    assert_eq!(
        fs::read(project_dir.join(".env")).unwrap(),
        b"DB_PASS=secret123\n"
    );
    assert_eq!(
        fs::read(project_dir.join("private/api.key")).unwrap(),
        b"KEY_XYZ\n"
    );
    assert_eq!(
        fs::read_to_string(project_dir.join("dotler.toml")).unwrap(),
        toml
    );
}

#[test]
fn import_and_export_skip_orphaned_excluded_files_including_encrypted() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(home_dir.join(".config/app")).unwrap();
    fs::create_dir_all(repo_dir.join("app")).unwrap();

    let pass = crate::crypto::SecretString::new("orphan-guard-pass".to_string());
    let (vcfg, vkey, _) = crate::crypto::vault::init_vault(&pass).unwrap();
    let initial_toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[app]\nos-nux = \"~/.config/app\"\nos-mac = \"~/.config/app\"\nos-win = \"~/.config/app\"\nos-bsd = \"~/.config/app\"\nfiles = \"\"\"\nplain.conf\nsecret.env enc\n\"\"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let initial_cfg = RepoConfig::parse(&initial_toml).unwrap();
    let state_db = StateDb::open(&tmp.path().join("state.db")).unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    fs::write(home_dir.join(".config/app/plain.conf"), b"v1-plain\n").unwrap();
    fs::write(home_dir.join(".config/app/secret.env"), b"v1-secret\n").unwrap();

    let eng_init = SyncEngine::new(
        "main",
        &repo_dir,
        &initial_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        Some(&vkey),
    )
    .with_home_dir(&home_dir);
    let init_plans = eng_init.plan(None, &lock).unwrap();
    assert_eq!(
        eng_init
            .import_files(&init_plans, &lock, false)
            .unwrap()
            .processed,
        2
    );

    // Exclude both files in dotler.toml (making them Orphaned) and modify OS locally.
    let excluded_toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[app]\nos-nux = \"~/.config/app\"\nos-mac = \"~/.config/app\"\nos-win = \"~/.config/app\"\nos-bsd = \"~/.config/app\"\nfiles = \"\"\"\n!plain.conf\n!secret.env\n\"\"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let excluded_cfg = RepoConfig::parse(&excluded_toml).unwrap();
    fs::write(
        home_dir.join(".config/app/plain.conf"),
        b"local-modified-plain\n",
    )
    .unwrap();
    fs::write(
        home_dir.join(".config/app/secret.env"),
        b"local-modified-secret\n",
    )
    .unwrap();

    let eng_excl = SyncEngine::new(
        "main",
        &repo_dir,
        &excluded_cfg,
        &state_db,
        vec![],
        OsInfo::detect(),
        Some(&vkey),
    )
    .with_home_dir(&home_dir);

    let excl_plans = eng_excl.plan(None, &lock).unwrap();
    assert_eq!(excl_plans.len(), 2);
    assert!(
        excl_plans
            .iter()
            .all(|p| p.status == FileSyncStatus::Orphaned)
    );

    // `import` must skip orphaned entries and never write ciphertext to plaintext `repo/app/secret.env`.
    let imp_rep = eng_excl.import_files(&excl_plans, &lock, false).unwrap();
    assert_eq!(imp_rep.processed, 0);
    assert_eq!(
        fs::read(repo_dir.join("app/plain.conf")).unwrap(),
        b"v1-plain\n"
    );
    assert!(!repo_dir.join("app/secret.env").exists());

    // `export` must also skip orphaned entries without overwriting local files or raising conflicts.
    let exp_rep = eng_excl
        .export_files(&excl_plans, &lock, false, false)
        .unwrap();
    assert_eq!(exp_rep.processed, 0);
    assert_eq!(
        fs::read(home_dir.join(".config/app/plain.conf")).unwrap(),
        b"local-modified-plain\n"
    );
    assert_eq!(
        fs::read(home_dir.join(".config/app/secret.env")).unwrap(),
        b"local-modified-secret\n"
    );
}
