//! Unit tests for repository format reconciliation, legacy migration, and deleted file pruning (`tidy`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::*;
use crate::config::repo::{OsInfo, RepoConfig};
use crate::config::state::{DotlerLock, StateDb, SyncedFileRecord};
use crate::crypto::{SecretString, VaultKey, init_vault};

pub(super) struct TidyTestEnv {
    _tmp: tempfile::TempDir,
    pub(super) home_dir: PathBuf,
    pub(super) repo_dir: PathBuf,
    pub(super) state_db: StateDb,
    pub(super) lock: DotlerLockGuard,
}

impl TidyTestEnv {
    pub(super) fn new() -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("home");
        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(&home_dir).unwrap();
        fs::create_dir_all(&repo_dir).unwrap();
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

    pub(super) fn run(
        &self,
        toml: &str,
        vkey: Option<&VaultKey>,
        policy: TidyOrphanPolicy,
    ) -> TidyReport {
        let repo_cfg = RepoConfig::parse(toml).unwrap();
        let engine = SyncEngine::new(
            "main",
            &self.repo_dir,
            &repo_cfg,
            &self.state_db,
            vec![],
            OsInfo::detect(),
            vkey,
        )
        .with_home_dir(&self.home_dir);
        tidy(&engine, None, &self.lock, policy, false).unwrap()
    }

    pub(super) fn record_orphan(&self, path: &Path, updated_at: i64) {
        self.state_db
            .upsert_synced_file(&SyncedFileRecord {
                target_path: path.to_string_lossy().to_string(),
                repo_label: "main".to_string(),
                group_name: "shell".to_string(),
                relative_path: "orphan.conf".to_string(),
                file_hash: "00".to_string(),
                updated_at,
            })
            .unwrap();
    }
}

pub(super) struct RejectTidyObserver;
impl CommandObserver for RejectTidyObserver {
    fn confirm_plan(&mut self, _: &[PlanPreviewEntry], _: bool) -> Result<bool, EngineError> {
        Ok(false)
    }
    fn on_file_progress(&mut self, _: &str, _: &Path, _: &str, _: Option<u64>) {}
    fn finish_progress(&mut self) {}
}

#[test]
fn tidy_converts_plain_and_enc_in_repo_and_removes_stale_copies() {
    let env = TidyTestEnv::new();
    fs::create_dir_all(env.repo_dir.join("sec")).unwrap();

    let pass = SecretString::new("tidy-vault-pass".to_string());
    let (vcfg, vkey, _) = init_vault(&pass).unwrap();
    fs::write(env.repo_dir.join("sec/secret.txt"), b"top-secret").unwrap();

    let toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nfiles = \"+e secret.txt\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let rep = env.run(&toml, Some(&vkey), TidyOrphanPolicy::KeepOnOs);
    assert_eq!(rep.encrypted_in_repo, 1);
    assert!(!env.repo_dir.join("sec/secret.txt").exists());
    assert!(env.repo_dir.join("sec/secret.txt.e.dotler").is_file());
}

#[test]
fn tidy_migrates_legacy_dotler_enc_fenc_and_short_enc_fenc_to_new_dotler_suffixes() {
    let env = TidyTestEnv::new();
    fs::create_dir_all(env.repo_dir.join("sec")).unwrap();

    let pass = SecretString::new("tidy-legacy-migrate-pass".to_string());
    let (vcfg, vkey, _) = init_vault(&pass).unwrap();

    // Seed all 4 legacy suffixes: .dotler.enc, .enc, .dotler.fenc, .fenc
    let enc_a = vkey.encrypt_file(b"val-a").unwrap().to_bytes();
    let enc_b = vkey.encrypt_file(b"val-b").unwrap().to_bytes();
    fs::write(env.repo_dir.join("sec/a.env.dotler.enc"), &enc_a).unwrap();
    fs::write(env.repo_dir.join("sec/b.env.enc"), &enc_b).unwrap();

    let (fname_c, fenc_c) = vkey.encrypt_full_file("sub/c.key", b"val-c").unwrap();
    let stem_c = crate::crypto::parse_fenc_filename_stem(&fname_c).unwrap();
    let (fname_d, fenc_d) = vkey.encrypt_full_file("sub/d.key", b"val-d").unwrap();
    let stem_d = crate::crypto::parse_fenc_filename_stem(&fname_d).unwrap();
    fs::write(
        env.repo_dir.join(format!("sec/{stem_c}.dotler.fenc")),
        fenc_c.to_bytes(),
    )
    .unwrap();
    fs::write(
        env.repo_dir.join(format!("sec/{stem_d}.fenc")),
        fenc_d.to_bytes(),
    )
    .unwrap();

    let toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"\"\"\n+e  *.env\n+ee sub/*\n\"\"\"\n",
        vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
    );
    let rep = env.run(&toml, Some(&vkey), TidyOrphanPolicy::KeepOnOs);
    assert_eq!(rep.encrypted_in_repo, 4);

    assert!(!env.repo_dir.join("sec/a.env.dotler.enc").exists());
    assert!(!env.repo_dir.join("sec/b.env.enc").exists());
    assert!(
        !env.repo_dir
            .join(format!("sec/{stem_c}.dotler.fenc"))
            .exists()
    );
    assert!(!env.repo_dir.join(format!("sec/{stem_d}.fenc")).exists());

    assert!(env.repo_dir.join("sec/a.env.e.dotler").is_file());
    assert!(env.repo_dir.join("sec/b.env.e.dotler").is_file());
    assert!(
        env.repo_dir
            .join(format!("sec/{stem_c}.ee.dotler"))
            .is_file()
    );
    assert!(
        env.repo_dir
            .join(format!("sec/{stem_d}.ee.dotler"))
            .is_file()
    );
}

#[test]
fn tidy_prunes_locally_deleted_repo_files_and_preserves_unexported_files() {
    let env = TidyTestEnv::new();
    let notes_os = env.home_dir.join(".config").join("notes");
    fs::create_dir_all(&notes_os).unwrap();
    fs::write(notes_os.join("keep.md"), b"keep\n").unwrap();

    let keep_repo = env.repo_dir.join("notes/keep.md");
    let deleted_repo = env.repo_dir.join("notes/nested/deleted.md");
    let remote_repo = env.repo_dir.join("notes/remote.md");
    fs::create_dir_all(deleted_repo.parent().unwrap()).unwrap();
    fs::write(&keep_repo, b"keep\n").unwrap();
    fs::write(&deleted_repo, b"deleted\n").unwrap();
    fs::write(&remote_repo, b"unexported\n").unwrap();

    let pass = SecretString::new("tidy-deleted-enc-pass".to_string());
    let (vcfg, vkey, _) = init_vault(&pass).unwrap();
    let sec_os = env.home_dir.join(".config").join("sec");
    fs::create_dir_all(&sec_os).unwrap();
    let enc_repo = env.repo_dir.join("sec/old.key.e.dotler");
    fs::create_dir_all(enc_repo.parent().unwrap()).unwrap();
    let enc_bytes = vkey.encrypt_file(b"secret").unwrap().to_bytes();
    fs::write(&enc_repo, &enc_bytes).unwrap();

    // Record keep.md, nested/deleted.md, and old.key as previously synced; leave remote.md unrecorded.
    for (target, group, rel) in [
        (notes_os.join("keep.md"), "notes", "keep.md"),
        (
            notes_os.join("nested").join("deleted.md"),
            "notes",
            "nested/deleted.md",
        ),
        (sec_os.join("old.key"), "sec", "old.key"),
    ] {
        env.state_db
            .upsert_synced_file(&SyncedFileRecord {
                target_path: target.to_string_lossy().to_string(),
                repo_label: "main".to_string(),
                group_name: group.to_string(),
                relative_path: rel.to_string(),
                file_hash: "aa".to_string(),
                updated_at: 10,
            })
            .unwrap();
    }

    let toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[notes]\nos-nux = \"~/.config/notes\"\nos-mac = \"~/.config/notes\"\nos-win = \"~/.config/notes\"\nos-bsd = \"~/.config/notes\"\nfiles = \"+ *\"\n\n[sec]\nos-nux = \"~/.config/sec\"\nos-mac = \"~/.config/sec\"\nos-win = \"~/.config/sec\"\nos-bsd = \"~/.config/sec\"\nfiles = \"+e *\"\n",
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
    .with_home_dir(&env.home_dir);

    // Dry-run and cancellation must preserve all repo files and DB records.
    let dry_rep = engine
        .tidy(None, &env.lock, TidyOrphanPolicy::KeepOnOs, true)
        .unwrap();
    assert_eq!(dry_rep.removed_from_repo, 2);
    assert!(deleted_repo.is_file());
    assert!(enc_repo.is_file());

    let mut rej_obs = RejectTidyObserver;
    let rej_rep = tidy_groups_with_observer(
        &engine,
        &[],
        &env.lock,
        TidyOrphanPolicy::KeepOnOs,
        false,
        &mut rej_obs,
    )
    .unwrap();
    assert_eq!(rej_rep.removed_from_repo, 0);
    assert!(deleted_repo.is_file());
    assert!(enc_repo.is_file());

    // Real tidy removes locally deleted plain and .e.dotler copies, prunes empty subdirs,
    // clears synced_files records, and preserves un-exported remote.md.
    let rep = engine
        .tidy(None, &env.lock, TidyOrphanPolicy::KeepOnOs, false)
        .unwrap();
    assert_eq!(rep.removed_from_repo, 2);
    assert!(rep.untracked_kept_orphans.is_empty());
    assert!(rep.removed_os_orphans.is_empty());

    assert!(!deleted_repo.exists());
    assert!(!env.repo_dir.join("notes/nested").exists());
    assert!(!enc_repo.exists());
    assert!(env.repo_dir.join("sec").is_dir());
    assert!(keep_repo.is_file());
    assert!(remote_repo.is_file());

    assert!(
        env.state_db
            .get_synced_file(&notes_os.join("nested").join("deleted.md").to_string_lossy())
            .unwrap()
            .is_none()
    );
    assert!(
        env.state_db
            .get_synced_file(&sec_os.join("old.key").to_string_lossy())
            .unwrap()
            .is_none()
    );
    assert!(
        env.state_db
            .get_synced_file(&notes_os.join("keep.md").to_string_lossy())
            .unwrap()
            .is_some()
    );
}
