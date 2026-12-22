//! Unit tests for workspace initialization (`run_init`) and static/format validation (`run_check`).

use std::fs;
use std::time::Duration;

use super::*;
use crate::config::local::LocalConfig;
use crate::config::state::DotlerLock;

#[test]
fn run_check_detects_cross_group_collision_and_enc_mismatch() {
    let tmp = tempfile::tempdir().unwrap();
    let repo_dir = tmp.path().join("repo");
    fs::create_dir_all(repo_dir.join("g1")).unwrap();
    fs::create_dir_all(repo_dir.join("g2")).unwrap();

    let collision_toml = r#"[g1]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = ".bashrc"

[g2]
os-nux = "~"
os-mac = "~"
os-win = "~"
files = ".bashrc"
"#;
    fs::write(repo_dir.join("dotler.toml"), collision_toml).unwrap();

    let cfg_path = tmp.path().join("config.toml");
    let mut local_cfg = LocalConfig {
        default_repo: Some("main".to_string()),
        ..Default::default()
    };
    local_cfg
        .repos
        .insert("main".to_string(), repo_dir.to_string_lossy().to_string());

    let lock_path = tmp.path().join("dotler.lock");
    let lock = DotlerLock::new(lock_path.clone())
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let mut ctx = CoreContext::with_paths(
        lock_path,
        cfg_path,
        tmp.path().join("state.db"),
        None,
        None,
        false,
    );
    ctx.local_config = crate::core::resource::Resource::from_value(local_cfg);

    let err = run_check(&ctx, None, &lock).unwrap_err();
    assert_eq!(err.error_code(), "CONFIG_ERROR");

    let mismatch_toml =
        "[g1]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \".bashrc\"\n";
    fs::write(repo_dir.join("dotler.toml"), mismatch_toml).unwrap();
    fs::write(repo_dir.join("g1/.bashrc.dotler.enc"), b"cipher").unwrap();

    let err2 = run_check(&ctx, None, &lock).unwrap_err();
    assert_eq!(err2.error_code(), "ENCRYPTION_MISMATCH");
    assert_eq!(err2.exit_code(), 1);

    // Static .dotler.enc header vault_id mismatch check
    let pass_a = crate::crypto::SecretString::new("vault-a-pass-123".to_string());
    let pass_b = crate::crypto::SecretString::new("vault-b-pass-456".to_string());
    let (vcfg_a, _, _) = crate::crypto::vault::init_vault(&pass_a).unwrap();
    let (_, vkey_b, _) = crate::crypto::vault::init_vault(&pass_b).unwrap();
    let enc_b = vkey_b
        .encrypt_file(b"TOKEN=other_vault")
        .unwrap()
        .to_bytes();

    let _ = fs::remove_file(repo_dir.join("g1/.bashrc.dotler.enc"));
    fs::write(
        repo_dir.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[g1]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \".secret enc\"\n",
            vcfg_a.vault_id, vcfg_a.password_slot, vcfg_a.recovery_slot
        ),
    )
    .unwrap();
    fs::write(repo_dir.join("g1/.secret.dotler.enc"), enc_b).unwrap();

    let err3 = run_check(&ctx, None, &lock).unwrap_err();
    assert_eq!(err3.error_code(), "ENCRYPTION_MISMATCH");
    assert_eq!(err3.exit_code(), 1);
    assert!(err3.hint().contains("vault from file"));

    // Empty vault_id in dotler.toml with enc rule must be rejected as MissingVaultConfig
    fs::write(
        repo_dir.join("dotler.toml"),
        format!(
            "vault_id = \"\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[g1]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nfiles = \".secret enc\"\n",
            vcfg_a.password_slot, vcfg_a.recovery_slot
        ),
    )
    .unwrap();
    let err4 = run_check(&ctx, None, &lock).unwrap_err();
    assert_eq!(err4.error_code(), "CONFIG_ERROR");
}

#[test]
fn run_init_rejects_outside_home_before_creating_files() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_dir = home_dir.join(".config").join("dotler");
    let outside_repo = tmp.path().join("outside").join("dots");
    fs::create_dir_all(&dotler_dir).unwrap();

    let lock_path = dotler_dir.join("dotler.lock");
    let lock = DotlerLock::new(lock_path.clone())
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();
    let mut ctx = CoreContext::with_paths(
        lock_path,
        dotler_dir.join("config.toml"),
        dotler_dir.join("state.db"),
        None,
        None,
        false,
    );

    let err = run_init(
        &mut ctx,
        InitParams {
            label: Some("outside".to_string()),
            device: None,
            repo_path: Some(outside_repo.clone()),
        },
        &lock,
    )
    .unwrap_err();
    assert_eq!(err.error_code(), "CONFIG_ERROR");
    assert!(!outside_repo.exists());

    let inside_repo = home_dir.join("my-dots");
    let report = run_init(
        &mut ctx,
        InitParams {
            label: Some("main".to_string()),
            device: Some("laptop".to_string()),
            repo_path: Some(inside_repo.clone()),
        },
        &lock,
    )
    .unwrap();
    assert_eq!(report.repo_path, inside_repo);
    assert!(inside_repo.join("dotler.toml").is_file());
    assert_eq!(
        ctx.local_config
            .get()
            .unwrap()
            .repos
            .get("main")
            .map(String::as_str),
        Some("~/my-dots")
    );
}

#[test]
fn run_check_validates_in_project_cwd_repo_and_blocks_storage_overlap_and_home_collision() {
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let dotler_dir = home_dir.join(".config").join("dotler");
    let project_dir = tmp.path().join("project");
    fs::create_dir_all(&dotler_dir).unwrap();
    fs::create_dir_all(&project_dir).unwrap();

    let lock_path = dotler_dir.join("dotler.lock");
    let lock = DotlerLock::new(lock_path.clone())
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let pass = crate::crypto::SecretString::new("in-project-check-pass".to_string());
    let (vcfg, _, _) = crate::crypto::vault::init_vault(&pass).unwrap();

    // 1. Valid in-project repo using `.` for `[secrets]`.
    fs::write(
        project_dir.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[secrets]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \".env enc\"\n",
            vcfg.vault_id, vcfg.password_slot, vcfg.recovery_slot
        ),
    )
    .unwrap();

    let mut ctx = CoreContext::with_paths(
        lock_path.clone(),
        dotler_dir.join("config.toml"),
        dotler_dir.join("state.db"),
        None,
        None,
        false,
    )
    .with_cwd(&project_dir);
    ctx.local_config = crate::core::resource::Resource::from_value(LocalConfig::default());

    let ok_rep = run_check(&ctx, None, &lock).unwrap();
    assert_eq!(ok_rep.status, "valid");

    // 2. Overlapping `[config]` storage directory with `os-nux = "./config"` -> HardBlockedPath.
    fs::write(
        project_dir.join("dotler.toml"),
        "[config]\nos-nux = \"./config\"\nos-mac = \"./config\"\nos-win = \"./config\"\nos-bsd = \"./config\"\nfiles = \"app.env\"\n",
    )
    .unwrap();
    let overlap_err = run_check(&ctx, None, &lock).unwrap_err();
    assert_eq!(overlap_err.exit_code(), 3);

    // 3. Literal rule targeting `<repo>/<group>/...` with `os-nux = "."` -> HardBlockedPath.
    fs::write(
        project_dir.join("dotler.toml"),
        "[config]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \"config/secret.env\"\n",
    )
    .unwrap();
    let nested_overlap_err = run_check(&ctx, None, &lock).unwrap_err();
    assert_eq!(nested_overlap_err.exit_code(), 3);

    // 4. `~` + `.env` vs `.` + `.env` fails when `cwd == home_dir`, passes in `project_dir`.
    fs::write(
        project_dir.join("dotler.toml"),
        "[home_grp]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \".env\"\n\n[proj_grp]\nos-nux = \".\"\nos-mac = \".\"\nos-win = \".\"\nos-bsd = \".\"\nfiles = \".env\"\n",
    )
    .unwrap();
    assert!(run_check(&ctx, None, &lock).is_ok());

    let mut local_cfg_home = LocalConfig::default();
    local_cfg_home.repos.insert(
        "proj".to_string(),
        project_dir.to_string_lossy().to_string(),
    );
    let mut ctx_at_home = CoreContext::with_paths(
        lock_path,
        dotler_dir.join("config.toml"),
        dotler_dir.join("state.db"),
        Some("proj".to_string()),
        None,
        false,
    )
    .with_cwd(&home_dir);
    ctx_at_home.local_config = crate::core::resource::Resource::from_value(local_cfg_home);
    let collision_err = run_check(&ctx_at_home, None, &lock).unwrap_err();
    assert_eq!(collision_err.error_code(), "CONFIG_ERROR");
}
