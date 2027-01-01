mod common;

use std::fs;

use common::{CliTestSandbox, MockBareRepo, SyncTestSandbox};
use dotler::crypto::vault::{EncryptedFile, init_vault};
use dotler::crypto::{ExposeSecret, SecretString};
use dotler::engine::remote::{clone_repo, list_remote, parse_url};

#[test]
fn test_remote_git_multi_manifest_bfs_unicode_order_and_explicit_subpath() {
    let sb = SyncTestSandbox::new();
    let lock = sb.acquire_lock();

    // Seed a remote repository with NO root dotler.toml, and multiple nested dotler.toml files:
    // - z_cfg/dotler.toml (depth 1, lexicographically after a_cfg)
    // - a_cfg/dotler.toml (depth 1, lexicographically first at depth 1)
    // - a_cfg/deep/dotler.toml (depth 2)
    let worktree = sb.root.path().join("multi_worktree");
    let bare_repo = sb.root.path().join("multi_bare.git");
    fs::create_dir_all(worktree.join("z_cfg").join("zsh")).unwrap();
    fs::create_dir_all(worktree.join("a_cfg").join("nvim")).unwrap();
    fs::create_dir_all(worktree.join("a_cfg").join("deep").join("tmux")).unwrap();

    fs::write(
        worktree.join("z_cfg").join("dotler.toml"),
        "[zsh]\nos-nux = \"~\"\nos-win = \"~\"\nos-mac = \"~\"\nfiles = \"+ .zshrc\"\n",
    )
    .unwrap();
    fs::write(
        worktree.join("z_cfg").join("zsh").join(".zshrc"),
        "# from z_cfg\n",
    )
    .unwrap();

    fs::write(
        worktree.join("a_cfg").join("dotler.toml"),
        "[nvim]\nos-nux = \"~\"\nos-win = \"~\"\nos-mac = \"~\"\nfiles = \"+ init.lua\"\n",
    )
    .unwrap();
    fs::write(
        worktree.join("a_cfg").join("nvim").join("init.lua"),
        "-- from a_cfg\n",
    )
    .unwrap();

    fs::write(
        worktree.join("a_cfg").join("deep").join("dotler.toml"),
        "[tmux]\nos-nux = \"~\"\nos-win = \"~\"\nos-mac = \"~\"\nfiles = \"+ .tmux.conf\"\n",
    )
    .unwrap();
    fs::write(
        worktree
            .join("a_cfg")
            .join("deep")
            .join("tmux")
            .join(".tmux.conf"),
        "# from deep\n",
    )
    .unwrap();

    let run_git = |dir: &std::path::Path, args: &[&str]| {
        let status = std::process::Command::new("git")
            .current_dir(dir)
            .args(args)
            .status()
            .unwrap();
        assert!(status.success());
    };
    run_git(&worktree, &["init"]);
    run_git(&worktree, &["config", "user.email", "test@example.com"]);
    run_git(&worktree, &["config", "user.name", "Test"]);
    run_git(&worktree, &["add", "."]);
    run_git(&worktree, &["commit", "-m", "init multi"]);
    let status = std::process::Command::new("git")
        .args([
            "clone",
            "--bare",
            worktree.to_str().unwrap(),
            bare_repo.to_str().unwrap(),
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let bare_url_str = bare_repo.to_string_lossy().to_string();

    // 1. `git ls` without subpath returns all 3 manifests in BFS + Unicode order:
    //    ["a_cfg/dotler.toml", "z_cfg/dotler.toml", "a_cfg/deep/dotler.toml"]
    let parsed_all = parse_url(&bare_url_str).unwrap();
    assert!(parsed_all.subpath.is_none());
    let summary = list_remote(&parsed_all, None, &lock).unwrap();
    let manifest_paths: Vec<&str> = summary.manifests.iter().map(|m| m.path.as_str()).collect();
    assert_eq!(
        manifest_paths,
        vec![
            "a_cfg/dotler.toml",
            "z_cfg/dotler.toml",
            "a_cfg/deep/dotler.toml"
        ]
    );
    // Primary groups default to first BFS + Unicode manifest (`a_cfg/dotler.toml` -> `nvim`)
    assert_eq!(summary.groups[0].name, "nvim");

    // 2. `git clone <git-url>` without subpath clones the first BFS + Unicode manifest (`a_cfg/dotler.toml`)
    let clone_default_dest = sb.root.path().join("cloned_default");
    let clone_rep1 = clone_repo(
        &parsed_all,
        &[],
        None,
        &clone_default_dest,
        None,
        None,
        None,
        &lock,
    )
    .unwrap();
    assert_eq!(clone_rep1.cloned_groups, vec!["nvim"]);
    assert!(clone_default_dest.join("dotler.toml").is_file());
    assert!(clone_default_dest.join("nvim").join("init.lua").is_file());

    // 3. `git clone <git-url>/<dotler.toml path>` clones the explicitly targeted manifest (`z_cfg/dotler.toml`)
    let explicit_url_str = format!("{bare_url_str}/z_cfg/dotler.toml");
    let parsed_explicit = parse_url(&explicit_url_str).unwrap();
    assert_eq!(parsed_explicit.subpath.as_deref(), Some("z_cfg"));
    let clone_explicit_dest = sb.root.path().join("cloned_explicit");
    let clone_rep2 = clone_repo(
        &parsed_explicit,
        &[],
        None,
        &clone_explicit_dest,
        None,
        None,
        None,
        &lock,
    )
    .unwrap();
    assert_eq!(clone_rep2.cloned_groups, vec!["zsh"]);
    assert!(clone_explicit_dest.join("dotler.toml").is_file());
    assert!(clone_explicit_dest.join("zsh").join(".zshrc").is_file());

    // 4. Shorthand URL with subpath (`gh:owner/repo/configs/linux/dotler.toml`)
    let gh_sub = parse_url("gh:owner/repo/configs/linux/dotler.toml").unwrap();
    assert_eq!(gh_sub.clone_url, "https://github.com/owner/repo.git");
    assert_eq!(gh_sub.subpath.as_deref(), Some("configs/linux"));
}

#[test]
fn test_cli_git_clone_with_local_repo_override_rekeys_enc() {
    let sb = CliTestSandbox::new();
    let local_repo = sb.home_dir.join("local_vault");
    fs::create_dir_all(&local_repo).unwrap();

    let shared_pass = SecretString::new("shared-cli-clone-pass-999".to_string());
    let (vcfg_local, vkey_local, _) = init_vault(&shared_pass).unwrap();
    let (vcfg_remote, vkey_remote, _) = init_vault(&shared_pass).unwrap();
    assert_ne!(vcfg_local.vault_id, vcfg_remote.vault_id);

    fs::write(
        local_repo.join("dotler.toml"),
        format!(
            "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[base]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"+ .bashrc\"\n",
            vcfg_local.vault_id, vcfg_local.password_slot, vcfg_local.recovery_slot
        ),
    )
    .unwrap();
    fs::write(
        sb.dotler_dir.join("config.toml"),
        "default_devices = []\nuse_keyring = true\n\n[repos]\nlocal = \"~/local_vault\"\n",
    )
    .unwrap();

    let remote_enc = vkey_remote
        .encrypt_file(b"SECRET_KEY=remote_val\n")
        .unwrap()
        .to_bytes();
    let remote_toml = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n\n[sec]\nos-nux = \"~\"\nos-mac = \"~\"\nos-win = \"~\"\nos-bsd = \"~\"\nfiles = \"+e .secret\"\n",
        vcfg_remote.vault_id, vcfg_remote.password_slot, vcfg_remote.recovery_slot
    );
    let mock_remote = MockBareRepo::new(&remote_toml, &[("sec/.secret.e.dotler", &remote_enc)]);

    let out = sb
        .bin_cmd_with_passphrase("shared-cli-clone-pass-999")
        .current_dir(&sb.home_dir)
        .args(["-r", "local", "git", "clone", &mock_remote.clone_url, "-y"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let cloned_dir = sb.home_dir.join("repo");
    assert!(cloned_dir.join("dotler.toml").is_file());
    let cloned_cfg =
        dotler::config::repo::RepoConfig::load(&cloned_dir.join("dotler.toml")).unwrap();
    assert_eq!(cloned_cfg.vault.unwrap().vault_id, vcfg_local.vault_id);

    let cloned_enc =
        EncryptedFile::from_bytes(&fs::read(cloned_dir.join("sec/.secret.e.dotler")).unwrap())
            .unwrap();
    assert_eq!(cloned_enc.vault_id, vkey_local.vault_id_bytes());
    assert_eq!(
        vkey_local
            .decrypt_file(&cloned_enc)
            .unwrap()
            .expose_secret(),
        b"SECRET_KEY=remote_val\n"
    );
}

#[test]
fn test_cli_git_install_and_uninstall_with_cwd_group_and_dot_path_override() {
    let sb = CliTestSandbox::new();
    let project_dir = sb.home_dir.parent().unwrap().join("cwd_install_project");
    fs::create_dir_all(project_dir.join("nested")).unwrap();
    fs::write(project_dir.join("nested/app.env"), b"ORIGINAL_ENV=1\n").unwrap();

    let remote_toml = r#"[proj]
os-nux = "."
os-mac = "."
os-win = "."
os-bsd = "."
files = """
+ nested/app.env
+ fresh/new.env
"""
"#;
    let mock_remote = MockBareRepo::new(
        remote_toml,
        &[
            ("proj/nested/app.env", b"REMOTE_ENV=2\n"),
            ("proj/fresh/new.env", b"FRESH=1\n"),
        ],
    );

    let install_out = sb
        .bin_cmd()
        .current_dir(&project_dir)
        .args(["git", "install", &mock_remote.clone_url, "proj", "-y"])
        .output()
        .unwrap();
    assert_eq!(
        install_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&install_out.stderr)
    );
    assert_eq!(
        fs::read(project_dir.join("nested/app.env")).unwrap(),
        b"REMOTE_ENV=2\n"
    );
    assert_eq!(
        fs::read(project_dir.join("fresh/new.env")).unwrap(),
        b"FRESH=1\n"
    );

    let uninstall_out = sb
        .bin_cmd()
        .current_dir(&project_dir)
        .args(["git", "uninstall", "proj", "-y"])
        .output()
        .unwrap();
    assert_eq!(
        uninstall_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&uninstall_out.stderr)
    );
    assert_eq!(
        fs::read(project_dir.join("nested/app.env")).unwrap(),
        b"ORIGINAL_ENV=1\n"
    );
    assert!(!project_dir.join("fresh").exists());

    // `-p ./sub_target` installs relative to current working directory, while `-p ./../escape` blocks.
    let escape_out = sb
        .bin_cmd()
        .current_dir(&project_dir)
        .args([
            "git",
            "install",
            &mock_remote.clone_url,
            "proj",
            "-p",
            "./../escape",
            "-y",
        ])
        .output()
        .unwrap();
    assert_eq!(escape_out.status.code(), Some(3));

    let override_out = sb
        .bin_cmd()
        .current_dir(&project_dir)
        .args([
            "git",
            "install",
            &mock_remote.clone_url,
            "proj",
            "-p",
            "./sub_target",
            "-y",
        ])
        .output()
        .unwrap();
    assert_eq!(override_out.status.code(), Some(0));
    assert_eq!(
        fs::read(project_dir.join("sub_target/nested/app.env")).unwrap(),
        b"REMOTE_ENV=2\n"
    );
}

#[test]
fn test_cli_git_clone_strips_staging_dot_git_and_allows_empty_dest() {
    let sb = CliTestSandbox::new();
    let remote_toml = r#"[shell]
os-nux = "~"
os-mac = "~"
os-win = "~"
os-bsd = "~"
files = "+ .bashrc"
"#;
    let mock_remote = MockBareRepo::new(remote_toml, &[("shell/.bashrc", b"export HI=1\n")]);

    // Pre-create empty destination folder matching derived clone repo name ("repo").
    let cloned_dir = sb.home_dir.join("repo");
    fs::create_dir_all(&cloned_dir).unwrap();

    let out = sb
        .bin_cmd()
        .current_dir(&sb.home_dir)
        .args(["git", "clone", &mock_remote.clone_url, "-y"])
        .output()
        .unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    assert!(cloned_dir.join("dotler.toml").is_file());
    assert!(cloned_dir.join("shell/.bashrc").is_file());
    assert!(
        !cloned_dir.join(".git").exists(),
        "CLI git clone must not retain temporary staging .git directory"
    );
}
