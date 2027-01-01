use super::*;
use tempfile::tempdir;

#[test]
fn test_local_config_default_deserialization() {
    let config = LocalConfig::parse("").expect("empty config should parse to defaults");
    assert!(config.default_devices.is_empty());
    assert_eq!(config.default_repo, None);
    assert!(config.repos.is_empty());
}

#[test]
fn test_local_config_full_parsing() {
    let content = r#"
default_devices = ["laptop", "workstation"]
default_repo = "main"

[repos]
main = "~/dotfiles"
work = "~/work-dotfiles"
"#;
    let config = LocalConfig::parse(content).expect("valid config should parse");
    assert_eq!(config.default_devices, vec!["laptop", "workstation"]);
    assert_eq!(config.default_repo.as_deref(), Some("main"));
    assert_eq!(config.repos.len(), 2);
    assert_eq!(
        config.repos.get("main").map(String::as_str),
        Some("~/dotfiles")
    );
    assert_eq!(
        config.repos.get("work").map(String::as_str),
        Some("~/work-dotfiles")
    );
}

#[test]
fn test_local_config_deny_unknown_fields() {
    let content = r#"
devices = ["laptop"]
"#;
    let err = LocalConfig::parse(content).expect_err("unknown field 'devices' must be rejected");
    match err {
        ConfigError::UnknownField { field, .. } => {
            assert!(field.contains("devices"));
        }
        other => panic!("expected UnknownField, got: {other:?}"),
    }
}

#[test]
fn test_validate_default_devices_valid() {
    let config = LocalConfig {
        default_devices: vec![
            "laptop".to_string(),
            "desktop_work".to_string(),
            "home-pc".to_string(),
        ],
        ..Default::default()
    };
    assert!(config.validate().is_ok());
}

fn local_with_repos(repos: &[(&str, &str)], default_repo: Option<&str>) -> LocalConfig {
    let mut cfg = LocalConfig {
        default_repo: default_repo.map(str::to_string),
        ..Default::default()
    };
    for &(k, v) in repos {
        cfg.repos.insert(k.to_string(), v.to_string());
    }
    cfg
}

#[test]
fn test_validate_default_devices_rejects_invalid_names() {
    for devices in [
        vec![""],
        vec!["laptop", "laptop"],
        vec!["my laptop"],
        vec!["dev/1"],
        vec!["dev\\1"],
        vec!["os-nux"],
        vec!["files"],
        vec!["vault"],
    ] {
        let config = LocalConfig {
            default_devices: devices.into_iter().map(str::to_string).collect(),
            ..Default::default()
        };
        assert!(matches!(
            config.validate(),
            Err(ConfigError::InvalidDeviceName { .. })
        ));
    }
}

#[test]
fn test_validate_default_repo_must_exist_in_repos() {
    let config = LocalConfig {
        default_repo: Some("nonexistent".to_string()),
        ..Default::default()
    };
    let err = config
        .validate()
        .expect_err("default_repo not in repos must fail");
    assert!(matches!(err, ConfigError::InvalidDefaultRepo { label } if label == "nonexistent"));
}

#[test]
fn test_validate_repos_rejects_invalid_label_or_path() {
    for (label, path, kind) in [
        ("bad label with spaces", "~/dotfiles", "label"),
        ("valid", "/etc/dotfiles", "home"),
        ("valid", "~/dotfiles/../escape", "blocked"),
        ("valid", "~/.config/dotler", "blocked"),
        ("valid", "~/repo/.git", "blocked"),
    ] {
        let err = local_with_repos(&[(label, path)], None)
            .validate()
            .expect_err("invalid repo config must fail");
        match kind {
            "label" => assert!(matches!(err, ConfigError::InvalidRepoLabel { .. })),
            "home" => assert!(matches!(err, ConfigError::InvalidHomePath { .. })),
            _ => assert!(matches!(err, ConfigError::HardBlockedPath { .. })),
        }
    }
}

#[test]
fn test_resolve_repo_explicit_valid() {
    let cfg = local_with_repos(&[("myrepo", "~/my-dots")], None);
    assert_eq!(
        cfg.resolve_repo(Some("myrepo")).unwrap(),
        ("myrepo".to_string(), expand_tilde("~/my-dots"))
    );
}

#[test]
fn test_resolve_repo_explicit_unknown() {
    let err = LocalConfig::default()
        .resolve_repo(Some("missing"))
        .expect_err("should fail");
    assert!(matches!(err, ConfigError::UnknownRepoLabel { label } if label == "missing"));
}

#[test]
fn test_resolve_repo_default_configured() {
    let cfg = local_with_repos(&[("repo1", "~/dots1"), ("repo2", "~/dots2")], Some("repo2"));
    assert_eq!(
        cfg.resolve_repo(None).unwrap(),
        ("repo2".to_string(), expand_tilde("~/dots2"))
    );
}

#[test]
fn test_resolve_repo_single_repo_auto_inference() {
    let cfg = local_with_repos(&[("only-one", "~/only-dots")], None);
    assert_eq!(
        cfg.resolve_repo(None).unwrap(),
        ("only-one".to_string(), expand_tilde("~/only-dots"))
    );
}

#[test]
fn test_resolve_repo_ambiguous_when_multiple_and_no_default() {
    let cfg = local_with_repos(&[("repo1", "~/dots1"), ("repo2", "~/dots2")], None);
    assert!(matches!(
        cfg.resolve_repo(None),
        Err(ConfigError::AmbiguousDefaultRepo)
    ));
}

#[test]
fn test_resolve_repo_no_repos_configured() {
    assert!(matches!(
        LocalConfig::default().resolve_repo(None),
        Err(ConfigError::NoReposConfigured)
    ));
}

#[test]
fn test_local_config_save_atomic() {
    let dir = tempdir().expect("tempdir");
    let config_path = dir.path().join("config.toml");

    let mut repos = BTreeMap::new();
    repos.insert("dotfiles".to_string(), "~/my-dots".to_string());
    let config = LocalConfig {
        default_devices: vec!["laptop".to_string()],
        default_repo: Some("dotfiles".to_string()),
        use_keyring: true,
        repos,
    };

    config
        .save_atomic(&config_path)
        .expect("atomic save must succeed");
    assert!(config_path.exists());

    let raw_saved = fs::read_to_string(&config_path).expect("read saved config");
    assert!(raw_saved.contains(
        "# Priority-ordered device profile names for path matching\ndefault_devices = [\"laptop\"]"
    ));
    assert!(raw_saved.contains(
        "# Default repository label used when --repo is omitted\ndefault_repo = \"dotfiles\""
    ));
    assert!(
        raw_saved
            .contains("# Store and retrieve vault passphrases via OS keyring\nuse_keyring = true")
    );
    assert!(
        raw_saved.contains("# Registered dotfile repositories (<label> = \"~/path\")\n[repos]")
    );

    let loaded = LocalConfig::load(&config_path).expect("loaded config must succeed");
    assert_eq!(loaded, config);
}

#[test]
fn test_local_config_use_keyring_default_and_explicit_false() {
    let default_cfg = LocalConfig::parse("").expect("empty config should parse");
    assert!(default_cfg.use_keyring);

    let disabled_cfg =
        LocalConfig::parse("use_keyring = false\n").expect("use_keyring = false should parse");
    assert!(!disabled_cfg.use_keyring);

    let dir = tempdir().expect("tempdir");
    let config_path = dir.path().join("config.toml");
    disabled_cfg
        .save_atomic(&config_path)
        .expect("atomic save must succeed");
    let reloaded = LocalConfig::load(&config_path).expect("reload must succeed");
    assert!(!reloaded.use_keyring);
}

#[test]
fn test_find_ancestor_repo_dir_walks_upward_to_nearest_dotler_toml() {
    let dir = tempdir().expect("tempdir");
    let repo_root = dir.path().join("my-dotfiles");
    let nested_sub = repo_root.join("nvim").join("lua").join("plugins");
    fs::create_dir_all(&nested_sub).unwrap();

    assert_eq!(find_ancestor_repo_dir(&nested_sub), None);

    fs::write(repo_root.join("dotler.toml"), "[nvim]\nfiles = \"+ *\"\n").unwrap();
    assert_eq!(find_ancestor_repo_dir(&nested_sub), Some(repo_root.clone()));
    assert_eq!(find_ancestor_repo_dir(&repo_root), Some(repo_root));
}

#[test]
fn test_format_home_repo_path_normalizes_and_rejects_outside_home() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("home");
    let outside = dir.path().join("outside");
    fs::create_dir_all(&home).unwrap();
    fs::create_dir_all(&outside).unwrap();

    assert_eq!(format_home_repo_path(&home, &home).unwrap(), "~");
    assert_eq!(
        format_home_repo_path(&home.join("dots/personal"), &home).unwrap(),
        "~/dots/personal"
    );

    let err = format_home_repo_path(&outside.join("dots"), &home).unwrap_err();
    assert!(matches!(err, ConfigError::InvalidHomePath { .. }));

    let err_rel_escape = format_home_repo_path(&home.join("../outside/dots"), &home).unwrap_err();
    assert!(matches!(
        err_rel_escape,
        ConfigError::InvalidHomePath { .. }
    ));

    let err_dotler = format_home_repo_path(&home.join(".config/dotler/repo"), &home).unwrap_err();
    assert!(matches!(err_dotler, ConfigError::HardBlockedPath { .. }));

    #[cfg(unix)]
    {
        let link_home = dir.path().join("home_link");
        std::os::unix::fs::symlink(&home, &link_home).unwrap();
        assert_eq!(
            format_home_repo_path(&link_home.join("work/dots"), &home).unwrap(),
            "~/work/dots"
        );

        let escape_link = home.join("escape");
        std::os::unix::fs::symlink(&outside, &escape_link).unwrap();
        let err_escape = format_home_repo_path(&escape_link, &home).unwrap_err();
        assert!(matches!(err_escape, ConfigError::InvalidHomePath { .. }));

        let broken_escape = home.join("broken_escape");
        std::os::unix::fs::symlink(outside.join("future_repo"), &broken_escape).unwrap();
        let err_broken = format_home_repo_path(&broken_escape, &home).unwrap_err();
        assert!(matches!(err_broken, ConfigError::InvalidHomePath { .. }));
    }
}

#[test]
fn test_resolve_home_for_config_path_and_candidate_repos() {
    let dir = tempdir().expect("tempdir");
    let home = dir.path().join("h");
    let cfg_path = home.join(".config").join("dotler").join("config.toml");
    assert_eq!(resolve_home_for_config_path(&cfg_path), home);

    let repo_a = home.join("dots_a");
    let mut cfg = LocalConfig::default();
    cfg.repos
        .insert("a".to_string(), repo_a.to_string_lossy().to_string());
    let candidates = cfg.candidate_repos_with_cwd();
    assert!(
        candidates
            .iter()
            .any(|(label, path)| label == "a" && path == &repo_a)
    );
}

#[test]
fn test_resolve_repo_path_from_dir_uses_collision_free_label_for_unregistered_cwd() {
    let dir = tempdir().expect("tempdir");
    let registered_dir = dir.path().join("registered/dotfiles");
    let unregistered_a = dir.path().join("tmp_a/dotfiles");
    let unregistered_b = dir.path().join("tmp_b/dotfiles");
    for d in [&registered_dir, &unregistered_a, &unregistered_b] {
        fs::create_dir_all(d).unwrap();
        fs::write(
            d.join("dotler.toml"),
            "[shell]\nos-nux = \"~\"\nfiles = \"+ .bashrc\"\n",
        )
        .unwrap();
    }

    let mut cfg = LocalConfig {
        default_repo: Some("dotfiles".to_string()),
        ..Default::default()
    };
    cfg.repos.insert(
        "dotfiles".to_string(),
        registered_dir.to_string_lossy().to_string(),
    );

    // Registered repo still resolves to its configured label
    let (reg_label, reg_path) =
        resolve_repo_path_from_dir(&cfg, None, Some(&registered_dir)).unwrap();
    assert_eq!(reg_label, "dotfiles");
    assert_eq!(reg_path, registered_dir);

    // Unregistered repo with colliding basename gets deterministic `unregistered:<16-hex>` label
    let (unreg_label_a1, unreg_path_a) =
        resolve_repo_path_from_dir(&cfg, None, Some(&unregistered_a)).unwrap();
    let (unreg_label_a2, _) =
        resolve_repo_path_from_dir(&cfg, None, Some(&unregistered_a)).unwrap();
    let (unreg_label_b, _) = resolve_repo_path_from_dir(&cfg, None, Some(&unregistered_b)).unwrap();

    assert_eq!(unreg_path_a, unregistered_a);
    assert_eq!(unreg_label_a1, unreg_label_a2);
    assert!(unreg_label_a1.starts_with("unregistered:"));
    assert_eq!(unreg_label_a1.len(), "unregistered:".len() + 16);
    assert_ne!(unreg_label_a1, "dotfiles");
    assert_ne!(unreg_label_a1, unreg_label_b);
}
