use super::*;
use crate::config::ConfigError;
use crate::config::repo::RepoConfig;
use crate::config::selection::{
    SelectionMode, evaluate_selection, parse_selection_rules, rules_have_effective_encryption,
};

fn resolve_with_paths(paths: &[(&str, &str)]) -> Option<String> {
    let mut group = GroupConfig::default();
    for &(k, v) in paths {
        group.paths.insert(k.to_string(), v.to_string());
    }
    resolve_group_target_path(&group, &["laptop".to_string()], &OsInfo::new("arch", "nux"))
}

#[test]
fn test_device_os_cascading_custom_device_first() {
    let res = resolve_with_paths(&[
        ("laptop", "~/laptop/path"),
        ("os-arch", "~/arch/path"),
        ("os-nux", "~/linux/path"),
    ]);
    assert_eq!(res.as_deref(), Some("~/laptop/path"));
}

#[test]
fn test_device_os_cascading_distro_fallback() {
    let res = resolve_with_paths(&[
        ("desktop", "~/desktop/path"),
        ("os-arch", "~/arch/path"),
        ("os-nux", "~/linux/path"),
    ]);
    assert_eq!(res.as_deref(), Some("~/arch/path"));
}

#[test]
fn test_device_os_cascading_family_fallback() {
    let res = resolve_with_paths(&[
        ("desktop", "~/desktop/path"),
        ("os-debian", "~/debian/path"),
        ("os-nux", "~/linux/path"),
    ]);
    assert_eq!(res.as_deref(), Some("~/linux/path"));
}

#[test]
fn test_device_os_cascading_skip_when_unmatched() {
    assert_eq!(
        resolve_with_paths(&[("workstation", "~/work/path"), ("os-mac", "~/mac/path")]),
        None
    );
}

#[test]
fn test_reject_unknown_os_key() {
    let err = RepoConfig::parse("[shell]\nfiles = \"+ zshrc\"\nos-ubntu = \"~/.zshrc\"\n")
        .expect_err("typo in OS key must fail");
    assert!(matches!(err, ConfigError::UnknownOsKey { key, .. } if key == "os-ubntu"));
}

#[test]
fn test_detect_cross_group_file_collision() {
    let repo = RepoConfig::parse(
        "[nvim]\nfiles = \"+ conf\"\nos-nux = \"~/.config/app\"\n[vim]\nfiles = \"+ conf\"\nos-nux = \"~/.config/app\"\n",
    )
    .expect("valid syntax");
    let err = repo
        .detect_cross_group_collisions(&[], &OsInfo::new("arch", "nux"))
        .expect_err("collision must be detected");
    assert!(matches!(
        err,
        ConfigError::CrossGroupFileCollision { path, group1, group2 }
            if path == "~/.config/app/conf" && group1 == "nvim" && group2 == "vim"
    ));
}

#[test]
fn test_detect_cross_group_shared_home_distinct_files_allowed() {
    let repo = RepoConfig::parse(
        "[zsh]\nfiles = \"+ .zshrc\"\nos-nux = \"~\"\n[git]\nfiles = \"+ .gitconfig\"\nos-nux = \"~\"\n",
    )
    .expect("valid syntax");
    assert!(
        repo.detect_cross_group_collisions(&[], &OsInfo::new("arch", "nux"))
            .is_ok()
    );
}

#[test]
fn test_detect_cross_group_wildcard_overlaps_concrete_file() {
    let repo = RepoConfig::parse(
        "[all_conf]\nfiles = \"+ *.conf\"\nos-nux = \"~/.config/app\"\n[app_conf]\nfiles = \"+ custom.conf\"\nos-nux = \"~/.config/app\"\n",
    )
    .expect("valid syntax");
    let err = repo
        .detect_cross_group_collisions(&[], &OsInfo::new("arch", "nux"))
        .expect_err("overlap must collide");
    assert!(
        matches!(err, ConfigError::CrossGroupFileCollision { path, .. } if path == "~/.config/app/custom.conf")
    );
}

#[test]
fn test_detect_cross_group_wildcard_with_exclusion_allows_separate_group() {
    let repo = RepoConfig::parse(
        "[all_conf]\nfiles = \"+ *.conf\\n- custom.conf\"\nos-nux = \"~/.config/app\"\n[app_conf]\nfiles = \"+ custom.conf\"\nos-nux = \"~/.config/app\"\n",
    )
    .expect("valid syntax");
    assert!(
        repo.detect_cross_group_collisions(&[], &OsInfo::new("arch", "nux"))
            .is_ok()
    );
}

#[test]
fn test_standalone_directory_include_rule_and_cross_group_collision() {
    let os_info = OsInfo::new("arch", "nux");
    let rules = parse_selection_rules("+ lua\n+ lua/plugins/").expect("rules should parse");
    assert_eq!(
        evaluate_selection(&rules, "lua/init.lua"),
        Some(SelectionMode::PlaintextInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "lua/plugins/lsp.lua"),
        Some(SelectionMode::PlaintextInclude)
    );
    assert_eq!(evaluate_selection(&rules, "other/file.lua"), None);

    for toml in [
        "[g1]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ lua\"\n[g2]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ lua/init.lua\"\n",
        "[g1]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ lua\"\n[g2]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ lua/*\"\n",
        "[g1]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ lua\"\n[g2]\nos-nux = \"~/.config/nvim/lua\"\nfiles = \"+ *\"\n",
    ] {
        let repo = RepoConfig::parse(toml).expect("valid syntax");
        assert!(matches!(
            repo.detect_cross_group_collisions(&[], &os_info),
            Err(ConfigError::CrossGroupFileCollision { .. })
        ));
    }

    let sep = RepoConfig::parse(
        "[g1]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ *\\n- lua/*\"\n[g2]\nos-nux = \"~/.config/nvim\"\nfiles = \"+ lua/\"\n",
    )
    .expect("valid syntax");
    assert!(sep.detect_cross_group_collisions(&[], &os_info).is_ok());

    let overridden = parse_selection_rules("+e secrets\n- secrets/*").unwrap();
    assert!(!rules_have_effective_encryption(&overridden));
}

#[test]
fn test_cross_group_collision_cwd_paths_and_roots() {
    let os_info = OsInfo::new("arch", "nux");

    // Same file under `.` and `./` collides statically.
    let cwd_same = RepoConfig::parse(
        "[g1]\nos-nux = \".\"\nfiles = \"+ .env\"\n[g2]\nos-nux = \"./\"\nfiles = \"+ .env\"\n",
    )
    .unwrap();
    assert!(matches!(
        cwd_same.detect_cross_group_collisions(&[], &os_info),
        Err(ConfigError::CrossGroupFileCollision { .. })
    ));

    // `.` + `config/app.toml` vs `./config` + `app.toml` collides statically.
    let cwd_nested = RepoConfig::parse(
        "[g1]\nos-nux = \".\"\nfiles = \"+ config/app.toml\"\n[g2]\nos-nux = \"./config\"\nfiles = \"+ app.toml\"\n",
    )
    .unwrap();
    assert!(matches!(
        cwd_nested.detect_cross_group_collisions(&[], &os_info),
        Err(ConfigError::CrossGroupFileCollision { .. })
    ));

    // `~` + `.env` vs `.` + `.env` only collides when `cwd == home_dir`.
    let mixed = RepoConfig::parse(
        "[home_grp]\nos-nux = \"~\"\nfiles = \"+ .env\"\n[cwd_grp]\nos-nux = \".\"\nfiles = \"+ .env\"\n",
    )
    .unwrap();
    let tmp = tempfile::tempdir().unwrap();
    let home_dir = tmp.path().join("home");
    let project_dir = tmp.path().join("project");
    fs::create_dir_all(&home_dir).unwrap();
    fs::create_dir_all(&project_dir).unwrap();

    assert!(
        mixed
            .detect_cross_group_collisions_with_roots(&[], &os_info, &home_dir, &project_dir)
            .is_ok()
    );
    assert!(matches!(
        mixed.detect_cross_group_collisions_with_roots(&[], &os_info, &home_dir, &home_dir),
        Err(ConfigError::CrossGroupFileCollision { .. })
    ));
}

#[test]
fn test_nested_subgroup_delegation_avoids_parent_collision_while_catching_peer_overlap() {
    let os_info = OsInfo::new("arch", "nux");
    let valid_hierarchy = r#"
vault_id = "0123456789abcdef"
password_slot = "cGFzc3dvcmQ="
recovery_slot = "cmVjb3Zlcnk="

[vault]
os-nux = "./notes"
files = "+ee *"

[vault.sleep]
files = "+ee *"

[vault.problems]
files = "+ee *"
"#;
    let cfg = RepoConfig::parse(valid_hierarchy).unwrap();
    assert!(cfg.detect_cross_group_collisions(&[], &os_info).is_ok());

    let peer_overlap =
        format!("{valid_hierarchy}\n[rogue]\nos-nux = \"./notes/goals\"\nfiles = \"+ *\"\n");
    let cfg_rogue = RepoConfig::parse(&peer_overlap).unwrap();
    assert!(matches!(
        cfg_rogue.detect_cross_group_collisions(&[], &os_info),
        Err(ConfigError::CrossGroupFileCollision { .. })
    ));

    let peer_sub_overlap = format!(
        "{valid_hierarchy}\n[rogue_sleep]\nos-nux = \"./notes/sleep\"\nfiles = \"+ log.md\"\n"
    );
    let cfg_rogue_sub = RepoConfig::parse(&peer_sub_overlap).unwrap();
    assert!(matches!(
        cfg_rogue_sub.detect_cross_group_collisions(&[], &os_info),
        Err(ConfigError::CrossGroupFileCollision { .. })
    ));
}

#[test]
fn test_detect_cross_group_empty_files_claims_no_files() {
    let os_info = OsInfo::new("arch", "nux");
    let repo = RepoConfig::parse(
        "[empty_group]\nfiles = \"\"\nos-nux = \"~\"\n[shell]\nfiles = \"+ .bashrc\"\nos-nux = \"~\"\n[comment_only]\nfiles = \"# nothing enabled yet\\n\"\nos-nux = \"~\"\n",
    )
    .expect("valid syntax");
    assert!(
        repo.detect_cross_group_collisions(&[], &os_info).is_ok(),
        "groups with empty files (allowlist-by-default) must not claim base dir or collide"
    );
}
