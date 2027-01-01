use super::*;

#[test]
fn test_repo_config_parsing_with_vault() {
    let content = r#"
vault_id = "0123456789abcdef"
password_slot = "cGFzc3dvcmRfc2xvdF9wbGFjZWhvbGRlcg=="
recovery_slot = "cmVjb3Zlcnlfc2xvdF9wbGFjZWhvbGRlcg=="
vault_hint = "optional hint"

[nvim]
files = """
+ init.lua
+ lua/*
"""
laptop = "~/.config/nvim"
os-nux = "~/.config/nvim"

[vault]
files = "+ config.hcl"
os-nux = "~/.config/vault"
"#;
    let config = RepoConfig::parse(content).expect("repo config with root vault keys should parse");
    assert!(config.vault.is_some());
    let vault = config.vault.unwrap();
    assert_eq!(vault.vault_id, "0123456789abcdef");
    assert_eq!(vault.vault_hint.as_deref(), Some("optional hint"));
    assert_eq!(config.groups.len(), 2);
    assert!(config.groups.contains_key("nvim"));
    assert!(config.groups.contains_key("vault"));
}

#[test]
fn test_insert_vault_root_keys_below_header_comment() {
    let initial = format!(
        "{}\n\n# [bash]\n# os-nux = \"~\"\n",
        crate::agent::briefing::DOTLER_TOML_AI_HINT.trim_end()
    );
    let vault = VaultConfig {
        vault_id: "0123456789abcdef".to_string(),
        password_slot: "cGFzc3dvcmQ=".to_string(),
        recovery_slot: "cmVjb3Zlcnk=".to_string(),
        vault_hint: Some("pet name".to_string()),
    };
    let inserted = insert_vault_root_keys(&initial, &vault);
    let banner_end = inserted
        .find("# ──────────────────────────────────────────────────────────────────")
        .unwrap();
    let vault_pos = inserted.find("vault_id = \"0123456789abcdef\"").unwrap();
    let hint_pos = inserted.find("vault_hint = \"pet name\"").unwrap();
    let bash_pos = inserted.find("# [bash]").unwrap();
    assert!(banner_end < vault_pos);
    assert!(vault_pos < hint_pos);
    assert!(hint_pos < bash_pos);
}

#[test]
fn test_repo_config_parsing_without_vault() {
    let content = r#"
[git]
files = "+ config"
os-nux = "~/.config/git"
"#;
    let config = RepoConfig::parse(content).expect("repo config without vault should parse");
    assert!(config.vault.is_none());
    assert!(config.groups.contains_key("git"));
}

#[test]
fn test_vault_config_deny_unknown_fields() {
    let content = r#"
vault_id = "0123456789abcdef"
password_slot = "cGFzc3dvcmQ="
recovery_slot = "cmVjb3Zlcnk="
extra_field = "unexpected"
"#;
    let err = RepoConfig::parse(content).expect_err("unknown root field must fail");
    assert!(matches!(
        err,
        ConfigError::UnknownField { .. } | ConfigError::TomlSyntaxError(_)
    ));
}

#[test]
fn test_overridden_encrypt_rule_does_not_require_vault() {
    let content = r#"
[bash]
os-nux = "~"
os-mac = "~"
os-win = "~"
os-bsd = "~"
files = """
- *
+e .bashrc
+ .bashrc
"""
"#;
    let config =
        RepoConfig::parse(content).expect("overridden enc rule must not require [vault] section");
    let rules = parse_selection_rules(&config.groups["bash"].files).unwrap();
    assert!(!rules_have_effective_encryption(&rules));
    assert_eq!(
        evaluate_selection(&rules, ".bashrc"),
        Some(SelectionMode::PlaintextInclude)
    );
}

#[test]
fn test_vault_required_when_encrypted_rule_present() {
    for toml in [
        "[secrets]\nfiles = \"+e id_rsa\"\nos-nux = \"~/.ssh\"\n",
        "[secrets]\nfiles = \"+et credentials.toml\"\nos-nux = \"~/.config/app\"\n",
    ] {
        let err = RepoConfig::parse(toml).expect_err("enc rule without vault must fail");
        assert!(matches!(err, ConfigError::MissingVaultConfig));
    }
}

#[test]
fn test_load_without_vault_check_allows_encrypted_rules_before_vault_init() {
    let dir = tempfile::tempdir().unwrap();
    let manifest_path = dir.path().join("dotler.toml");
    fs::write(
        &manifest_path,
        "[shell]\nos-nux = \"~\"\nfiles = \"+e secret.txt\"\n",
    )
    .unwrap();

    assert!(matches!(
        RepoConfig::load(&manifest_path),
        Err(ConfigError::MissingVaultConfig)
    ));
    let loaded = RepoConfig::load_without_vault_check(&manifest_path)
        .expect("load_without_vault_check must allow encrypted rules before vault init");
    assert!(loaded.vault.is_none());
    assert!(loaded.groups.contains_key("shell"));
}

#[test]
fn test_nested_group_hierarchy_parsing_derivation_and_roundtrip() {
    let content = r#"
vault_id = "0123456789abcdef"
password_slot = "cGFzc3dvcmQ="
recovery_slot = "cmVjb3Zlcnk="

[vault]
laptop = "~/my-notes"
os-nux = "./notes"
os-mac = "./notes"
files = "+ee *"

[vault.sleep]
files = "+ee *"

[vault.problems.work]
files = "+e *.md"
"#;
    let cfg = RepoConfig::parse(content).expect("nested hierarchy should parse");
    assert!(cfg.groups.contains_key("vault"));
    assert!(cfg.groups.contains_key("vault.sleep"));
    assert!(cfg.groups.contains_key("vault.problems.work"));
    assert!(!cfg.groups.contains_key("vault.problems"));

    let os = OsInfo::new("arch", "nux");
    assert_eq!(
        cfg.resolve_target_path("vault.sleep", &[], &os).as_deref(),
        Some("./notes/sleep")
    );
    assert_eq!(
        cfg.resolve_target_path("vault.problems.work", &["laptop".to_string()], &os)
            .as_deref(),
        Some("~/my-notes/problems/work")
    );
    assert_eq!(
        cfg.resolve_owning_group("vault", "problems/work/secret.md"),
        ("vault.problems.work", "secret.md".to_string())
    );
    assert_eq!(
        cfg.resolve_owning_group("vault", "problems/general.md"),
        ("vault", "problems/general.md".to_string())
    );
    assert_eq!(
        cfg.matching_groups(&["vault".to_string()]).unwrap(),
        vec!["vault", "vault.problems.work", "vault.sleep"]
    );

    let serialized = toml::to_string_pretty(&cfg).expect("serialize nested groups");
    assert!(serialized.contains("[vault]"));
    assert!(serialized.contains("[vault.sleep]"));
    assert!(serialized.contains("[vault.problems.work]"));
    assert!(!serialized.contains("[\"vault.sleep\"]"));
    let reparsed = RepoConfig::parse(&serialized).expect("reparse serialized nested groups");
    assert_eq!(reparsed, cfg);
}

#[test]
fn test_nested_group_anchor_only_root_and_validation_errors() {
    let anchor_toml = r#"
[config]
os-nux = "~/.config"

[config.nvim]
files = "+ init.lua"
"#;
    let anchor_cfg = RepoConfig::parse(anchor_toml).expect("anchor root should parse");
    assert!(anchor_cfg.is_anchor_only_group("config"));
    let serialized = toml::to_string_pretty(&anchor_cfg).unwrap();
    let reparsed = RepoConfig::parse(&serialized).unwrap();
    assert_eq!(reparsed, anchor_cfg);

    // Path keys inside sub-group must fail.
    let sub_with_path = "[vault]\nos-nux = \"./notes\"\n[vault.sleep]\nos-nux = \"./notes/sleep\"\nfiles = \"+ *\"\n";
    assert!(matches!(
        RepoConfig::parse(sub_with_path),
        Err(ConfigError::InvalidGroupHierarchy { .. })
    ));

    // Empty leaf sub-group without files must fail.
    let empty_leaf = "[vault]\nos-nux = \"./notes\"\n[vault.sleep]\n";
    assert!(matches!(
        RepoConfig::parse(empty_leaf),
        Err(ConfigError::InvalidGroupHierarchy { .. })
    ));

    // Sub-group whose root defines no paths must fail.
    let missing_root_paths = "[vault.sleep]\nfiles = \"+ *\"\n";
    assert!(matches!(
        RepoConfig::parse(missing_root_paths),
        Err(ConfigError::InvalidGroupHierarchy { .. })
    ));

    // Quoted slash, traversal, or quoted dot in group segment must fail.
    assert!(matches!(
        RepoConfig::parse("[\"vault/sleep\"]\nos-nux = \"./notes\"\nfiles = \"+ *\"\n"),
        Err(ConfigError::HardBlockedPath { .. })
    ));
    assert!(matches!(
        RepoConfig::parse("[\"../escape\"]\nos-nux = \"./notes\"\nfiles = \"+ *\"\n"),
        Err(ConfigError::HardBlockedPath { .. })
    ));
    assert!(matches!(
        RepoConfig::parse("[\"vault.sleep\"]\nos-nux = \"./notes\"\nfiles = \"+ *\"\n"),
        Err(ConfigError::InvalidGroupHierarchy { .. })
    ));
}

#[test]
fn test_update_vault_manifest_handles_single_quotes_whitespace_crlf_and_comments() {
    let old_cfg = VaultConfig {
        vault_id: "0123456789abcdef".to_string(),
        password_slot: "old_pw_slot".to_string(),
        recovery_slot: "old_rec_slot".to_string(),
        vault_hint: Some("old hint".to_string()),
    };
    let new_cfg = VaultConfig {
        vault_id: "fedcba9876543210".to_string(),
        password_slot: "new_pw_slot".to_string(),
        recovery_slot: "new_rec_slot".to_string(),
        vault_hint: None,
    };

    let manifest = concat!(
        "# Example: vault_id = \"0123456789abcdef\"\r\n",
        "# vault_hint = \"old hint\"\r\n",
        "vault_id   =   '0123456789abcdef' # inline note\r\n",
        "password_slot='old_pw_slot'\r\n",
        "recovery_slot  =  'old_rec_slot'\r\n",
        "vault_hint = 'old hint'\r\n",
        "\r\n",
        "[shell]\r\n",
        "os-nux = \"~\"\r\n",
        "files = \"+ .bashrc\"\r\n"
    );

    let updated = update_vault_manifest_section(manifest, &old_cfg, &new_cfg);
    assert!(updated.contains("# Example: vault_id = \"0123456789abcdef\"\r\n"));
    assert!(updated.contains("# vault_hint = \"old hint\"\r\n"));
    assert!(updated.contains("vault_id = \"fedcba9876543210\" # inline note\r\n"));
    assert!(updated.contains("password_slot = \"new_pw_slot\"\r\n"));
    assert!(updated.contains("recovery_slot = \"new_rec_slot\"\r\n"));
    assert!(!updated.contains("vault_hint = 'old hint'"));

    let parsed = RepoConfig::parse(&updated).expect("updated CRLF manifest must parse");
    assert_eq!(parsed.vault, Some(new_cfg.clone()));

    let with_added_hint = VaultConfig {
        vault_hint: Some("brand new hint".to_string()),
        ..new_cfg.clone()
    };
    let updated_with_hint = update_vault_manifest_section(&updated, &new_cfg, &with_added_hint);
    assert!(
        updated_with_hint
            .contains("recovery_slot = \"new_rec_slot\"\r\nvault_hint = \"brand new hint\"\r\n")
    );
    let parsed2 =
        RepoConfig::parse(&updated_with_hint).expect("manifest with inserted hint must parse");
    assert_eq!(parsed2.vault, Some(with_added_hint));
}

#[test]
fn test_subgroup_delegation_and_owning_group_normalize_windows_backslashes() {
    let content = r#"
[vault]
os-nux = "./notes"
os-win = "./notes"
files = "+ *"

[vault.sleep]
files = "+ *"

[vault.problems.work]
files = "+ *.md"
"#;
    let cfg = RepoConfig::parse(content).expect("nested hierarchy should parse");
    let descendants = cfg.descendant_subpaths("vault");

    assert!(is_delegated_to_subgroup(r"sleep\note.md", &descendants));
    assert!(is_delegated_to_subgroup(
        r"problems\work\todo.md",
        &descendants
    ));
    assert!(!is_delegated_to_subgroup(
        r"problems\other.md",
        &descendants
    ));

    assert_eq!(
        cfg.resolve_owning_group("vault", r"sleep\note.md"),
        ("vault.sleep", "note.md".to_string())
    );
    assert_eq!(
        cfg.resolve_owning_group("vault", r"problems\work\deep\item.md"),
        ("vault.problems.work", "deep/item.md".to_string())
    );
    assert_eq!(path_to_slash_string(Path::new(r"a\b\c.txt")), "a/b/c.txt");
}
