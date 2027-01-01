use super::*;

#[test]
fn test_selection_rules_parsing_standard_syntax() {
    let content = "\n# Plaintext include\nconfig.json\n# Encrypted include\nid_ed25519 enc\n# Template include\n.gitconfig tpl\n# Encrypted template include (both attribute orders)\ncredentials.toml enc tpl\nsecrets.toml tpl enc\n# Exclusion\n!temp*\n";
    let rules = parse_selection_rules(content).expect("rules should parse cleanly");
    let expected = [
        ("config.json", SelectionMode::PlaintextInclude, 3),
        ("id_ed25519", SelectionMode::EncryptedInclude, 5),
        (".gitconfig", SelectionMode::TemplateInclude, 7),
        (
            "credentials.toml",
            SelectionMode::EncryptedTemplateInclude,
            9,
        ),
        ("secrets.toml", SelectionMode::EncryptedTemplateInclude, 10),
        ("temp*", SelectionMode::Exclude, 12),
    ];
    assert_eq!(rules.len(), expected.len());
    for (rule, (pat, mode, line_no)) in rules.iter().zip(expected) {
        assert_eq!(rule, &SelectionRule::new(pat.to_string(), mode, line_no));
    }
}

#[test]
fn test_selection_rules_invalid_attribute_error_with_line_number() {
    let content = "item1\nitem2\nitem3 encrpyt\nitem4";
    let err = parse_selection_rules(content).expect_err("misspelled attribute must fail");
    match err {
        ConfigError::InvalidSelectionAttribute {
            attribute,
            line_no,
            hint,
        } => {
            assert_eq!(attribute, "encrpyt");
            assert_eq!(line_no, 3);
            assert!(hint.contains("enc"));
            assert!(hint.contains("tpl"));
        }
        other => panic!("expected InvalidSelectionAttribute, got {other:?}"),
    }

    for legacy in ["encrypt", "template", "tmp", "tmpl"] {
        let line = format!("secret.txt {legacy}");
        let err = parse_selection_rules(&line).expect_err("legacy/alias attribute must fail");
        match err {
            ConfigError::InvalidSelectionAttribute {
                attribute, hint, ..
            } => {
                assert_eq!(attribute, legacy);
                assert!(hint.contains("enc") && hint.contains("tpl"));
            }
            other => panic!("expected InvalidSelectionAttribute, got {other:?}"),
        }
    }
}

#[test]
fn test_selection_rules_last_match_wins_precedence() {
    let content = r#"
* enc
*.pub
!known_hosts*
"#;
    let rules = parse_selection_rules(content).expect("rules should parse");

    let mode_key = evaluate_selection(&rules, "id_ed25519");
    assert_eq!(mode_key, Some(SelectionMode::EncryptedInclude));

    let mode_pub = evaluate_selection(&rules, "id_ed25519.pub");
    assert_eq!(mode_pub, Some(SelectionMode::PlaintextInclude));

    let mode_known = evaluate_selection(&rules, "known_hosts.old");
    assert_eq!(mode_known, Some(SelectionMode::Exclude));

    let mode_other = evaluate_selection(&rules, "other.file");
    assert_eq!(mode_other, Some(SelectionMode::EncryptedInclude));
}

#[test]
fn test_directory_prefix_matching_without_wildcard_suffix() {
    let content = "\n*\n!cache\n!logs/\nsecrets enc\nplugins/ enc\n!plugins/disabled\n";
    let rules = parse_selection_rules(content).expect("rules should parse");
    for (path, expected) in [
        ("init.lua", Some(SelectionMode::PlaintextInclude)),
        ("cache/state.json", Some(SelectionMode::Exclude)),
        ("cache/sub/deep.bin", Some(SelectionMode::Exclude)),
        (
            "cache_other/state.json",
            Some(SelectionMode::PlaintextInclude),
        ),
        ("logs/app.log", Some(SelectionMode::Exclude)),
        ("logs/2026/11/debug.log", Some(SelectionMode::Exclude)),
        ("secrets/api_key.txt", Some(SelectionMode::EncryptedInclude)),
        (
            "secrets/nested/token",
            Some(SelectionMode::EncryptedInclude),
        ),
        (
            "plugins/telescope/init.lua",
            Some(SelectionMode::EncryptedInclude),
        ),
        ("plugins/disabled/init.lua", Some(SelectionMode::Exclude)),
    ] {
        assert_eq!(evaluate_selection(&rules, path), expected, "path: {path}");
    }
    assert!(rules_have_effective_encryption(&rules));
}

#[test]
fn test_glob_pattern_wildcards_ranges_and_invalid_syntax() {
    assert!(GlobPattern::new("c?t").unwrap().matches("cat"));
    assert!(!GlobPattern::new("c?t").unwrap().matches("caat"));
    assert!(GlobPattern::new("k[!e]tteh").unwrap().matches("kitteh"));
    assert!(!GlobPattern::new("k[!e]tteh").unwrap().matches("ketteh"));
    assert!(
        GlobPattern::new("file[0-9].conf")
            .unwrap()
            .matches("file7.conf")
    );
    assert!(
        !GlobPattern::new("file[0-9].conf")
            .unwrap()
            .matches("filea.conf")
    );
    assert!(GlobPattern::new("**/init.lua").unwrap().matches("init.lua"));
    assert!(
        GlobPattern::new("**/init.lua")
            .unwrap()
            .matches("a/b/init.lua")
    );

    assert!(GlobPattern::new("***").is_err());
    assert!(GlobPattern::new("a**b").is_err());
    assert!(GlobPattern::new("[unclosed").is_err());
}

#[test]
fn test_enc_cont_and_enc_full_combinations_and_literal_detection() {
    let content = "\n* enc=full\nid_ed25519 enc=cont\nconfig enc=cont tpl\n*.secret tpl enc=full\ndir_rules/ enc=full\nliteral_secret.pem enc=full\noverridden.pem enc=full\noverridden.pem\n!known_hosts*\n";
    let rules = parse_selection_rules(content).expect("enc=cont and enc=full should parse");

    assert_eq!(
        evaluate_selection(&rules, "clients/acme/key"),
        Some(SelectionMode::FullEncryptedInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "id_ed25519"),
        Some(SelectionMode::EncryptedInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "config"),
        Some(SelectionMode::EncryptedTemplateInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "app.secret"),
        Some(SelectionMode::FullEncryptedTemplateInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "overridden.pem"),
        Some(SelectionMode::PlaintextInclude)
    );
    assert!(rules_have_effective_encryption(&rules));
    assert!(rules_have_effective_full_encryption(&rules));

    let literals = find_literal_full_enc_rules(&rules, None, None);
    assert_eq!(literals, vec![(7, "literal_secret.pem".to_string())]);

    for invalid in [
        "a.txt enc enc=full",
        "a.txt enc=cont enc=full",
        "a.txt enc=name",
        "a.txt fenc",
        "!a.txt enc=full",
    ] {
        assert!(
            matches!(
                parse_selection_rules(invalid),
                Err(ConfigError::InvalidSelectionAttribute { .. })
            ),
            "expected InvalidSelectionAttribute for '{invalid}'"
        );
    }
}

#[test]
fn test_windows_backslash_paths_match_selection_rules() {
    let content =
        "\n*\n!cache\nsecrets enc\nplugins/ enc=full\n!plugins/disabled\n**/init.lua tpl\n";
    let rules = parse_selection_rules(content).expect("rules should parse");
    for (path, expected) in [
        (r"cache\state.json", Some(SelectionMode::Exclude)),
        (r".\cache\sub\deep.bin", Some(SelectionMode::Exclude)),
        (
            r"secrets\api_key.txt",
            Some(SelectionMode::EncryptedInclude),
        ),
        (
            r"plugins\telescope\config.lua",
            Some(SelectionMode::FullEncryptedInclude),
        ),
        (r"plugins\disabled\config.lua", Some(SelectionMode::Exclude)),
        (r"lua\nested\init.lua", Some(SelectionMode::TemplateInclude)),
    ] {
        assert_eq!(evaluate_selection(&rules, path), expected, "path: {path}");
    }
}

#[test]
fn test_glob_pattern_linear_time_on_adversarial_repeated_wildcards() {
    let pattern = format!("{}*b", "*a".repeat(25));
    let non_matching = "a".repeat(80);
    let matching = format!("{}b", "a".repeat(80));

    let glob = GlobPattern::new(&pattern).expect("valid glob pattern");
    assert!(!glob.matches(&non_matching));
    assert!(glob.matches(&matching));
    assert!(
        GlobPattern::new("**/init.lua")
            .unwrap()
            .matches(r"a\b\init.lua")
    );
}

#[test]
fn test_malformed_glob_syntax_rejected_fail_fast() {
    for invalid in [
        "***",
        "foo/***/*.conf",
        "a**b",
        "foo[bar",
        "!***",
        "!foo[bar",
        "a**b enc",
    ] {
        assert!(
            matches!(
                parse_selection_rules(invalid),
                Err(ConfigError::InvalidSelectionAttribute { .. })
            ),
            "expected malformed glob '{invalid}' to fail parsing"
        );
    }
}

#[test]
fn test_trailing_and_nested_double_star_globs_match_recursively() {
    // Direct GlobPattern coverage for **, dir/**, a/**/b, **/foo/**
    let all = GlobPattern::new("**").unwrap();
    assert!(all.matches("init.lua"));
    assert!(all.matches("a/b/c.toml"));

    let themes = GlobPattern::new("themes/**").unwrap();
    assert!(themes.matches("themes/a.toml"));
    assert!(themes.matches("themes/dark/b.toml"));
    assert!(themes.matches("themes/dark/deep/c.toml"));
    assert!(!themes.matches("themes_other/a.toml"));
    assert!(!themes.matches("other/themes/a.toml"));

    let mid = GlobPattern::new("a/**/b").unwrap();
    assert!(mid.matches("a/b"));
    assert!(mid.matches("a/x/b"));
    assert!(mid.matches("a/x/y/b"));
    assert!(!mid.matches("a/xb"));

    let wrapped = GlobPattern::new("**/foo/**").unwrap();
    assert!(wrapped.matches("foo/a.txt"));
    assert!(wrapped.matches("x/y/foo/bar/baz.txt"));
    assert!(!wrapped.matches("x/myfoo/bar.txt"));
    assert!(!wrapped.matches("x/foo_bar/baz.txt"));

    // Regression: `*\nsecrets/** enc` must encrypt direct children and nested files (never plaintext)
    let rules = parse_selection_rules("*\nsecrets/** enc\nthemes/**\n").unwrap();
    assert_eq!(
        evaluate_selection(&rules, "secrets/token"),
        Some(SelectionMode::EncryptedInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "secrets/sub/key"),
        Some(SelectionMode::EncryptedInclude)
    );
    assert_eq!(
        evaluate_selection(&rules, "public/readme.md"),
        Some(SelectionMode::PlaintextInclude)
    );
    assert!(rules_have_effective_encryption(&rules));

    let themes_only = parse_selection_rules("themes/**").unwrap();
    assert_eq!(
        evaluate_selection(&themes_only, "themes/a.toml"),
        Some(SelectionMode::PlaintextInclude)
    );
    assert_eq!(
        evaluate_selection(&themes_only, "themes/dark/b.toml"),
        Some(SelectionMode::PlaintextInclude)
    );
    assert_eq!(
        evaluate_selection(&themes_only, "themes_other/a.toml"),
        None
    );
}
