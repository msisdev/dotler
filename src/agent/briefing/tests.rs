//! Unit tests for dynamic agent briefing rendering and onboarding hints.

use crate::config::local::LocalConfig;
use crate::config::repo::OsInfo;

use super::*;

#[test]
fn test_onboarding_ai_hints() {
    assert!(DOTLER_TOML_AI_HINT.starts_with("# "));
    assert!(DOTLER_TOML_AI_HINT.contains("dotler ai"));
    assert!(DEFAULT_DOTLER_TOML.starts_with(DOTLER_TOML_AI_HINT));
    for key in crate::config::repo::RECOGNIZED_OS_KEYS {
        assert!(
            DEFAULT_DOTLER_TOML.contains(key),
            "DEFAULT_DOTLER_TOML should document reserved OS key `{key}`"
        );
    }
    assert!(INIT_AI_HINT.contains("dotler ai"));
    assert!(DEFAULT_DOTLER_TOML.contains("[vault.sleep]"));
}

#[test]
fn test_render_briefing_sections() {
    let cfg = LocalConfig::default();
    let os_info = OsInfo::new("ubuntu", "nux");
    let briefing = render_briefing(&cfg, &os_info, true);

    assert!(briefing.contains("## 1. System Overview & Active Device Profile"));
    assert!(briefing.contains("## 2. Group Layout & Selection Rules"));
    assert!(briefing.contains("Unmatched files are ignored by default"));
    assert!(briefing.contains("# Pattern A: Select specific files only"));
    assert!(briefing.contains("# Pattern B: Track an entire app directory"));
    assert!(briefing.contains("# Pattern D: Partition subfolders via dotted sub-groups"));
    assert!(briefing.contains("## 3. Standard Operational Guidelines & Command Cheatsheet"));
    assert!(briefing.contains("## 4. Security Guardrails & Prohibitions"));
    assert!(briefing.contains("keyring_ready: true"));
    assert!(briefing.contains("use_keyring: true"));
    assert!(briefing.contains("os-arch"));
    assert!(briefing.contains("os-win"));
    assert!(briefing.contains("dotler git ls"));
    assert!(briefing.contains("Exit Codes:"));

    let disabled_cfg = LocalConfig {
        use_keyring: false,
        default_repo: Some("main".to_string()),
        ..Default::default()
    };
    let disabled_briefing = render_briefing(&disabled_cfg, &os_info, false);
    assert!(disabled_briefing.contains("keyring_ready: false"));
    assert!(disabled_briefing.contains("use_keyring: false"));
    assert!(disabled_briefing.contains("Default Repository: `main`"));
}

#[test]
fn test_render_briefing_zero_secret_leakage() {
    let _guard = crate::crypto::keyring::MOCK_KEYRING_TEST_LOCK
        .lock()
        .unwrap_or_else(|e| e.into_inner());
    let cfg = LocalConfig::default();
    let os_info = OsInfo::new("debian", "nux");
    let secret = "my_super_secret_password_never_leak_me";

    crate::crypto::keyring::OsKeyring::enable_mock();
    crate::crypto::keyring::OsKeyring::set(&crate::crypto::SecretString::new(secret.to_string()))
        .unwrap();

    let briefing = render_briefing(&cfg, &os_info, true);

    assert!(!briefing.contains(secret));
    assert!(briefing.contains("keyring_ready: true"));

    crate::crypto::keyring::OsKeyring::disable_mock();
}

#[test]
fn test_environment_snapshot_capture() {
    let mut cfg = LocalConfig {
        default_devices: vec!["workstation".to_string()],
        ..Default::default()
    };
    cfg.repos
        .insert("dotfiles".to_string(), "/home/user/dotfiles".to_string());

    let os_info = OsInfo::new("darwin", "mac");
    let snap = EnvironmentSnapshot::capture(&cfg, &os_info, false);

    assert_eq!(snap.os_family, "mac");
    assert_eq!(snap.default_devices, vec!["workstation"]);
    assert_eq!(snap.registered_repos.len(), 1);
    assert!(!snap.keyring_ready);
}

#[test]
fn test_render_briefing_deduplicates_matching_os_keys() {
    let cfg = LocalConfig::default();

    let mac_briefing = render_briefing(&cfg, &OsInfo::new("mac", "mac"), false);
    assert!(mac_briefing.contains("- Matching OS Keys: `os-mac`\n"));
    assert!(!mac_briefing.contains("`os-mac`, `os-mac`"));

    let win_briefing = render_briefing(&cfg, &OsInfo::new("win", "win"), false);
    assert!(win_briefing.contains("- Matching OS Keys: `os-win`\n"));
    assert!(!win_briefing.contains("`os-win`, `os-win`"));

    let linux_briefing = render_briefing(&cfg, &OsInfo::new("ubuntu", "nux"), false);
    assert!(linux_briefing.contains("- Matching OS Keys: `os-ubuntu`, `os-nux`\n"));

    let pop_briefing = render_briefing(&cfg, &OsInfo::new("pop", "nux"), false);
    assert!(pop_briefing.contains("- OS Distro: `pop`\n"));
    assert!(pop_briefing.contains("- Matching OS Keys: `os-nux`\n"));
    assert!(!pop_briefing.contains("`os-pop`"));

    let netbsd_briefing = render_briefing(&cfg, &OsInfo::new("netbsd", "bsd"), false);
    assert!(netbsd_briefing.contains("- OS Distro: `netbsd`\n"));
    assert!(netbsd_briefing.contains("- Matching OS Keys: `os-bsd`\n"));
    assert!(!netbsd_briefing.contains("`os-netbsd`"));
}

#[test]
fn test_render_briefing_covers_all_eleven_top_level_cli_commands() {
    let cfg = LocalConfig::default();
    let briefing = render_briefing(&cfg, &OsInfo::new("ubuntu", "nux"), true);
    for cmd in [
        "dotler init",
        "dotler git",
        "dotler check",
        "dotler status",
        "dotler import",
        "dotler export",
        "dotler tidy",
        "dotler vault",
        "dotler ai",
        "dotler mcp",
        "dotler update",
    ] {
        assert!(
            briefing.contains(cmd),
            "render_briefing must document top-level command `{cmd}`"
        );
    }
}
