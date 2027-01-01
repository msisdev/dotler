use std::path::Path;
use std::process::Command;

use sha2::{Digest, Sha256};

use super::install::{
    TempFileGuard, format_powershell_expand_archive_cmd, validate_archive_entries,
    validate_tar_verbose_listing,
};
use super::*;

#[test]
fn test_parse_release_metadata_detects_homebrew_core_marker() {
    let tap = parse_release_metadata(r#"{"tag_name":"v0.2.1","body":"Normal"}"#).unwrap();
    assert_eq!(tap.version, "0.2.1");
    assert!(!tap.homebrew_core_available);

    let marker = parse_release_metadata(
        r#"{"tag_name":"v1.0.0","body":"Notes\n<!-- dotler:homebrew-core -->"}"#,
    )
    .unwrap();
    assert_eq!(
        (marker.version.as_str(), marker.homebrew_core_available),
        ("1.0.0", true)
    );

    let field = parse_release_metadata(r#"{"tag_name":"v1.0.0","homebrew_core":true}"#).unwrap();
    assert!(field.homebrew_core_available);
}

#[test]
fn test_verify_sha256_checksum_accepts_valid_and_rejects_tampered() {
    let payload = b"dotler-release-binary-payload";
    let mut hasher = Sha256::new();
    hasher.update(payload);
    let hex: String = hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let sha_line = format!("{hex}  dotler-x86_64-unknown-linux-musl.tar.gz\n");

    assert!(verify_sha256_checksum(payload, &sha_line).is_ok());
    assert!(verify_sha256_checksum(b"tampered-payload", &sha_line).is_err());
    assert!(verify_sha256_checksum(payload, "not-a-valid-sha256\n").is_err());
}

#[test]
fn test_normalize_version() {
    assert_eq!(normalize_version("v0.3.1").unwrap(), "0.3.1");
    assert_eq!(normalize_version("0.3.1").unwrap(), "0.3.1");
    assert!(normalize_version("").is_err());
    assert!(normalize_version("../etc/passwd").is_err());
}

#[test]
fn test_extract_and_replace_executable_atomically() {
    let tmp = tempfile::tempdir().unwrap();
    let (staging, extract_dir, install_dir) = (
        tmp.path().join("staging"),
        tmp.path().join("extract"),
        tmp.path().join("bin"),
    );
    for d in [&staging, &extract_dir, &install_dir] {
        fs::create_dir_all(d).unwrap();
    }

    let new_bin = b"#!/bin/sh\necho dotler v9.9.9\n";
    fs::write(staging.join("dotler"), new_bin).unwrap();

    let archive_path = tmp.path().join("dotler-test.tar.gz");
    let status = Command::new("tar")
        .args([
            "-C",
            &staging.to_string_lossy(),
            "-czf",
            &archive_path.to_string_lossy(),
            "dotler",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    let extracted = extract_binary_from_archive(&archive_path, "tar.gz", &extract_dir).unwrap();
    assert_eq!(fs::read(&extracted).unwrap(), new_bin);

    let target_exe = install_dir.join("dotler");
    fs::write(&target_exe, b"old-binary-bytes").unwrap();
    replace_executable_atomically(&extracted, &target_exe).unwrap();
    assert_eq!(fs::read(&target_exe).unwrap(), new_bin);
}

#[test]
fn test_check_update_preconditions_requires_confirmation_when_non_interactive() {
    let ctx = UpdateContext {
        current_version: "0.10.0".to_string(),
        exe_path: PathBuf::from("/home/alice/.local/bin/dotler"),
        install_method: InstallMethod::Standalone,
        repo: DEFAULT_GITHUB_REPO.to_string(),
        base_url_override: None,
        release_meta: ReleaseMetadata {
            version: "0.11.0".to_string(),
            homebrew_core_available: false,
        },
        upgrade_cmd: None,
    };

    let err = check_update_preconditions(&ctx, &UpdateArgs::default(), false, false).unwrap_err();
    assert!(matches!(
        err,
        EngineError::NonInteractiveConfirmationRequired { ref command } if command == "update"
    ));

    let yes_args = UpdateArgs {
        yes: true,
        ..Default::default()
    };
    assert!(
        check_update_preconditions(&ctx, &yes_args, false, false)
            .unwrap()
            .is_none()
    );

    assert!(
        check_update_preconditions(&ctx, &UpdateArgs::default(), false, true)
            .unwrap()
            .is_none()
    );

    ConfirmPrompt::push_mock_input("no");
    let cancelled = check_update_preconditions(&ctx, &UpdateArgs::default(), true, false)
        .unwrap()
        .expect("denied update must return cancelled report");
    assert_eq!(cancelled.status, "cancelled");
}

#[test]
fn test_powershell_expand_archive_escapes_single_quotes() {
    let cmd = format_powershell_expand_archive_cmd(
        Path::new("C:\\Users\\O'Brien\\dotler's.zip"),
        Path::new("C:\\Temp\\dir'1"),
    );
    assert_eq!(
        cmd,
        "Expand-Archive -Path 'C:\\Users\\O''Brien\\dotler''s.zip' -DestinationPath 'C:\\Temp\\dir''1' -Force"
    );
}

#[test]
fn test_replace_executable_atomically_cleans_temp_file_on_failure() {
    let tmp = tempfile::tempdir().unwrap();
    let src = tmp.path().join("new_dotler");
    fs::write(&src, b"new-binary").unwrap();

    // Directory targets must be rejected without renaming or leaking temp files
    let blocking_dir = tmp.path().join("dotler");
    fs::create_dir_all(&blocking_dir).unwrap();
    fs::write(blocking_dir.join("keep"), b"x").unwrap();
    assert!(replace_executable_atomically(&src, &blocking_dir).is_err());
    assert!(blocking_dir.join("keep").is_file());

    let armed_tmp = tmp.path().join(".dotler-update-tmp-armed");
    fs::write(&armed_tmp, b"partial").unwrap();
    {
        let _guard = TempFileGuard::new(armed_tmp.clone());
    }
    assert!(!armed_tmp.exists());

    let defused_tmp = tmp.path().join(".dotler-update-tmp-defused");
    fs::write(&defused_tmp, b"complete").unwrap();
    {
        let mut guard = TempFileGuard::new(defused_tmp.clone());
        guard.defuse();
    }
    assert!(defused_tmp.is_file());
}

#[test]
fn test_compare_semver_and_no_downgrade_when_local_is_newer() {
    use std::cmp::Ordering;

    assert_eq!(compare_semver("1.0.0", "1.0.0"), Some(Ordering::Equal));
    assert_eq!(compare_semver("0.10.0", "0.9.9"), Some(Ordering::Greater));
    assert_eq!(compare_semver("0.9.9", "0.10.0"), Some(Ordering::Less));
    assert_eq!(
        compare_semver("1.0.0", "1.0.0-rc.1"),
        Some(Ordering::Greater)
    );
    assert_eq!(
        compare_semver("1.0.0-rc.1", "1.0.0-rc.2"),
        Some(Ordering::Less)
    );
    assert_eq!(compare_semver("v1.2.3", "1.2.3"), Some(Ordering::Equal));
    assert_eq!(compare_semver("not-semver", "1.0.0"), None);

    let ctx_newer_local = UpdateContext {
        current_version: "1.0.0".to_string(),
        exe_path: PathBuf::from("/home/alice/.local/bin/dotler"),
        install_method: InstallMethod::Standalone,
        repo: DEFAULT_GITHUB_REPO.to_string(),
        base_url_override: None,
        release_meta: ReleaseMetadata {
            version: "0.9.5".to_string(),
            homebrew_core_available: false,
        },
        upgrade_cmd: None,
    };

    // Unpinned update treats newer local build as up_to_date (never downgrades).
    let report = check_update_preconditions(&ctx_newer_local, &UpdateArgs::default(), false, false)
        .unwrap()
        .expect("newer local build should report up_to_date");
    assert_eq!(report.status, "up_to_date");

    // Explicit --version pin still proceeds (requires confirmation when non-interactive).
    let pinned_args = UpdateArgs {
        version: Some("0.9.5".to_string()),
        yes: true,
        ..Default::default()
    };
    assert!(
        check_update_preconditions(&ctx_newer_local, &pinned_args, false, false)
            .unwrap()
            .is_none()
    );
}

#[test]
fn test_validate_archive_entries_rejects_traversal_and_absolute_paths() {
    assert!(validate_archive_entries("dotler\nREADME.md\nLICENSE\n").is_ok());
    assert!(validate_archive_entries("./dotler\n").is_ok());
    assert!(validate_archive_entries("dotler.exe\n").is_ok());

    assert!(validate_archive_entries("../evil\n").is_err());
    assert!(validate_archive_entries("sub/../../escape\n").is_err());
    assert!(validate_archive_entries("/etc/passwd\n").is_err());
    assert!(validate_archive_entries("\\Windows\\System32\\cmd.exe\n").is_err());
    assert!(validate_archive_entries("C:\\Windows\\evil.exe\n").is_err());
    assert!(validate_archive_entries("dotler\0evil\n").is_err());
}

#[test]
fn test_validate_tar_verbose_listing_rejects_symlinks_and_special_files() {
    assert!(
        validate_tar_verbose_listing(
            "-rwxr-xr-x 0/0 1234 2026-01-01 00:00 dotler\ndrwxr-xr-x 0/0 0 2026-01-01 00:00 ./\n"
        )
        .is_ok()
    );
    assert!(
        validate_tar_verbose_listing("lrwxrwxrwx 0/0 0 2026-01-01 00:00 dotler -> /etc/passwd\n")
            .is_err()
    );
    assert!(
        validate_tar_verbose_listing(
            "hrw-r--r-- 0/0 0 2026-01-01 00:00 dotler link to /etc/passwd\n"
        )
        .is_err()
    );
}

#[cfg(unix)]
#[test]
fn test_extract_binary_from_archive_rejects_symlink_binary() {
    use std::os::unix::fs::symlink;

    let tmp = tempfile::tempdir().unwrap();
    let staging = tmp.path().join("staging");
    let extract_dir = tmp.path().join("extract");
    fs::create_dir_all(&staging).unwrap();
    fs::create_dir_all(&extract_dir).unwrap();

    let decoy = tmp.path().join("decoy");
    fs::write(&decoy, b"not-a-binary").unwrap();
    symlink(&decoy, staging.join("dotler")).unwrap();

    let archive_path = tmp.path().join("symlink-dotler.tar.gz");
    let status = Command::new("tar")
        .args([
            "-C",
            &staging.to_string_lossy(),
            "-czf",
            &archive_path.to_string_lossy(),
            "dotler",
        ])
        .status()
        .unwrap();
    assert!(status.success());

    assert!(extract_binary_from_archive(&archive_path, "tar.gz", &extract_dir).is_err());
    assert!(fs::symlink_metadata(extract_dir.join("dotler")).is_err());
}
