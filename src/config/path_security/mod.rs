use crate::config::ConfigError;

mod fs_guard;

pub use fs_guard::{
    WalkDir, WalkEntry, is_symlink, prune_empty_parent_dirs, validate_dir_no_symlinks,
    validate_os_dir_path, validate_os_dir_path_with_home, validate_os_target_path,
    validate_os_target_path_with_home, validate_repo_target_disjointness,
};
pub(crate) use fs_guard::{normalize_lexical_path, resolve_with_existing_ancestors};

/// Returns true if `path` is anchored at the user's home directory (`"~"` or `"~/..."`).
pub fn is_home_group_path(path: &str) -> bool {
    path == "~" || path.starts_with("~/")
}

/// Returns true if `path` is anchored at the current working directory (`"."` or `"./..."`).
pub fn is_cwd_group_path(path: &str) -> bool {
    path == "." || path.starts_with("./")
}

pub fn validate_path_security(path: &str) -> Result<(), ConfigError> {
    if !is_home_group_path(path) && !is_cwd_group_path(path) {
        return Err(ConfigError::HardBlockedPath {
            path: path.to_string(),
            reason: "path must start with '~', '~/', '.', or './'".to_string(),
        });
    }

    if path.contains("..") {
        return Err(ConfigError::HardBlockedPath {
            path: path.to_string(),
            reason: "directory traversal ('..') is prohibited".to_string(),
        });
    }

    if path.contains('$') || path.contains('%') {
        return Err(ConfigError::HardBlockedPath {
            path: path.to_string(),
            reason: "environment variable expansion is prohibited".to_string(),
        });
    }

    if path.contains('\\') {
        return Err(ConfigError::HardBlockedPath {
            path: path.to_string(),
            reason: "backslash path separators are prohibited".to_string(),
        });
    }

    let trimmed = path.trim_end_matches('/');

    if trimmed == "~/.config/dotler" || trimmed.starts_with("~/.config/dotler/") {
        return Err(ConfigError::HardBlockedPath {
            path: path.to_string(),
            reason: "path cannot point inside ~/.config/dotler".to_string(),
        });
    }

    if is_cwd_group_path(path) {
        let mut rel = trimmed
            .strip_prefix('.')
            .unwrap_or(trimmed)
            .trim_start_matches('/');
        while let Some(rest) = rel.strip_prefix("./") {
            rel = rest.trim_start_matches('/');
        }
        if rel == ".config/dotler" || rel.starts_with(".config/dotler/") {
            return Err(ConfigError::HardBlockedPath {
                path: path.to_string(),
                reason: "path cannot point inside .config/dotler".to_string(),
            });
        }
    }

    if trimmed.split('/').any(|segment| segment == ".git") {
        return Err(ConfigError::HardBlockedPath {
            path: path.to_string(),
            reason: "path cannot target .git directories".to_string(),
        });
    }

    Ok(())
}

pub fn validate_rule_pattern(pattern: &str) -> Result<(), ConfigError> {
    if pattern.is_empty() {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "selection pattern cannot be empty".to_string(),
        });
    }

    if pattern.starts_with('/') || pattern.starts_with('~') {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "selection pattern must be a relative path and cannot start with '/' or '~'"
                .to_string(),
        });
    }

    if pattern.contains("..") {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "directory traversal ('..') is prohibited".to_string(),
        });
    }

    if pattern.contains('$') || pattern.contains('%') {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "environment variable expansion is prohibited".to_string(),
        });
    }

    if pattern.contains('\\') {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "backslash path separators are prohibited".to_string(),
        });
    }

    let trimmed = pattern.trim_start_matches("./").trim_end_matches('/');

    if trimmed.is_empty() || trimmed == "." {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "selection pattern cannot be empty".to_string(),
        });
    }

    if trimmed == ".config/dotler" || trimmed.starts_with(".config/dotler/") {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "selection pattern cannot target internal dotler configuration directory ('~/.config/dotler')".to_string(),
        });
    }

    if trimmed.split('/').any(|segment| segment == ".git") {
        return Err(ConfigError::HardBlockedPath {
            path: pattern.to_string(),
            reason: "selection pattern cannot target .git directories".to_string(),
        });
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[test]
    fn test_path_security_checks() {
        assert!(validate_path_security("~/.config/app").is_ok());
        assert!(validate_path_security("~/").is_ok());
        assert!(validate_path_security("~").is_ok());
        assert!(validate_path_security(".").is_ok());
        assert!(validate_path_security("./").is_ok());
        assert!(validate_path_security("./config").is_ok());
        assert!(validate_path_security("././nested/app").is_ok());

        assert!(matches!(
            validate_path_security("/etc/app").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("relative/without/dot").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("~/app/../secret").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("./../secret").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("~/app/$HOME").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("./$PWD").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("~/app/%USERPROFILE%").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security("~\\app\\conf").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
        assert!(matches!(
            validate_path_security(".\\app\\conf").unwrap_err(),
            ConfigError::HardBlockedPath { .. }
        ));
    }

    #[test]
    fn test_path_security_checks_protects_internal_paths() {
        assert!(validate_path_security("~/.config/dotler").is_err());
        assert!(validate_path_security("~/.config/dotler/state.db").is_err());
        assert!(validate_path_security("./.config/dotler").is_err());
        assert!(validate_path_security("./.config/dotler/state.db").is_err());
        assert!(validate_path_security("././.config/dotler").is_err());
        assert!(validate_path_security("~/.git").is_err());
        assert!(validate_path_security("~/.git/hooks").is_err());
        assert!(validate_path_security("./.git").is_err());
        assert!(validate_path_security("./.git/hooks").is_err());
        assert!(validate_path_security("./sub/.git").is_err());

        // Allowed dotfiles that contain git as substring
        assert!(validate_path_security("~/.gitconfig").is_ok());
        assert!(validate_path_security("~/.gitignore").is_ok());
        assert!(validate_path_security("~/.github").is_ok());
        assert!(validate_path_security("./.gitconfig").is_ok());
        assert!(validate_path_security("./.gitignore").is_ok());
        assert!(validate_path_security("./.github").is_ok());
    }

    #[cfg(unix)]
    #[test]
    fn test_os_target_path_cwd_boundary_blocks_escape_to_home() {
        let tmp = tempfile::tempdir().unwrap();
        let home_dir = tmp.path().join("home");
        let cwd = tmp.path().join("project");
        fs::create_dir_all(home_dir.join(".ssh")).unwrap();
        fs::create_dir_all(home_dir.join(".config/dotler")).unwrap();
        fs::create_dir_all(cwd.join("sub")).unwrap();

        let home_secret = home_dir.join(".ssh/id_rsa");
        fs::write(&home_secret, b"PRIVATE\n").unwrap();
        let in_cwd_real = cwd.join("sub/real.env");
        fs::write(&in_cwd_real, b"KEY=1\n").unwrap();

        // Symlink inside cwd pointing to another file inside cwd is allowed.
        let in_cwd_link = cwd.join("local_link.env");
        std::os::unix::fs::symlink(&in_cwd_real, &in_cwd_link).unwrap();
        assert!(validate_os_target_path_with_home(&in_cwd_link, &cwd, &home_dir).is_ok());

        // Symlink inside cwd pointing inside `home_dir` escapes `cwd` -> HardBlockedPath.
        let home_escape_link = cwd.join("home_escape.key");
        std::os::unix::fs::symlink(&home_secret, &home_escape_link).unwrap();
        assert!(matches!(
            validate_os_target_path_with_home(&home_escape_link, &cwd, &home_dir),
            Err(ConfigError::HardBlockedPath { .. })
        ));

        // Broken symlink inside cwd pointing outside cwd -> HardBlockedPath.
        let broken_escape = cwd.join("broken_escape");
        std::os::unix::fs::symlink("../outside.env", &broken_escape).unwrap();
        assert!(matches!(
            validate_os_target_path_with_home(&broken_escape, &cwd, &home_dir),
            Err(ConfigError::HardBlockedPath { .. })
        ));

        // Target inside .git or ~/.config/dotler when cwd == home_dir -> HardBlockedPath.
        assert!(matches!(
            validate_os_target_path_with_home(&cwd.join(".git/config"), &cwd, &home_dir),
            Err(ConfigError::HardBlockedPath { .. })
        ));
        assert!(matches!(
            validate_os_target_path_with_home(
                &home_dir.join(".config/dotler/state.db"),
                &home_dir,
                &home_dir
            ),
            Err(ConfigError::HardBlockedPath { .. })
        ));
    }

    #[test]
    fn test_validate_repo_target_disjointness() {
        let tmp = tempfile::tempdir().unwrap();
        let repo_dir = tmp.path().join("project");
        fs::create_dir_all(&repo_dir).unwrap();
        let groups = ["secrets", "app"];

        // Root project directory itself (`.`) and non-group subdirs are allowed.
        assert!(validate_repo_target_disjointness(&repo_dir, groups, &repo_dir).is_ok());
        assert!(
            validate_repo_target_disjointness(&repo_dir, groups, &repo_dir.join("config")).is_ok()
        );
        assert!(
            validate_repo_target_disjointness(&repo_dir, groups, &repo_dir.join(".env")).is_ok()
        );

        // `dotler.toml` and `<repo>/<group>/...` overlaps are blocked.
        assert!(matches!(
            validate_repo_target_disjointness(&repo_dir, groups, &repo_dir.join("dotler.toml")),
            Err(ConfigError::HardBlockedPath { .. })
        ));
        assert!(matches!(
            validate_repo_target_disjointness(&repo_dir, groups, &repo_dir.join("secrets")),
            Err(ConfigError::HardBlockedPath { .. })
        ));
        assert!(matches!(
            validate_repo_target_disjointness(&repo_dir, groups, &repo_dir.join("secrets/api.key")),
            Err(ConfigError::HardBlockedPath { .. })
        ));
    }

    #[test]
    fn test_rule_pattern_security_checks() {
        assert!(validate_rule_pattern("").is_err());
        assert!(validate_rule_pattern("../secret").is_err());
        assert!(validate_rule_pattern("/etc/shadow").is_err());
        assert!(validate_rule_pattern("~/file").is_err());
        assert!(validate_rule_pattern("$HOME/file").is_err());
        assert!(validate_rule_pattern("%USER%/file").is_err());
        assert!(validate_rule_pattern("folder\\file").is_err());
        assert!(validate_rule_pattern(".config/dotler").is_err());
        assert!(validate_rule_pattern(".git").is_err());
        assert!(validate_rule_pattern(".git/hooks").is_err());

        assert!(validate_rule_pattern(".gitconfig").is_ok());
        assert!(validate_rule_pattern("custom.conf").is_ok());
        assert!(validate_rule_pattern("*.conf").is_ok());
    }

    #[test]
    fn test_prune_empty_parent_dirs_removes_nested_empty_dirs_and_stops_at_root() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("group_root");
        let deep_file = root.join("a/b/c/file.txt");
        fs::create_dir_all(deep_file.parent().unwrap()).unwrap();
        fs::write(&deep_file, b"data").unwrap();
        fs::remove_file(&deep_file).unwrap();

        prune_empty_parent_dirs(&deep_file, &root);

        assert!(!root.join("a/b/c").exists());
        assert!(!root.join("a/b").exists());
        assert!(!root.join("a").exists());
        assert!(root.is_dir());
    }

    #[test]
    fn test_prune_empty_parent_dirs_stops_at_non_empty_ancestor_and_ignores_outside_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("group_root");
        let sibling = root.join("a/sibling.txt");
        let deep_file = root.join("a/b/c/file.txt");
        fs::create_dir_all(deep_file.parent().unwrap()).unwrap();
        fs::write(&sibling, b"keep").unwrap();
        fs::write(&deep_file, b"remove").unwrap();
        fs::remove_file(&deep_file).unwrap();

        prune_empty_parent_dirs(&deep_file, &root);

        assert!(!root.join("a/b/c").exists());
        assert!(!root.join("a/b").exists());
        assert!(root.join("a").is_dir());
        assert!(sibling.is_file());

        let outside_file = tmp.path().join("outside/nested/file.txt");
        fs::create_dir_all(outside_file.parent().unwrap()).unwrap();
        fs::write(&outside_file, b"outside").unwrap();
        fs::remove_file(&outside_file).unwrap();

        prune_empty_parent_dirs(&outside_file, &root);
        assert!(tmp.path().join("outside/nested").is_dir());
    }

    #[cfg(unix)]
    #[test]
    fn test_prune_empty_parent_dirs_never_removes_symlink_directory() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("group_root");
        let target_dir = tmp.path().join("real_empty_target");
        fs::create_dir_all(&root).unwrap();
        fs::create_dir_all(&target_dir).unwrap();

        let link_dir = root.join("linked");
        std::os::unix::fs::symlink(&target_dir, &link_dir).unwrap();
        let file_inside_link = link_dir.join("file.txt");

        prune_empty_parent_dirs(&file_inside_link, &root);

        assert!(is_symlink(&link_dir));
        assert!(target_dir.is_dir());
        assert!(root.is_dir());

        let nested_under_link = link_dir.join("sub");
        fs::create_dir_all(&nested_under_link).unwrap();
        let nested_file = nested_under_link.join("file.txt");
        prune_empty_parent_dirs(&nested_file, &root);

        assert!(nested_under_link.is_dir());
        assert!(is_symlink(&link_dir));
    }
}
