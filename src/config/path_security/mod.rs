use crate::config::ConfigError;

mod fs_guard;
mod walk;

pub use fs_guard::{
    validate_dir_no_symlinks, validate_os_dir_path, validate_os_dir_path_with_home,
    validate_os_target_path, validate_os_target_path_with_home, validate_repo_target_disjointness,
};
pub use walk::{WalkDir, WalkEntry, is_symlink, prune_empty_parent_dirs};
pub(crate) use walk::{normalize_lexical_path, resolve_with_existing_ancestors};

fn hard_blocked(path: &str, reason: &str) -> ConfigError {
    ConfigError::HardBlockedPath {
        path: path.to_string(),
        reason: reason.to_string(),
    }
}

fn validate_forbidden_syntax(value: &str) -> Result<(), ConfigError> {
    if value.contains("..") {
        return Err(hard_blocked(
            value,
            "directory traversal ('..') is prohibited",
        ));
    }
    if value.contains('$') || value.contains('%') {
        return Err(hard_blocked(
            value,
            "environment variable expansion is prohibited",
        ));
    }
    if value.contains('\\') {
        return Err(hard_blocked(
            value,
            "backslash path separators are prohibited",
        ));
    }
    Ok(())
}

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
        return Err(hard_blocked(
            path,
            "path must start with '~', '~/', '.', or './'",
        ));
    }

    validate_forbidden_syntax(path)?;

    let trimmed = path.trim_end_matches('/');

    if trimmed == "~/.config/dotler" || trimmed.starts_with("~/.config/dotler/") {
        return Err(hard_blocked(
            path,
            "path cannot point inside ~/.config/dotler",
        ));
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
            return Err(hard_blocked(
                path,
                "path cannot point inside .config/dotler",
            ));
        }
    }

    if trimmed.split('/').any(|segment| segment == ".git") {
        return Err(hard_blocked(path, "path cannot target .git directories"));
    }

    Ok(())
}

pub fn validate_rule_pattern(pattern: &str) -> Result<(), ConfigError> {
    if pattern.is_empty() {
        return Err(hard_blocked(pattern, "selection pattern cannot be empty"));
    }

    if pattern.starts_with('/') || pattern.starts_with('~') {
        return Err(hard_blocked(
            pattern,
            "selection pattern must be a relative path and cannot start with '/' or '~'",
        ));
    }

    validate_forbidden_syntax(pattern)?;

    let trimmed = pattern.trim_start_matches("./").trim_end_matches('/');

    if trimmed.is_empty() || trimmed == "." {
        return Err(hard_blocked(pattern, "selection pattern cannot be empty"));
    }

    if trimmed == ".config/dotler" || trimmed.starts_with(".config/dotler/") {
        return Err(hard_blocked(
            pattern,
            "selection pattern cannot target internal dotler configuration directory ('~/.config/dotler')",
        ));
    }

    if trimmed.split('/').any(|segment| segment == ".git") {
        return Err(hard_blocked(
            pattern,
            "selection pattern cannot target .git directories",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests;
