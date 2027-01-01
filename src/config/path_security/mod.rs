use crate::config::ConfigError;

mod fs_guard;
mod repo_guard;
mod walk;

pub(crate) use fs_guard::validate_target_under_home_or_base;
pub use fs_guard::{
    validate_os_dir_path, validate_os_dir_path_with_home, validate_os_target_path,
    validate_os_target_path_with_home,
};
pub use repo_guard::{validate_dir_no_symlinks, validate_repo_target_disjointness};
pub use walk::{WalkDir, WalkEntry, is_symlink, prune_empty_parent_dirs};
pub(crate) use walk::{
    normalize_lexical_path, remove_file_ignore_not_found, resolve_with_existing_ancestors,
    strip_relative_suffix_to_base, strip_windows_file_uri_leading_slash,
};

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

fn normalized_relative_segments(raw: &str) -> Vec<&str> {
    raw.split('/')
        .filter(|seg| !seg.is_empty() && *seg != ".")
        .collect()
}

fn is_dotler_config_segments(segments: &[&str]) -> bool {
    segments.len() >= 2
        && segments[0].eq_ignore_ascii_case(".config")
        && segments[1].eq_ignore_ascii_case("dotler")
}

fn has_git_segment(segments: &[&str]) -> bool {
    segments.iter().any(|seg| seg.eq_ignore_ascii_case(".git"))
}

pub fn validate_path_security(path: &str) -> Result<(), ConfigError> {
    if !is_home_group_path(path) && !is_cwd_group_path(path) {
        return Err(hard_blocked(
            path,
            "path must start with '~', '~/', '.', or './'",
        ));
    }

    validate_forbidden_syntax(path)?;

    let rel_part = if let Some(rest) = path.strip_prefix('~') {
        rest
    } else {
        path.strip_prefix('.').unwrap_or(path)
    };
    let segments = normalized_relative_segments(rel_part);

    if is_dotler_config_segments(&segments) {
        let reason = if is_home_group_path(path) {
            "path cannot point inside ~/.config/dotler"
        } else {
            "path cannot point inside .config/dotler"
        };
        return Err(hard_blocked(path, reason));
    }

    if has_git_segment(&segments) {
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

    let segments = normalized_relative_segments(pattern);

    if segments.is_empty() {
        return Err(hard_blocked(pattern, "selection pattern cannot be empty"));
    }

    if is_dotler_config_segments(&segments) {
        return Err(hard_blocked(
            pattern,
            "selection pattern cannot target internal dotler configuration directory ('~/.config/dotler')",
        ));
    }

    if has_git_segment(&segments) {
        return Err(hard_blocked(
            pattern,
            "selection pattern cannot target .git directories",
        ));
    }

    Ok(())
}

#[cfg(test)]
mod tests;
