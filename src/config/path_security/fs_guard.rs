//! OS target boundary, symlink containment, and protected directory guards.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::ConfigError;

use super::repo_guard::{
    hard_blocked_path, path_has_git_component, path_starts_with_ignore_ascii_case,
};
use super::walk::{is_symlink, normalize_lexical_path, resolve_with_existing_ancestors};

fn check_within_boundary_and_unprotected(
    original_path: &Path,
    resolved_path: &Path,
    canonical_boundary: &Path,
    canonical_dotler_dir: &Path,
    boundary_label: &str,
) -> Result<(), ConfigError> {
    if !resolved_path.starts_with(canonical_boundary) {
        return Err(hard_blocked_path(
            original_path,
            format!(
                "path target '{}' escapes {boundary_label}",
                resolved_path.display()
            ),
        ));
    }
    if path_starts_with_ignore_ascii_case(resolved_path, canonical_dotler_dir) {
        return Err(hard_blocked_path(
            original_path,
            "path target cannot point inside ~/.config/dotler",
        ));
    }
    if let Ok(rel) = resolved_path.strip_prefix(canonical_boundary)
        && path_has_git_component(rel)
    {
        return Err(hard_blocked_path(
            original_path,
            "path target cannot point inside a .git directory",
        ));
    }
    Ok(())
}

fn resolve_boundary_and_dotler(
    boundary_dir: &Path,
    home_dir: &Path,
) -> Result<(PathBuf, PathBuf, &'static str), ConfigError> {
    let canonical_boundary = fs::canonicalize(boundary_dir)
        .unwrap_or_else(|_| resolve_with_existing_ancestors(boundary_dir));
    let canonical_home =
        fs::canonicalize(home_dir).unwrap_or_else(|_| resolve_with_existing_ancestors(home_dir));
    let canonical_dotler_dir = canonical_home.join(".config").join("dotler");

    if path_starts_with_ignore_ascii_case(&canonical_boundary, &canonical_dotler_dir) {
        return Err(hard_blocked_path(
            boundary_dir,
            "boundary directory cannot point inside ~/.config/dotler",
        ));
    }
    if path_has_git_component(&canonical_boundary) {
        return Err(hard_blocked_path(
            boundary_dir,
            "boundary directory cannot point inside a .git directory",
        ));
    }

    let label = if canonical_boundary == canonical_home {
        "home directory ('~')"
    } else {
        "current directory ('.')"
    };
    Ok((canonical_boundary, canonical_dotler_dir, label))
}

fn resolve_broken_symlink_target(
    target_os_path: &Path,
    boundary_dir: &Path,
) -> Result<PathBuf, ConfigError> {
    let link_target = fs::read_link(target_os_path)?;
    let parent = target_os_path.parent().unwrap_or(boundary_dir);
    let canonical_parent =
        fs::canonicalize(parent).unwrap_or_else(|_| resolve_with_existing_ancestors(parent));
    let joined = if link_target.is_absolute() {
        link_target
    } else {
        canonical_parent.join(link_target)
    };
    Ok(resolve_with_existing_ancestors(&joined))
}

/// Validates that an OS target directory (and its existing ancestors) stays within `boundary_dir`
/// and outside protected directories (`~/.config/dotler`, `.git`).
pub fn validate_os_dir_path_with_home(
    target_dir: &Path,
    boundary_dir: &Path,
    home_dir: &Path,
) -> Result<(), ConfigError> {
    let (canonical_boundary, canonical_dotler_dir, boundary_label) =
        resolve_boundary_and_dotler(boundary_dir, home_dir)?;

    let resolved_target = resolve_with_existing_ancestors(target_dir);
    check_within_boundary_and_unprotected(
        target_dir,
        &resolved_target,
        &canonical_boundary,
        &canonical_dotler_dir,
        boundary_label,
    )?;

    let mut curr_opt = Some(target_dir);
    while let Some(curr) = curr_opt {
        if is_symlink(curr) && !curr.exists() {
            return Err(hard_blocked_path(
                target_dir,
                format!(
                    "directory path '{}' is a broken symbolic link",
                    curr.display()
                ),
            ));
        }
        if curr.exists() {
            let canonical_curr = fs::canonicalize(curr)?;
            check_within_boundary_and_unprotected(
                target_dir,
                &canonical_curr,
                &canonical_boundary,
                &canonical_dotler_dir,
                boundary_label,
            )?;
            if !canonical_curr.is_dir() {
                return Err(hard_blocked_path(
                    target_dir,
                    format!(
                        "target directory path '{}' is not a directory",
                        curr.display()
                    ),
                ));
            }
            break;
        }
        curr_opt = curr.parent();
    }
    Ok(())
}

/// Validates that an OS target directory (and its existing ancestors) stays within `home_dir`.
pub fn validate_os_dir_path(target_dir: &Path, home_dir: &Path) -> Result<(), ConfigError> {
    validate_os_dir_path_with_home(target_dir, home_dir, home_dir)
}

/// Validates that an OS target file path (and its ancestors) does not escape `boundary_dir`
/// or enter protected directories (`~/.config/dotler`, `.git`) via symbolic links.
pub fn validate_os_target_path_with_home(
    target_os_path: &Path,
    boundary_dir: &Path,
    home_dir: &Path,
) -> Result<(), ConfigError> {
    let (canonical_boundary, canonical_dotler_dir, boundary_label) =
        resolve_boundary_and_dotler(boundary_dir, home_dir)?;

    if let Some(parent) = target_os_path.parent() {
        validate_os_dir_path_with_home(parent, boundary_dir, home_dir)?;
    }

    if is_symlink(target_os_path) {
        if target_os_path.exists() {
            let canonical_target = fs::canonicalize(target_os_path)?;
            check_within_boundary_and_unprotected(
                target_os_path,
                &canonical_target,
                &canonical_boundary,
                &canonical_dotler_dir,
                boundary_label,
            )?;
            if !canonical_target.is_file() {
                return Err(hard_blocked_path(
                    target_os_path,
                    "symbolic link at target file path must point to a regular file",
                ));
            }
        } else {
            let resolved = resolve_broken_symlink_target(target_os_path, boundary_dir)?;
            check_within_boundary_and_unprotected(
                target_os_path,
                &resolved,
                &canonical_boundary,
                &canonical_dotler_dir,
                boundary_label,
            )?;
        }
    } else {
        let resolved = resolve_with_existing_ancestors(target_os_path);
        check_within_boundary_and_unprotected(
            target_os_path,
            &resolved,
            &canonical_boundary,
            &canonical_dotler_dir,
            boundary_label,
        )?;
    }

    Ok(())
}

/// Validates that an OS target file path (and its ancestors) does not escape `home_dir`
/// or enter protected directories via symbolic links.
pub fn validate_os_target_path(target_os_path: &Path, home_dir: &Path) -> Result<(), ConfigError> {
    validate_os_target_path_with_home(target_os_path, home_dir, home_dir)
}

/// Validates that a destructive target operation (uninstall / orphan purge) stays within
/// `home_dir` when `group_base` resides inside `home_dir`, or within a non-symlink `group_base`
/// otherwise.
pub(crate) fn validate_target_under_home_or_base(
    target: &Path,
    group_base: &Path,
    home_dir: &Path,
    symlink_base_reason: &str,
) -> Result<(), ConfigError> {
    let norm_home = normalize_lexical_path(home_dir);
    let canon_home = fs::canonicalize(home_dir).unwrap_or_else(|_| norm_home.clone());
    let norm_base = normalize_lexical_path(group_base);
    let under_home = norm_base.starts_with(&norm_home) || norm_base.starts_with(&canon_home);

    if under_home {
        validate_os_target_path_with_home(target, home_dir, home_dir)?;
    } else {
        if is_symlink(group_base) {
            return Err(hard_blocked_path(group_base, symlink_base_reason));
        }
        if group_base.exists() {
            validate_os_target_path_with_home(target, group_base, home_dir)?;
        }
    }
    Ok(())
}
