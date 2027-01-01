use std::fs;
use std::path::{Path, PathBuf};

use crate::config::ConfigError;

use super::walk::{WalkDir, is_symlink, resolve_with_existing_ancestors};

fn hard_blocked_path(path: &Path, reason: impl Into<String>) -> ConfigError {
    ConfigError::HardBlockedPath {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}

fn os_str_eq_ignore_ascii_case(a: &std::ffi::OsStr, b: &str) -> bool {
    a.to_str().is_some_and(|s| s.eq_ignore_ascii_case(b))
}

fn path_has_git_component(path: &Path) -> bool {
    path.components()
        .any(|c| os_str_eq_ignore_ascii_case(c.as_os_str(), ".git"))
}

fn path_starts_with_ignore_ascii_case(path: &Path, prefix: &Path) -> bool {
    let mut p_iter = path.components();
    for pref_comp in prefix.components() {
        let Some(p_comp) = p_iter.next() else {
            return false;
        };
        let matched = match (p_comp.as_os_str().to_str(), pref_comp.as_os_str().to_str()) {
            (Some(ps), Some(rs)) => ps.eq_ignore_ascii_case(rs),
            _ => p_comp == pref_comp,
        };
        if !matched {
            return false;
        }
    }
    true
}

fn path_eq_ignore_ascii_case(a: &Path, b: &Path) -> bool {
    let mut a_iter = a.components();
    let mut b_iter = b.components();
    loop {
        match (a_iter.next(), b_iter.next()) {
            (None, None) => return true,
            (Some(ac), Some(bc)) => {
                let matched = match (ac.as_os_str().to_str(), bc.as_os_str().to_str()) {
                    (Some(as_), Some(bs)) => as_.eq_ignore_ascii_case(bs),
                    _ => ac == bc,
                };
                if !matched {
                    return false;
                }
            }
            _ => return false,
        }
    }
}

/// Rejects any symbolic link (file, directory, or broken link) inside a repository directory.
pub fn validate_dir_no_symlinks(dir: &Path) -> Result<(), ConfigError> {
    if is_symlink(dir) {
        return Err(hard_blocked_path(
            dir,
            "symbolic links are prohibited inside a dotler repository",
        ));
    }
    if !dir.exists() {
        return Ok(());
    }
    for entry in WalkDir::new(dir) {
        let entry = match entry {
            Ok(e) => e,
            Err(_) => continue,
        };
        let p = entry.path();
        if let Ok(rel) = p.strip_prefix(dir)
            && path_has_git_component(rel)
        {
            continue;
        }
        if entry.file_type().is_symlink() || is_symlink(p) {
            return Err(hard_blocked_path(
                p,
                "symbolic links are prohibited inside a dotler repository",
            ));
        }
    }
    Ok(())
}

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

/// Rejects target paths that overwrite `dotler.toml` or overlap any repository group storage
/// directory (`<repo>/<group>/`).
pub fn validate_repo_target_disjointness<'a>(
    repo_dir: &Path,
    group_names: impl IntoIterator<Item = &'a str>,
    target_path: &Path,
) -> Result<(), ConfigError> {
    let canon_repo =
        fs::canonicalize(repo_dir).unwrap_or_else(|_| resolve_with_existing_ancestors(repo_dir));
    let resolved_target = resolve_with_existing_ancestors(target_path);

    let manifest_path = canon_repo.join("dotler.toml");
    if path_eq_ignore_ascii_case(&resolved_target, &manifest_path) {
        return Err(hard_blocked_path(
            target_path,
            "target path cannot overwrite repository manifest 'dotler.toml'",
        ));
    }

    for group_name in group_names {
        let group_storage = crate::config::repo::group_repo_dir(&canon_repo, group_name);
        let overlaps = if cfg!(any(target_os = "macos", windows)) {
            path_starts_with_ignore_ascii_case(&resolved_target, &group_storage)
        } else {
            resolved_target == group_storage || resolved_target.starts_with(&group_storage)
        };
        if overlaps {
            return Err(hard_blocked_path(
                target_path,
                format!(
                    "target path overlaps repository group storage directory '{group_name}'; rename group '[{group_name}]' to avoid self-conflict"
                ),
            ));
        }
    }

    Ok(())
}
