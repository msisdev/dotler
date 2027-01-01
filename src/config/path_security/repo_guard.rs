//! Repository symlink validation and target-vs-storage disjointness guards.

use std::path::Path;

use crate::config::ConfigError;

use super::walk::{WalkDir, is_symlink, resolve_with_existing_ancestors};

pub(super) fn hard_blocked_path(path: &Path, reason: impl Into<String>) -> ConfigError {
    ConfigError::HardBlockedPath {
        path: path.display().to_string(),
        reason: reason.into(),
    }
}

fn os_str_eq_ignore_ascii_case(a: &std::ffi::OsStr, b: &str) -> bool {
    a.to_str().is_some_and(|s| s.eq_ignore_ascii_case(b))
}

pub(super) fn path_has_git_component(path: &Path) -> bool {
    path.components()
        .any(|c| os_str_eq_ignore_ascii_case(c.as_os_str(), ".git"))
}

pub(super) fn path_starts_with_ignore_ascii_case(path: &Path, prefix: &Path) -> bool {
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

/// Rejects target paths that overwrite `dotler.toml` or overlap any repository group storage
/// directory (`<repo>/<group>/`).
pub fn validate_repo_target_disjointness<'a>(
    repo_dir: &Path,
    group_names: impl IntoIterator<Item = &'a str>,
    target_path: &Path,
) -> Result<(), ConfigError> {
    let canon_repo = std::fs::canonicalize(repo_dir)
        .unwrap_or_else(|_| resolve_with_existing_ancestors(repo_dir));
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
