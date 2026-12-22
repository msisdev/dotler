//! Target directory and path-override resolution for `git install`.

use std::path::{Path, PathBuf};

use crate::config::repo::{
    OsInfo, RepoConfig, group_matches_filter, group_repo_rel_path, is_cwd_group_path,
    is_home_group_path, join_posix_rel, validate_path_security,
};
use crate::engine::EngineError;

pub(super) fn compute_effective_override(
    g_name: &str,
    groups: &[String],
    path_override: Option<&Path>,
) -> Option<PathBuf> {
    let matched_selector = groups
        .iter()
        .filter(|sel| group_matches_filter(g_name, sel))
        .max_by_key(|sel| sel.len());
    path_override.map(|ov| {
        if let Some(sel) = matched_selector
            && let Some(rest) = g_name
                .strip_prefix(sel.as_str())
                .and_then(|r| r.strip_prefix('.'))
        {
            ov.join(group_repo_rel_path(rest))
        } else {
            ov.to_path_buf()
        }
    })
}

pub(super) fn resolve_install_target_base(
    group_name: &str,
    repo_config: &RepoConfig,
    path_override: Option<&Path>,
    devices: &[String],
    os_info: &OsInfo,
    home: &Path,
    cwd: &Path,
) -> Result<(PathBuf, PathBuf), EngineError> {
    if let Some(override_path) = path_override {
        return resolve_override_target_base(override_path, home, cwd);
    }

    let path_str = repo_config
        .resolve_target_path(group_name, devices, os_info)
        .ok_or_else(|| EngineError::GroupNotFound {
            group: group_name.to_string(),
            available: repo_config.groups.keys().cloned().collect(),
        })?;
    validate_path_security(&path_str)?;
    if is_cwd_group_path(&path_str) {
        return Ok((expand_with_cwd(&path_str, cwd), cwd.to_path_buf()));
    }
    Ok((
        expand_with_home(&path_str, home, Path::new(&path_str)),
        home.to_path_buf(),
    ))
}

fn override_rel_to_posix(rel: &Path) -> String {
    if std::path::MAIN_SEPARATOR == '\\' {
        rel.to_string_lossy().replace('\\', "/")
    } else {
        rel.to_string_lossy().into_owned()
    }
}

fn resolve_override_target_base(
    override_path: &Path,
    home: &Path,
    cwd: &Path,
) -> Result<(PathBuf, PathBuf), EngineError> {
    let path_str = override_path.to_string_lossy();
    if is_home_group_path(&path_str) {
        validate_path_security(&path_str)?;
        return Ok((
            expand_with_home(&path_str, home, override_path),
            home.to_path_buf(),
        ));
    }
    if is_cwd_group_path(&path_str) {
        validate_path_security(&path_str)?;
        return Ok((expand_with_cwd(&path_str, cwd), cwd.to_path_buf()));
    }
    if override_path == home {
        validate_path_security("~")?;
        return Ok((home.to_path_buf(), home.to_path_buf()));
    }
    if let Ok(rel) = override_path.strip_prefix(home) {
        let rel_slash = override_rel_to_posix(rel);
        let check_path = format!("~/{}", rel_slash.trim_start_matches('/'));
        validate_path_security(&check_path)?;
        return Ok((override_path.to_path_buf(), home.to_path_buf()));
    }
    if override_path == cwd {
        validate_path_security(".")?;
        return Ok((cwd.to_path_buf(), cwd.to_path_buf()));
    }
    if let Ok(rel) = override_path.strip_prefix(cwd) {
        let rel_slash = override_rel_to_posix(rel);
        let check_path = format!("./{}", rel_slash.trim_start_matches('/'));
        validate_path_security(&check_path)?;
        return Ok((override_path.to_path_buf(), cwd.to_path_buf()));
    }
    validate_path_security(&path_str)?;
    Ok((
        expand_with_home(&path_str, home, override_path),
        home.to_path_buf(),
    ))
}

fn expand_with_home(raw: &str, home: &Path, fallback: &Path) -> PathBuf {
    if raw == "~" {
        home.to_path_buf()
    } else if let Some(stripped) = raw.strip_prefix("~/") {
        let rel = stripped.trim_matches('/');
        if rel.is_empty() {
            home.to_path_buf()
        } else {
            join_posix_rel(home, rel)
        }
    } else {
        fallback.to_path_buf()
    }
}

fn expand_with_cwd(raw: &str, cwd: &Path) -> PathBuf {
    let mut rel = raw.strip_prefix('.').unwrap_or(raw).trim_start_matches('/');
    while let Some(next) = rel.strip_prefix("./") {
        rel = next.trim_start_matches('/');
    }
    let rel = rel.trim_end_matches('/');
    if rel.is_empty() || rel == "." {
        cwd.to_path_buf()
    } else {
        join_posix_rel(cwd, rel)
    }
}
