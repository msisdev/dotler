use std::fs;
use std::path::{Path, PathBuf};

use crate::config::ConfigError;
use crate::config::path_security::{
    is_symlink, normalize_lexical_path, resolve_with_existing_ancestors, validate_path_security,
};

use super::LocalConfig;

pub fn expand_tilde(path: &str) -> PathBuf {
    if path == "~" {
        std::env::home_dir().unwrap_or_else(|| PathBuf::from("."))
    } else if let Some(stripped) = path.strip_prefix("~/") {
        std::env::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(stripped)
    } else {
        PathBuf::from(path)
    }
}

/// Infers the home directory root when `dotler_artifact_path` follows `<home>/.config/dotler/<file>`.
pub fn resolve_home_for_config_path(dotler_artifact_path: &Path) -> PathBuf {
    if let Some(home) = dotler_artifact_path
        .parent()
        .filter(|d| d.file_name().and_then(|s| s.to_str()) == Some("dotler"))
        .and_then(|d| d.parent())
        .filter(|c| c.file_name().and_then(|s| s.to_str()) == Some(".config"))
        .and_then(|c| c.parent())
    {
        home.to_path_buf()
    } else {
        expand_tilde("~")
    }
}

fn normalize_abs_path(path: &Path) -> Result<PathBuf, ConfigError> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    Ok(normalize_lexical_path(&abs))
}

fn resolve_repo_target(norm_repo: &Path, norm_home: &Path) -> Result<PathBuf, ConfigError> {
    if is_symlink(norm_repo) && !norm_repo.exists() {
        let link_target = fs::read_link(norm_repo)?;
        let parent = norm_repo.parent().unwrap_or(norm_home);
        let canon_parent =
            fs::canonicalize(parent).unwrap_or_else(|_| resolve_with_existing_ancestors(parent));
        let joined = if link_target.is_absolute() {
            link_target
        } else {
            canon_parent.join(link_target)
        };
        Ok(resolve_with_existing_ancestors(&joined))
    } else {
        Ok(resolve_with_existing_ancestors(norm_repo))
    }
}

/// Normalizes `repo_dir` into `"~"` or `"~/..."` relative to `home_dir` and validates path security.
pub fn format_home_repo_path(repo_dir: &Path, home_dir: &Path) -> Result<String, ConfigError> {
    let norm_repo = normalize_abs_path(repo_dir)?;
    let norm_home = normalize_abs_path(home_dir)?;

    let resolved_repo = resolve_repo_target(&norm_repo, &norm_home)?;
    let canon_home = fs::canonicalize(&norm_home)
        .unwrap_or_else(|_| resolve_with_existing_ancestors(&norm_home));

    // Lexical match is accepted only when canonical resolution does not escape `canon_home`.
    let rel = if let Ok(lexical_rel) = norm_repo.strip_prefix(&norm_home)
        && (!norm_home.exists() || resolved_repo.starts_with(&canon_home))
    {
        lexical_rel.to_path_buf()
    } else if let Ok(canon_rel) = resolved_repo.strip_prefix(&canon_home) {
        canon_rel.to_path_buf()
    } else {
        return Err(ConfigError::InvalidHomePath {
            path: repo_dir.display().to_string(),
            reason: "repository path must reside inside the home directory ('~' or '~/')"
                .to_string(),
        });
    };

    let entry = if rel.as_os_str().is_empty() {
        "~".to_string()
    } else {
        let rel_str = rel.to_string_lossy().replace('\\', "/");
        format!("~/{}", rel_str.trim_start_matches('/'))
    };

    validate_path_security(&entry)?;
    Ok(entry)
}

/// Searches `start_dir` and its parent directories upward for a `dotler.toml` manifest.
/// Returns the directory containing the nearest `dotler.toml`, if found.
pub fn find_ancestor_repo_dir(start_dir: &Path) -> Option<PathBuf> {
    start_dir
        .ancestors()
        .find(|dir| dir.join("dotler.toml").is_file())
        .map(Path::to_path_buf)
}

impl LocalConfig {
    /// Collects configured `[repos]` entries plus the ancestor repository discovered from
    /// `cwd_override` (or the process current working directory when `None`), deduplicating
    /// equivalent paths via canonicalization.
    pub fn candidate_repos_from_dir(&self, cwd_override: Option<&Path>) -> Vec<(String, PathBuf)> {
        let mut candidates: Vec<(String, PathBuf)> = self
            .repos
            .iter()
            .map(|(label, raw)| (label.clone(), expand_tilde(raw)))
            .collect();

        if let Some(cwd) = cwd_override
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok())
            && let Some(repo_dir) = find_ancestor_repo_dir(&cwd)
        {
            let canon_cwd = fs::canonicalize(&repo_dir).unwrap_or_else(|_| repo_dir.clone());
            let already_listed = candidates
                .iter()
                .any(|(_, p)| fs::canonicalize(p).unwrap_or_else(|_| p.clone()) == canon_cwd);
            if !already_listed {
                let cwd_label = repo_dir
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_else(|| "current".to_string());
                candidates.push((cwd_label, repo_dir));
            }
        }

        candidates
    }

    /// Collects configured `[repos]` entries plus the current working directory ancestor repository,
    /// deduplicating equivalent paths via canonicalization.
    pub fn candidate_repos_with_cwd(&self) -> Vec<(String, PathBuf)> {
        self.candidate_repos_from_dir(None)
    }
}

/// Resolves the active `(repo_label, repo_dir)` by checking `cwd_override` (or the current
/// working directory) and its ancestor chain for `dotler.toml` first (when `requested_label` is
/// `None`), falling back to `local_cfg.resolve_repo(requested_label)`.
pub fn resolve_repo_path_from_dir(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
    cwd_override: Option<&Path>,
) -> Result<(String, PathBuf), ConfigError> {
    if requested_label.is_none()
        && let Some(current_dir) = cwd_override
            .map(Path::to_path_buf)
            .or_else(|| std::env::current_dir().ok())
        && let Some(repo_dir) = find_ancestor_repo_dir(&current_dir)
    {
        let canon_repo = fs::canonicalize(&repo_dir).unwrap_or_else(|_| repo_dir.clone());
        if let Some((reg_label, _)) = local_cfg.repos.iter().find(|(_, p)| {
            let exp = expand_tilde(p);
            fs::canonicalize(&exp).unwrap_or(exp) == canon_repo
        }) {
            return Ok((reg_label.clone(), repo_dir));
        }
        let canonical_str = canon_repo.to_string_lossy();
        let digest = blake3::hash(canonical_str.as_bytes()).to_hex();
        let label = format!("unregistered:{}", &digest[..16]);
        return Ok((label, repo_dir));
    }

    local_cfg.resolve_repo(requested_label)
}

/// Resolves the active `(repo_label, repo_dir)` by checking the current working directory's
/// ancestor chain for `dotler.toml` first (when `requested_label` is `None`), falling back
/// to `local_cfg.resolve_repo(requested_label)`.
pub fn resolve_repo_path_with_cwd(
    local_cfg: &LocalConfig,
    requested_label: Option<&str>,
) -> Result<(String, PathBuf), ConfigError> {
    resolve_repo_path_from_dir(local_cfg, requested_label, None)
}
