//! Manifest discovery inside remote Git trees and `git ls` summary construction.

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::local::WalkDir;
use crate::config::repo::{RepoConfig, is_symlink, parse_selection_rules};
use crate::config::state::DotlerLockGuard;
use crate::engine::EngineError;
use crate::engine::git_transport::{GitRunner, TempDirGuard};

use super::url::{normalize_subpath, parse_url};
use super::{
    DiscoveredManifest, REMOTE_TOML_FETCH_MAX_BYTES, RemoteGroupInfo, RemoteManifestSummary,
    RemoteRepoSummary, RemoteRepoUrl,
};

fn load_and_validate_remote_manifest(
    toml_path: &Path,
    max_bytes: usize,
) -> Result<RepoConfig, EngineError> {
    if is_symlink(toml_path) {
        return Err(EngineError::HardBlockedPath {
            path: toml_path.to_path_buf(),
            reason: "symbolic links are prohibited inside a dotler repository".to_string(),
        });
    }
    let metadata = fs::metadata(toml_path)?;
    if metadata.len() as usize > max_bytes {
        return Err(EngineError::PayloadExceeded {
            size_bytes: metadata.len() as usize,
            limit_bytes: max_bytes,
        });
    }
    let raw_toml = fs::read(toml_path)?;
    let toml_str = String::from_utf8(raw_toml).map_err(|_| EngineError::GitError {
        operation: "fetch".to_string(),
        message: "dotler.toml is not valid UTF-8".to_string(),
    })?;
    let repo_config = RepoConfig::parse(&toml_str)?;
    repo_config.validate()?;
    Ok(repo_config)
}

fn discover_explicit_subpath(
    repo_root: &Path,
    sub: &str,
    raw_url: &str,
) -> Result<Vec<DiscoveredManifest>, EngineError> {
    let rel_dir = normalize_subpath(sub)?;
    let manifest_dir = if rel_dir.is_empty() {
        repo_root.to_path_buf()
    } else {
        repo_root.join(&rel_dir)
    };
    let toml_path = manifest_dir.join("dotler.toml");
    if !toml_path.is_file() {
        return Err(EngineError::MissingRemoteToml {
            url: raw_url.to_string(),
        });
    }
    let rel_manifest_path = if rel_dir.is_empty() {
        "dotler.toml".to_string()
    } else {
        format!("{rel_dir}/dotler.toml")
    };
    let config = load_and_validate_remote_manifest(&toml_path, REMOTE_TOML_FETCH_MAX_BYTES)?;
    Ok(vec![DiscoveredManifest {
        rel_manifest_path,
        manifest_dir,
        config,
    }])
}

fn walk_tree_manifests(
    repo_root: &Path,
    raw_url: &str,
) -> Result<Vec<DiscoveredManifest>, EngineError> {
    let mut found_paths: Vec<(usize, String, PathBuf, PathBuf)> = Vec::new();
    for entry in WalkDir::new(repo_root).filter_entry(|e| e.file_name() != ".git") {
        let entry = entry?;
        if entry.file_type().is_file() && entry.file_name() == "dotler.toml" {
            let full_path = entry.path().to_path_buf();
            let manifest_dir = full_path.parent().unwrap_or(repo_root).to_path_buf();
            let rel_path = full_path
                .strip_prefix(repo_root)
                .unwrap_or(&full_path)
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let depth = rel_path.matches('/').count();
            found_paths.push((depth, rel_path, manifest_dir, full_path));
        }
    }

    // Sort by BFS depth first (shallowest first), then Unicode code point order.
    found_paths.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    if found_paths.is_empty() {
        return Err(EngineError::MissingRemoteToml {
            url: raw_url.to_string(),
        });
    }

    let mut manifests = Vec::with_capacity(found_paths.len());
    for (_depth, rel_manifest_path, manifest_dir, toml_path) in found_paths {
        let config = load_and_validate_remote_manifest(&toml_path, REMOTE_TOML_FETCH_MAX_BYTES)?;
        manifests.push(DiscoveredManifest {
            rel_manifest_path,
            manifest_dir,
            config,
        });
    }
    Ok(manifests)
}

pub(crate) fn discover_manifests_in_tree(
    repo_root: &Path,
    subpath: Option<&str>,
    raw_url: &str,
) -> Result<Vec<DiscoveredManifest>, EngineError> {
    crate::config::repo::validate_dir_no_symlinks(repo_root).map_err(|e| match e {
        crate::config::ConfigError::HardBlockedPath { path, reason } => {
            EngineError::HardBlockedPath {
                path: PathBuf::from(path),
                reason,
            }
        }
        other => EngineError::Config(other),
    })?;

    if let Some(sub) = subpath {
        return discover_explicit_subpath(repo_root, sub, raw_url);
    }

    walk_tree_manifests(repo_root, raw_url)
}

fn build_manifest_summary(m: &DiscoveredManifest) -> RemoteManifestSummary {
    let groups = m
        .config
        .groups
        .iter()
        .filter(|(group_name, _)| !m.config.is_anchor_only_group(group_name))
        .map(|(group_name, group)| {
            let rules = parse_selection_rules(&group.files).unwrap_or_default();
            RemoteGroupInfo {
                name: group_name.clone(),
                target_paths: m.config.effective_group_paths(group_name),
                has_encrypted: crate::config::repo::rules_have_effective_encryption(&rules),
                files_rule: group.files.clone(),
            }
        })
        .collect();

    RemoteManifestSummary {
        path: m.rel_manifest_path.clone(),
        groups,
        has_vault: m.config.vault.is_some(),
        vault_id: m.config.vault.as_ref().map(|v| v.vault_id.clone()),
    }
}

/// Inspects a remote repository cleanly without polluting persistent local configuration.
pub fn list_remote(
    url: &RemoteRepoUrl,
    branch: Option<&str>,
    _lock: &DotlerLockGuard,
) -> Result<RemoteRepoSummary, EngineError> {
    let local_str = match url.clone_url.strip_prefix("file://") {
        Some(stripped) => {
            if let Some(rest) = stripped.strip_prefix('/')
                && rest.len() >= 3
                && rest.as_bytes()[0].is_ascii_alphabetic()
                && rest.as_bytes()[1] == b':'
                && matches!(rest.as_bytes()[2], b'/' | b'\\')
            {
                rest
            } else {
                stripped
            }
        }
        None => &url.clone_url,
    };
    let local_path = Path::new(local_str);
    let is_bare = local_path.join("HEAD").is_file()
        && local_path.join("objects").is_dir()
        && !local_path.join(".git").exists();

    let discovered = if local_path.is_dir() && !is_bare && branch.is_none() {
        discover_manifests_in_tree(local_path, url.subpath.as_deref(), &url.raw)?
    } else {
        let temp_dir = TempDirGuard::new().map_err(EngineError::Io)?;
        GitRunner::clone_shallow(&url.clone_url, branch, temp_dir.path())?;
        discover_manifests_in_tree(temp_dir.path(), url.subpath.as_deref(), &url.raw)?
    };

    let manifests: Vec<RemoteManifestSummary> =
        discovered.iter().map(build_manifest_summary).collect();
    let primary = &manifests[0];

    Ok(RemoteRepoSummary {
        url: url.raw.clone(),
        groups: primary.groups.clone(),
        has_vault: primary.has_vault,
        vault_id: primary.vault_id.clone(),
        manifests,
    })
}

/// High-level entry point for `dotler git ls` shared by CLI and MCP.
pub fn run_git_ls(
    url_raw: &str,
    branch: Option<&str>,
    lock: &DotlerLockGuard,
) -> Result<RemoteRepoSummary, EngineError> {
    let url = parse_url(url_raw)?;
    list_remote(&url, branch, lock)
}
