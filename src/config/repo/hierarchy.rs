use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::config::ConfigError;
use crate::config::cascade::{OsInfo, resolve_group_target_path};

use super::{ROOT_VAULT_KEYS, RepoConfig};

/// Returns `true` if `group_name` is a dot-separated hierarchical sub-group (`parent.child`).
pub fn is_sub_group_name(group_name: &str) -> bool {
    group_name.contains('.')
}

/// Splits a canonical group name into its top-level root group name and optional slash-separated subpath.
pub fn split_group_root_and_subpath(group_name: &str) -> (&str, Option<String>) {
    match group_name.split_once('.') {
        Some((root, rest)) => (root, Some(rest.replace('.', "/"))),
        None => (group_name, None),
    }
}

/// Converts a dot-separated canonical group name (`vault.sleep`) into its relative repository directory (`vault/sleep`).
pub fn group_repo_rel_path(group_name: &str) -> PathBuf {
    let mut rel = PathBuf::new();
    for seg in group_name.split('.') {
        rel.push(seg);
    }
    rel
}

/// Resolves the repository storage directory (`<repo_dir>/vault/sleep`) for `group_name`.
pub fn group_repo_dir(repo_dir: &Path, group_name: &str) -> PathBuf {
    repo_dir.join(group_repo_rel_path(group_name))
}

/// Returns `true` if `group_name` equals `filter` or resides in `filter`'s dot-separated subtree (`<filter>.*`).
pub fn group_matches_filter(group_name: &str, filter: &str) -> bool {
    group_name == filter
        || group_name
            .strip_prefix(filter)
            .is_some_and(|rest| rest.starts_with('.'))
}

/// Converts a relative path to a forward-slash-separated string across Unix and Windows.
pub fn path_to_slash_string(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

/// Joins a forward-slash-separated relative path onto `base` using native OS separators.
pub fn join_posix_rel(base: &Path, rel: &str) -> PathBuf {
    let mut out = base.to_path_buf();
    for seg in rel.split('/').filter(|s| !s.is_empty() && *s != ".") {
        out.push(seg);
    }
    out
}

/// Returns `true` if `rel_path` (relative to an ancestor group) falls inside any delegated child sub-group directory.
pub fn is_delegated_to_subgroup(rel_path: &str, descendant_subpaths: &[String]) -> bool {
    let normalized = rel_path.replace('\\', "/");
    let clean = normalized.trim_start_matches("./").trim_matches('/');
    if clean.is_empty() {
        return false;
    }
    descendant_subpaths.iter().any(|sub| {
        clean == sub
            || clean
                .strip_prefix(sub.as_str())
                .is_some_and(|rest| rest.starts_with('/'))
    })
}

pub(crate) fn join_derived_group_path(root_path: &str, subpath: &str) -> String {
    let trimmed = root_path.trim_end_matches('/');
    let clean_sub = subpath.trim_matches('/');
    if clean_sub.is_empty() {
        return trimmed.to_string();
    }
    if trimmed == "~" {
        format!("~/{clean_sub}")
    } else if trimmed == "." {
        format!("./{clean_sub}")
    } else {
        format!("{trimmed}/{clean_sub}")
    }
}

pub(super) fn validate_group_segment(
    seg: &str,
    full_name: &str,
    is_root: bool,
) -> Result<(), ConfigError> {
    if seg.is_empty() {
        return Err(ConfigError::InvalidGroupHierarchy {
            group: full_name.to_string(),
            reason: "group name segment cannot be empty".to_string(),
        });
    }
    if seg == "."
        || seg == ".."
        || seg == ".git"
        || seg.contains('/')
        || seg.contains('\\')
        || seg.contains('$')
        || seg.contains('%')
        || seg.contains('\0')
    {
        return Err(ConfigError::HardBlockedPath {
            path: full_name.to_string(),
            reason: "group name contains prohibited path separator, traversal, or reserved segment"
                .to_string(),
        });
    }
    if seg.contains('.') {
        return Err(ConfigError::InvalidGroupHierarchy {
            group: full_name.to_string(),
            reason: "quoted dots in group names are prohibited; use unquoted TOML table syntax '[parent.child]'"
                .to_string(),
        });
    }
    if is_root && ROOT_VAULT_KEYS.contains(&seg) {
        return Err(ConfigError::InvalidDeviceName {
            device: full_name.to_string(),
            reason: format!("'{seg}' is a reserved root vault key and cannot be a group"),
        });
    }
    if !is_root && (seg == "files" || seg.starts_with("os-")) {
        return Err(ConfigError::InvalidGroupHierarchy {
            group: full_name.to_string(),
            reason: format!(
                "sub-group segment '{seg}' conflicts with reserved group field or OS key prefix"
            ),
        });
    }
    Ok(())
}

impl RepoConfig {
    /// Returns `true` if any configured sub-group exists under `group_name` (`<group_name>.*`).
    pub fn has_subgroups(&self, group_name: &str) -> bool {
        let prefix = format!("{group_name}.");
        self.groups.keys().any(|k| k.starts_with(&prefix))
    }

    /// Returns `true` if `group_name` is a root group that only defines base paths for sub-groups
    /// and declares no `files` rules of its own.
    pub fn is_anchor_only_group(&self, group_name: &str) -> bool {
        !is_sub_group_name(group_name)
            && self.has_subgroups(group_name)
            && self
                .groups
                .get(group_name)
                .is_some_and(|g| g.files.trim().is_empty())
    }

    /// Returns the effective device/OS target path map for `group_name`, deriving subpaths from
    /// the top-level group when `group_name` is a dot-separated sub-group.
    pub fn effective_group_paths(&self, group_name: &str) -> BTreeMap<String, String> {
        let (root_name, subpath_opt) = split_group_root_and_subpath(group_name);
        let Some(root_group) = self.groups.get(root_name) else {
            return BTreeMap::new();
        };
        match subpath_opt {
            None => root_group.paths.clone(),
            Some(subpath) => root_group
                .paths
                .iter()
                .map(|(k, p)| (k.clone(), join_derived_group_path(p, &subpath)))
                .collect(),
        }
    }

    /// Resolves the active target base path for `group_name` across `devices` and `os_info`,
    /// deriving nested subpaths from the top-level group when needed.
    pub fn resolve_target_path(
        &self,
        group_name: &str,
        devices: &[String],
        os_info: &OsInfo,
    ) -> Option<String> {
        let (root_name, subpath_opt) = split_group_root_and_subpath(group_name);
        let root_group = self.groups.get(root_name)?;
        let root_target = resolve_group_target_path(root_group, devices, os_info)?;
        match subpath_opt {
            None => Some(root_target),
            Some(subpath) => Some(join_derived_group_path(&root_target, &subpath)),
        }
    }

    /// Returns slash-separated relative subpaths (relative to `group_name`) owned by configured
    /// descendant sub-groups of `group_name`.
    pub fn descendant_subpaths(&self, group_name: &str) -> Vec<String> {
        let prefix = format!("{group_name}.");
        self.groups
            .keys()
            .filter_map(|k| k.strip_prefix(&prefix).map(|rest| rest.replace('.', "/")))
            .collect()
    }

    /// Resolves the most-specific group owning `rel_path` (relative to `start_group`) along with
    /// the corresponding relative path inside that owning group.
    pub fn resolve_owning_group<'a>(
        &'a self,
        start_group: &'a str,
        rel_path: &str,
    ) -> (&'a str, String) {
        let normalized = rel_path.replace('\\', "/");
        let clean = normalized
            .trim_start_matches("./")
            .trim_start_matches('/')
            .to_string();
        let prefix = format!("{start_group}.");
        let mut best: Option<(&str, usize, String)> = None;

        for candidate in self.groups.keys() {
            if let Some(sub_dot) = candidate.strip_prefix(&prefix) {
                let subpath = sub_dot.replace('.', "/");
                if let Some(rest) = clean
                    .strip_prefix(subpath.as_str())
                    .and_then(|r| r.strip_prefix('/'))
                    && !rest.is_empty()
                    && best
                        .as_ref()
                        .is_none_or(|(_, prev_len, _)| subpath.len() > *prev_len)
                {
                    best = Some((candidate.as_str(), subpath.len(), rest.to_string()));
                }
            }
        }

        match best {
            Some((owner, _, sub_rel)) => (owner, sub_rel),
            None => (start_group, clean),
        }
    }

    /// Resolves the current owning group and relative path for a ledger record whose recorded
    /// sub-group may have been removed while its top-level root group still exists.
    pub fn resolve_record_owner<'a>(
        &'a self,
        group_name: &'a str,
        relative_path: &str,
    ) -> Option<(&'a str, String)> {
        if self.groups.contains_key(group_name) {
            return Some(self.resolve_owning_group(group_name, relative_path));
        }
        let (rec_root, rec_sub_opt) = split_group_root_and_subpath(group_name);
        let rec_sub = rec_sub_opt?;
        if self.groups.contains_key(rec_root) {
            let combined = format!("{rec_sub}/{relative_path}");
            Some(self.resolve_owning_group(rec_root, &combined))
        } else {
            None
        }
    }

    /// Expands `filters` using subtree prefix matching (`vault` matches `vault` and `vault.*`),
    /// returning deduplicated canonical group names in deterministic order or the first unmatched filter.
    pub fn matching_groups<'a>(&'a self, filters: &[String]) -> Result<Vec<&'a str>, String> {
        if filters.is_empty() {
            return Ok(self.groups.keys().map(String::as_str).collect());
        }
        for f in filters {
            if !self.groups.keys().any(|g| group_matches_filter(g, f)) {
                return Err(f.clone());
            }
        }
        Ok(self
            .groups
            .keys()
            .filter(|g| filters.iter().any(|f| group_matches_filter(g, f)))
            .map(String::as_str)
            .collect())
    }
}
