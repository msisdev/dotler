//! Remote Git repository URL parsing, manifest discovery, and shallow inspection (`git ls`).

mod discovery;
#[cfg(test)]
mod tests;
mod url;

use std::collections::BTreeMap;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::config::repo::RepoConfig;

pub use crate::engine::git_clone::{
    CloneReport, CloneRequest, GroupSelector, STAGING_CLONE_PREFIX, clone_repo,
    clone_repo_with_observer, clone_repo_with_request, run_git_clone,
};
pub use crate::engine::git_install::{
    BACKUPS_DIR_NAME, InstallReport, InstallRequest, UninstallReport, install_remote,
    install_remote_with_observer, install_remote_with_options, install_remote_with_request,
    run_git_install, run_git_uninstall, uninstall_remote, uninstall_remote_with_observer,
};
pub use crate::engine::git_transport::{GitRunner, fetch_http_text};

pub(crate) use discovery::discover_manifests_in_tree;
pub use discovery::{list_remote, run_git_ls};
pub use url::parse_url;

pub const REMOTE_TOML_FETCH_MAX_BYTES: usize = 1_048_576; // 1 MiB

/// Parsed Git remote URL with normalized clone URL and optional monorepo subpath.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRepoUrl {
    pub raw: String,
    pub clone_url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subpath: Option<String>,
}

/// Remote group metadata discovered in `dotler.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteGroupInfo {
    pub name: String,
    pub target_paths: BTreeMap<String, String>,
    pub has_encrypted: bool,
    pub files_rule: String,
}

/// Summary of one discovered `dotler.toml` manifest inside a remote repository.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteManifestSummary {
    pub path: String,
    pub groups: Vec<RemoteGroupInfo>,
    pub has_vault: bool,
    pub vault_id: Option<String>,
}

/// Summary returned by `git ls`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteRepoSummary {
    pub url: String,
    #[serde(default)]
    pub manifests: Vec<RemoteManifestSummary>,
    pub groups: Vec<RemoteGroupInfo>,
    pub has_vault: bool,
    pub vault_id: Option<String>,
}

pub(crate) struct DiscoveredManifest {
    pub(crate) rel_manifest_path: String,
    pub(crate) manifest_dir: PathBuf,
    pub(crate) config: RepoConfig,
}
