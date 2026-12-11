use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::lock::write_file_safe;
use crate::config::path_security::{
    normalize_lexical_path, resolve_with_existing_ancestors, validate_path_security,
};
use crate::config::{ConfigError, StateError};

pub const LOCAL_CONFIG_DIR: &str = "~/.config/dotler";
pub const LOCAL_CONFIG_FILE: &str = "~/.config/dotler/config.toml";
pub const RESERVED_OS_PREFIX: &str = "os-";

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

pub use crate::config::path_security::{WalkDir, WalkEntry};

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

/// Normalizes `repo_dir` into `"~"` or `"~/..."` relative to `home_dir` and validates path security.
pub fn format_home_repo_path(repo_dir: &Path, home_dir: &Path) -> Result<String, ConfigError> {
    let abs_repo = if repo_dir.is_absolute() {
        repo_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(repo_dir)
    };
    let norm_repo = normalize_lexical_path(&abs_repo);
    let abs_home = if home_dir.is_absolute() {
        home_dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(home_dir)
    };
    let norm_home = normalize_lexical_path(&abs_home);

    let resolved_repo = resolve_with_existing_ancestors(&norm_repo);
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

fn default_use_keyring() -> bool {
    true
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalConfig {
    #[serde(default)]
    pub default_devices: Vec<String>,
    #[serde(default)]
    pub default_repo: Option<String>,
    #[serde(default = "default_use_keyring")]
    pub use_keyring: bool,
    #[serde(default)]
    pub repos: BTreeMap<String, String>,
}

impl Default for LocalConfig {
    fn default() -> Self {
        Self {
            default_devices: Vec::new(),
            default_repo: None,
            use_keyring: true,
            repos: BTreeMap::new(),
        }
    }
}

impl LocalConfig {
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        let config: LocalConfig = toml::from_str(content).map_err(|e| {
            let msg = e.to_string();
            if msg.contains("unknown field") {
                ConfigError::UnknownField {
                    field: msg.clone(),
                    hint: "Check config.toml for unexpected or misspelled fields.".to_string(),
                }
            } else {
                ConfigError::TomlSyntaxError(msg)
            }
        })?;

        config.validate()?;
        Ok(config)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        let mut seen_devices = HashSet::new();
        for dev in &self.default_devices {
            if dev.is_empty() {
                return Err(ConfigError::InvalidDeviceName {
                    device: dev.clone(),
                    reason: "device name cannot be empty".to_string(),
                });
            }
            if dev.chars().any(char::is_whitespace) {
                return Err(ConfigError::InvalidDeviceName {
                    device: dev.clone(),
                    reason: "device name cannot contain whitespace".to_string(),
                });
            }
            if dev.contains('/') || dev.contains('\\') {
                return Err(ConfigError::InvalidDeviceName {
                    device: dev.clone(),
                    reason: "device name cannot contain path separators".to_string(),
                });
            }
            if dev.starts_with(RESERVED_OS_PREFIX) {
                return Err(ConfigError::InvalidDeviceName {
                    device: dev.clone(),
                    reason: format!(
                        "device name cannot start with reserved prefix '{RESERVED_OS_PREFIX}'"
                    ),
                });
            }
            if dev == "files" || dev == "vault" {
                return Err(ConfigError::InvalidDeviceName {
                    device: dev.clone(),
                    reason: format!("'{dev}' is a reserved keyword"),
                });
            }
            if !seen_devices.insert(dev.clone()) {
                return Err(ConfigError::InvalidDeviceName {
                    device: dev.clone(),
                    reason: "duplicate device name in default_devices".to_string(),
                });
            }
        }

        if let Some(ref default_label) = self.default_repo
            && !self.repos.contains_key(default_label)
        {
            return Err(ConfigError::InvalidDefaultRepo {
                label: default_label.clone(),
            });
        }

        for (label, path) in &self.repos {
            if label.is_empty()
                || !label
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_')
            {
                return Err(ConfigError::InvalidRepoLabel {
                    label: label.clone(),
                });
            }

            if path != "~" && !path.starts_with("~/") {
                return Err(ConfigError::InvalidHomePath {
                    path: path.clone(),
                    reason: "repository path must start with '~' or '~/'".to_string(),
                });
            }

            if path.contains("..") {
                return Err(ConfigError::HardBlockedPath {
                    path: path.clone(),
                    reason: "directory traversal ('..') is prohibited".to_string(),
                });
            }
            if path.contains('$') || path.contains('%') {
                return Err(ConfigError::HardBlockedPath {
                    path: path.clone(),
                    reason: "environment variable expansion is prohibited".to_string(),
                });
            }
            if path.contains('\\') {
                return Err(ConfigError::HardBlockedPath {
                    path: path.clone(),
                    reason: "backslash path separators are prohibited".to_string(),
                });
            }

            let trimmed = path.trim_end_matches('/');

            if trimmed == "~/.config/dotler" || trimmed.starts_with("~/.config/dotler/") {
                return Err(ConfigError::HardBlockedPath {
                    path: path.clone(),
                    reason: "repository path cannot point inside ~/.config/dotler".to_string(),
                });
            }

            if trimmed.split('/').any(|segment| segment == ".git") {
                return Err(ConfigError::HardBlockedPath {
                    path: path.clone(),
                    reason: "repository path cannot target .git directories".to_string(),
                });
            }
        }

        Ok(())
    }

    pub fn resolve_repo(&self, requested: Option<&str>) -> Result<(String, PathBuf), ConfigError> {
        if let Some(label) = requested {
            match self.repos.get(label) {
                Some(path) => Ok((label.to_string(), expand_tilde(path))),
                None => Err(ConfigError::UnknownRepoLabel {
                    label: label.to_string(),
                }),
            }
        } else if let Some(ref label) = self.default_repo {
            match self.repos.get(label) {
                Some(path) => Ok((label.clone(), expand_tilde(path))),
                None => Err(ConfigError::InvalidDefaultRepo {
                    label: label.clone(),
                }),
            }
        } else if self.repos.len() == 1 {
            let (label, path) = self.repos.iter().next().unwrap();
            Ok((label.clone(), expand_tilde(path)))
        } else if self.repos.is_empty() {
            Err(ConfigError::NoReposConfigured)
        } else {
            Err(ConfigError::AmbiguousDefaultRepo)
        }
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        let content = fs::read_to_string(path)?;
        Self::parse(&content)
    }

    pub fn to_toml_string(&self) -> String {
        let devices_val = toml::Value::Array(
            self.default_devices
                .iter()
                .cloned()
                .map(toml::Value::String)
                .collect(),
        )
        .to_string();

        let default_repo_line = match &self.default_repo {
            Some(repo) => format!("default_repo = {}", toml::Value::String(repo.clone())),
            None => "# default_repo = \"default\"".to_string(),
        };

        let mut out = format!(
            "# Priority-ordered device profile names for path matching\ndefault_devices = {devices_val}\n\n# Default repository label used when --repo is omitted\n{default_repo_line}\n\n# Store and retrieve vault passphrases via OS keyring\nuse_keyring = {}\n\n# Registered dotfile repositories (<label> = \"~/path\")\n[repos]\n",
            self.use_keyring
        );

        for (label, repo_path) in &self.repos {
            let escaped_path = toml::Value::String(repo_path.clone()).to_string();
            out.push_str(&format!("{label} = {escaped_path}\n"));
        }

        out
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        let serialized = self.to_toml_string();

        write_file_safe(path, serialized.as_bytes()).map_err(|e| match e {
            StateError::Io(io) => ConfigError::IoError(io),
            other => ConfigError::AtomicRenameFailed(other.to_string()),
        })
    }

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

/// Creates a lazy [`Resource`] for `~/.config/dotler/config.toml` (or a custom path).
pub fn get_local_config(path: PathBuf) -> crate::config::Resource<LocalConfig, ConfigError> {
    let load_path = path.clone();
    let save_path = path;
    crate::config::Resource::new(
        move || {
            if load_path.is_file() {
                LocalConfig::load(&load_path)
            } else {
                Ok(LocalConfig::default())
            }
        },
        move |cfg: &LocalConfig| cfg.save_atomic(&save_path),
    )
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
        let label = repo_dir
            .file_name()
            .map(|f| f.to_string_lossy().to_string())
            .unwrap_or_else(|| "default".to_string());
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

#[cfg(test)]
mod tests;
