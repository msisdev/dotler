use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::lock::write_file_safe;
use crate::config::path_security::validate_path_security;
use crate::config::{ConfigError, StateError};

mod paths;

pub use crate::config::path_security::{WalkDir, WalkEntry};
pub use paths::{
    expand_tilde, find_ancestor_repo_dir, format_home_repo_path, resolve_home_for_config_path,
    resolve_repo_path_from_dir, resolve_repo_path_with_cwd,
};

pub const LOCAL_CONFIG_DIR: &str = "~/.config/dotler";
pub const LOCAL_CONFIG_FILE: &str = "~/.config/dotler/config.toml";
pub const RESERVED_OS_PREFIX: &str = "os-";

fn default_use_keyring() -> bool {
    true
}

fn invalid_device(device: &str, reason: impl Into<String>) -> ConfigError {
    ConfigError::InvalidDeviceName {
        device: device.to_string(),
        reason: reason.into(),
    }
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

    fn validate_default_devices(&self) -> Result<(), ConfigError> {
        let mut seen_devices = HashSet::new();
        for dev in &self.default_devices {
            if dev.is_empty() {
                return Err(invalid_device(dev, "device name cannot be empty"));
            }
            if dev.chars().any(char::is_whitespace) {
                return Err(invalid_device(dev, "device name cannot contain whitespace"));
            }
            if dev.contains('/') || dev.contains('\\') {
                return Err(invalid_device(
                    dev,
                    "device name cannot contain path separators",
                ));
            }
            if dev.starts_with(RESERVED_OS_PREFIX) {
                return Err(invalid_device(
                    dev,
                    format!("device name cannot start with reserved prefix '{RESERVED_OS_PREFIX}'"),
                ));
            }
            if dev == "files" || dev == "vault" {
                return Err(invalid_device(
                    dev,
                    format!("'{dev}' is a reserved keyword"),
                ));
            }
            if !seen_devices.insert(dev.clone()) {
                return Err(invalid_device(
                    dev,
                    "duplicate device name in default_devices",
                ));
            }
        }
        Ok(())
    }

    fn validate_repos(&self) -> Result<(), ConfigError> {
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

            validate_path_security(path)?;
        }
        Ok(())
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_default_devices()?;

        if let Some(ref default_label) = self.default_repo
            && !self.repos.contains_key(default_label)
        {
            return Err(ConfigError::InvalidDefaultRepo {
                label: default_label.clone(),
            });
        }

        self.validate_repos()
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
        } else {
            let mut iter = self.repos.iter();
            match (iter.next(), iter.next()) {
                (Some((label, path)), None) => Ok((label.clone(), expand_tilde(path))),
                (None, _) => Err(ConfigError::NoReposConfigured),
                (Some(_), Some(_)) => Err(ConfigError::AmbiguousDefaultRepo),
            }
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
}

/// Creates a lazy [`crate::config::Resource`] for `~/.config/dotler/config.toml` (or a custom path).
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

#[cfg(test)]
mod tests;
