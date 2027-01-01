use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

mod hierarchy;
mod serde_toml;
mod vault_section;

pub use crate::config::cascade::{OsInfo, RECOGNIZED_OS_KEYS, resolve_group_target_path};
pub use crate::config::path_security::{
    WalkDir, WalkEntry, is_cwd_group_path, is_home_group_path, is_symlink, prune_empty_parent_dirs,
    validate_dir_no_symlinks, validate_os_dir_path, validate_os_dir_path_with_home,
    validate_os_target_path, validate_os_target_path_with_home, validate_path_security,
    validate_repo_target_disjointness, validate_rule_pattern,
};
pub use crate::config::selection::{
    SelectionMode, SelectionRule, evaluate_selection, find_literal_full_enc_rules,
    parse_selection_rules, rules_have_effective_encryption, rules_have_effective_full_encryption,
};
pub use crate::config::template::{render_home_template, unrender_home_template};
use hierarchy::validate_group_segment;
pub use hierarchy::{
    group_matches_filter, group_repo_dir, group_repo_rel_path, is_delegated_to_subgroup,
    is_sub_group_name, join_posix_rel, path_to_slash_string, split_group_root_and_subpath,
};
pub use vault_section::{
    format_vault_root_keys, insert_vault_root_keys, update_vault_manifest_section,
};

pub const ROOT_VAULT_KEYS: &[&str] = &["vault_id", "password_slot", "recovery_slot", "vault_hint"];

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct RepoConfig {
    pub vault: Option<VaultConfig>,
    pub groups: BTreeMap<String, GroupConfig>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VaultConfig {
    pub vault_id: String,
    pub password_slot: String,
    pub recovery_slot: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vault_hint: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GroupConfig {
    #[serde(default)]
    pub files: String,
    #[serde(flatten)]
    pub paths: BTreeMap<String, String>,
}

fn build_vault_from_lookup<'a>(
    get: impl Fn(&str) -> Option<&'a str>,
) -> Result<VaultConfig, ConfigError> {
    let required = |key: &str| {
        get(key)
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or(ConfigError::MissingVaultConfig)
            .map(str::to_string)
    };
    Ok(VaultConfig {
        vault_id: get("vault_id").map(str::trim).unwrap_or("").to_string(),
        password_slot: required("password_slot")?,
        recovery_slot: required("recovery_slot")?,
        vault_hint: get("vault_hint")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string),
    })
}

impl VaultConfig {
    /// Parses external vault metadata from a TOML manifest or JSON payload,
    /// ignoring any unrelated group tables or extra keys.
    pub fn parse_external_payload(raw: &str) -> Result<Self, ConfigError> {
        if let Ok(table) = toml::from_str::<toml::Table>(raw) {
            return build_vault_from_lookup(|k| table.get(k).and_then(|v| v.as_str()));
        }

        match serde_json::from_str::<serde_json::Value>(raw) {
            Ok(serde_json::Value::Object(map)) => {
                build_vault_from_lookup(|k| map.get(k).and_then(|v| v.as_str()))
            }
            _ => {
                let err = toml::from_str::<toml::Table>(raw).unwrap_err();
                Err(ConfigError::TomlSyntaxError(err.to_string()))
            }
        }
    }
}

impl RepoConfig {
    fn parse_raw(content: &str) -> Result<Self, ConfigError> {
        let table: toml::Table =
            toml::from_str(content).map_err(|e| ConfigError::TomlSyntaxError(e.to_string()))?;
        Self::from_toml_table(table)
    }

    fn load_with_validation(path: &Path, require_vault: bool) -> Result<Self, ConfigError> {
        if is_symlink(path) {
            return Err(ConfigError::HardBlockedPath {
                path: path.display().to_string(),
                reason: "symbolic links are prohibited inside a dotler repository".to_string(),
            });
        }
        let content = fs::read_to_string(path)?;
        let repo = Self::parse_raw(&content)?;
        repo.validate_inner(require_vault)?;
        Ok(repo)
    }

    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        let repo = Self::parse_raw(content)?;
        repo.validate()?;
        Ok(repo)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with_validation(path, true)
    }

    pub fn load_without_vault_check(path: &Path) -> Result<Self, ConfigError> {
        Self::load_with_validation(path, false)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_inner(true)
    }

    pub(crate) fn validate_inner_for_clone(&self) -> Result<(), ConfigError> {
        self.validate_inner(false)
    }

    fn validate_group(&self, group_name: &str, group: &GroupConfig) -> Result<bool, ConfigError> {
        for (idx, seg) in group_name.split('.').enumerate() {
            validate_group_segment(seg, group_name, idx == 0)?;
        }

        let (root_name, subpath_opt) = split_group_root_and_subpath(group_name);
        if subpath_opt.is_some() {
            if !group.paths.is_empty() {
                return Err(ConfigError::InvalidGroupHierarchy {
                    group: group_name.to_string(),
                    reason: format!(
                        "sub-group '[{group_name}]' cannot define target paths; define device and OS paths only on top-level group '[{root_name}]'"
                    ),
                });
            }
            let root_has_paths = self
                .groups
                .get(root_name)
                .is_some_and(|rg| !rg.paths.is_empty());
            if !root_has_paths {
                return Err(ConfigError::InvalidGroupHierarchy {
                    group: group_name.to_string(),
                    reason: format!(
                        "top-level group '[{root_name}]' must define at least one device or OS target path for sub-group '[{group_name}]'"
                    ),
                });
            }
        } else {
            for key in group.paths.keys() {
                if key.starts_with("os-") && !RECOGNIZED_OS_KEYS.contains(&key.as_str()) {
                    return Err(ConfigError::UnknownOsKey {
                        key: key.clone(),
                        hint: format!("Allowed OS keys are: {}", RECOGNIZED_OS_KEYS.join(", ")),
                    });
                }
            }
        }

        let effective_paths = self.effective_group_paths(group_name);
        for path in effective_paths.values() {
            validate_path_security(path)?;
        }

        let rules = parse_selection_rules(&group.files)?;
        for rule in &rules {
            // Cross-validate resolved target path against path security policy.
            for path in effective_paths.values() {
                let combined = format!("{}/{}", path.trim_end_matches('/'), rule.pattern);
                validate_path_security(&combined)?;
            }
        }

        Ok(rules_have_effective_encryption(&rules))
    }

    fn validate_inner(&self, require_vault: bool) -> Result<(), ConfigError> {
        let mut has_encrypted_rules = false;

        for (group_name, group) in &self.groups {
            if self.validate_group(group_name, group)? {
                has_encrypted_rules = true;
            }
        }

        if require_vault
            && has_encrypted_rules
            && self
                .vault
                .as_ref()
                .is_none_or(|v| v.vault_id.trim().is_empty())
        {
            return Err(ConfigError::MissingVaultConfig);
        }

        Ok(())
    }

    pub fn save_atomic(&self, path: &Path) -> Result<(), ConfigError> {
        self.validate()?;
        if path.is_file()
            && let Ok(existing_str) = fs::read_to_string(path)
            && let Ok(existing_cfg) = toml::from_str::<RepoConfig>(&existing_str)
            && existing_cfg.groups == self.groups
        {
            match (&existing_cfg.vault, &self.vault) {
                (Some(old_v), Some(new_v)) => {
                    let updated = update_vault_manifest_section(&existing_str, old_v, new_v);
                    return write_config_file(path, updated.as_bytes());
                }
                (None, Some(new_v)) => {
                    let manifest_str = insert_vault_root_keys(&existing_str, new_v);
                    return write_config_file(path, manifest_str.as_bytes());
                }
                _ => {}
            }
        }

        let body = toml::to_string_pretty(self)
            .map_err(|e| ConfigError::TomlSyntaxError(e.to_string()))?;
        let serialized = format!(
            "{}\n\n{}",
            crate::agent::briefing::DOTLER_TOML_AI_HINT.trim_end(),
            body
        );
        write_config_file(path, serialized.as_bytes())
    }
}

fn write_config_file(path: &Path, bytes: &[u8]) -> Result<(), ConfigError> {
    crate::config::lock::write_file_safe(path, bytes).map_err(|e| match e {
        crate::config::StateError::Io(io) => ConfigError::IoError(io),
        other => ConfigError::AtomicRenameFailed(other.to_string()),
    })
}

/// Creates a lazy [`crate::config::Resource`] for `<repo>/dotler.toml`.
pub fn get_repo_config(manifest_path: PathBuf) -> crate::config::Resource<RepoConfig, ConfigError> {
    let load_path = manifest_path.clone();
    let save_path = manifest_path;
    crate::config::Resource::new(
        move || RepoConfig::load(&load_path),
        move |cfg: &RepoConfig| cfg.save_atomic(&save_path),
    )
}

#[cfg(test)]
mod tests;
