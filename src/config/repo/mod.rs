use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

mod hierarchy;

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
    is_sub_group_name, split_group_root_and_subpath,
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

impl Serialize for RepoConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeMap;

        let mut root_tables: BTreeMap<String, toml::Table> = BTreeMap::new();
        for (group_name, group_cfg) in &self.groups {
            let mut segments = group_name.split('.');
            let Some(root_seg) = segments.next() else {
                continue;
            };
            let rest: Vec<&str> = segments.collect();
            let root_tbl = root_tables.entry(root_seg.to_string()).or_default();

            if rest.is_empty() {
                for (k, v) in &group_cfg.paths {
                    root_tbl.insert(k.clone(), toml::Value::String(v.clone()));
                }
                if !group_cfg.files.is_empty() || !self.has_subgroups(root_seg) {
                    root_tbl.insert(
                        "files".to_string(),
                        toml::Value::String(group_cfg.files.clone()),
                    );
                }
            } else {
                let mut curr = root_tbl;
                for seg in rest {
                    let entry = curr
                        .entry(seg.to_string())
                        .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                    curr = match entry {
                        toml::Value::Table(t) => t,
                        _ => {
                            unreachable!("validated group segments never collide with scalar keys")
                        }
                    };
                }
                curr.insert(
                    "files".to_string(),
                    toml::Value::String(group_cfg.files.clone()),
                );
            }
        }

        let vault_field_count = match &self.vault {
            Some(v) => {
                if v.vault_hint.is_some() {
                    4
                } else {
                    3
                }
            }
            None => 0,
        };
        let mut map = serializer.serialize_map(Some(vault_field_count + root_tables.len()))?;
        if let Some(ref v) = self.vault {
            map.serialize_entry("vault_id", &v.vault_id)?;
            map.serialize_entry("password_slot", &v.password_slot)?;
            map.serialize_entry("recovery_slot", &v.recovery_slot)?;
            if let Some(ref h) = v.vault_hint {
                map.serialize_entry("vault_hint", h)?;
            }
        }
        for (root_name, tbl) in &root_tables {
            map.serialize_entry(root_name, tbl)?;
        }
        map.end()
    }
}

fn collect_group_tables_recursive(
    root_name: &str,
    current_name: &str,
    table: toml::Table,
    is_root: bool,
    groups: &mut BTreeMap<String, GroupConfig>,
) -> Result<(), ConfigError> {
    let mut files_opt: Option<String> = None;
    let mut paths: BTreeMap<String, String> = BTreeMap::new();
    let mut sub_tables: Vec<(String, toml::Table)> = Vec::new();

    for (k, v) in table {
        match v {
            toml::Value::Table(sub_tbl) => {
                sub_tables.push((k, sub_tbl));
            }
            toml::Value::String(s) => {
                if k == "files" {
                    files_opt = Some(s);
                } else if is_root {
                    paths.insert(k, s);
                } else {
                    return Err(ConfigError::InvalidGroupHierarchy {
                        group: current_name.to_string(),
                        reason: format!(
                            "target path key '{k}' cannot be defined on a sub-group; define device and OS paths only on top-level group '[{root_name}]'"
                        ),
                    });
                }
            }
            other => {
                return Err(ConfigError::TomlSyntaxError(format!(
                    "invalid type '{}' for key '{k}' in '[{current_name}]', expected a string or sub-group table",
                    other.type_str()
                )));
            }
        }
    }

    if is_root {
        groups.insert(
            current_name.to_string(),
            GroupConfig {
                files: files_opt.unwrap_or_default(),
                paths,
            },
        );
    } else if let Some(files) = files_opt {
        groups.insert(
            current_name.to_string(),
            GroupConfig {
                files,
                paths: BTreeMap::new(),
            },
        );
    } else if sub_tables.is_empty() {
        return Err(ConfigError::InvalidGroupHierarchy {
            group: current_name.to_string(),
            reason: format!("sub-group '[{current_name}]' must define a 'files' selection block"),
        });
    }

    for (child_seg, child_tbl) in sub_tables {
        let child_full = format!("{current_name}.{child_seg}");
        validate_group_segment(&child_seg, &child_full, false)?;
        collect_group_tables_recursive(root_name, &child_full, child_tbl, false, groups)?;
    }

    Ok(())
}

impl RepoConfig {
    fn from_toml_table(mut table: toml::Table) -> Result<Self, ConfigError> {
        let has_any_vault_key = ROOT_VAULT_KEYS.iter().any(|k| {
            table
                .get(*k)
                .is_some_and(|v| !matches!(v, toml::Value::Table(_)))
        });

        let vault = if has_any_vault_key {
            let mut vault_table = toml::Table::new();
            for &k in ROOT_VAULT_KEYS {
                if let Some(v) = table.remove(k) {
                    vault_table.insert(k.to_string(), v);
                }
            }
            let cfg = VaultConfig::deserialize(toml::Value::Table(vault_table))
                .map_err(|e| ConfigError::TomlSyntaxError(e.to_string()))?;
            Some(cfg)
        } else {
            None
        };

        let mut groups = BTreeMap::new();
        for (key, value) in table {
            if ROOT_VAULT_KEYS.contains(&key.as_str()) {
                return Err(ConfigError::InvalidDeviceName {
                    device: key.clone(),
                    reason: format!(
                        "'{key}' is a reserved root vault key and cannot be used as a group section"
                    ),
                });
            }
            match value {
                toml::Value::Table(group_table) => {
                    validate_group_segment(&key, &key, true)?;
                    collect_group_tables_recursive(&key, &key, group_table, true, &mut groups)?;
                }
                _ => {
                    return Err(ConfigError::UnknownField {
                        field: format!(
                            "unknown field `{key}`, expected `vault_id`, `password_slot`, `recovery_slot`, `vault_hint`, or a `[<group>]` section"
                        ),
                        hint: "Check dotler.toml for unexpected root keys or group fields."
                            .to_string(),
                    });
                }
            }
        }

        Ok(RepoConfig { vault, groups })
    }
}

impl<'de> Deserialize<'de> for RepoConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let table = toml::Table::deserialize(deserializer)?;
        RepoConfig::from_toml_table(table).map_err(serde::de::Error::custom)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct GroupConfig {
    #[serde(default)]
    pub files: String,
    #[serde(flatten)]
    pub paths: BTreeMap<String, String>,
}

impl RepoConfig {
    pub fn parse(content: &str) -> Result<Self, ConfigError> {
        let table: toml::Table =
            toml::from_str(content).map_err(|e| ConfigError::TomlSyntaxError(e.to_string()))?;
        let repo = Self::from_toml_table(table)?;
        repo.validate()?;
        Ok(repo)
    }

    pub fn load(path: &Path) -> Result<Self, ConfigError> {
        if is_symlink(path) {
            return Err(ConfigError::HardBlockedPath {
                path: path.display().to_string(),
                reason: "symbolic links are prohibited inside a dotler repository".to_string(),
            });
        }
        let content = fs::read_to_string(path)?;
        Self::parse(&content)
    }

    pub fn load_without_vault_check(path: &Path) -> Result<Self, ConfigError> {
        if is_symlink(path) {
            return Err(ConfigError::HardBlockedPath {
                path: path.display().to_string(),
                reason: "symbolic links are prohibited inside a dotler repository".to_string(),
            });
        }
        let content = fs::read_to_string(path)?;
        let table: toml::Table =
            toml::from_str(&content).map_err(|e| ConfigError::TomlSyntaxError(e.to_string()))?;
        let repo = Self::from_toml_table(table)?;
        repo.validate_inner(false)?;
        Ok(repo)
    }

    pub fn validate(&self) -> Result<(), ConfigError> {
        self.validate_inner(true)
    }

    pub(crate) fn validate_inner_for_clone(&self) -> Result<(), ConfigError> {
        self.validate_inner(false)
    }

    fn validate_inner(&self, require_vault: bool) -> Result<(), ConfigError> {
        let mut has_encrypted_rules = false;

        for (group_name, group) in &self.groups {
            for (idx, seg) in group_name.split('.').enumerate() {
                validate_group_segment(seg, group_name, idx == 0)?;
            }

            let (root_name, subpath_opt) = split_group_root_and_subpath(group_name);
            if subpath_opt.is_some() {
                if !group.paths.is_empty() {
                    return Err(ConfigError::InvalidGroupHierarchy {
                        group: group_name.clone(),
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
                        group: group_name.clone(),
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
            if rules_have_effective_encryption(&rules) {
                has_encrypted_rules = true;
            }
            for rule in &rules {
                // Cross-validate resolved target path against path security policy
                for path in effective_paths.values() {
                    let combined = format!("{}/{}", path.trim_end_matches('/'), rule.pattern);
                    validate_path_security(&combined)?;
                }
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

pub fn format_vault_root_keys(vault: &VaultConfig) -> String {
    let mut out = format!(
        "vault_id = \"{}\"\npassword_slot = \"{}\"\nrecovery_slot = \"{}\"\n",
        vault.vault_id, vault.password_slot, vault.recovery_slot
    );
    if let Some(ref h) = vault.vault_hint {
        let escaped = toml::Value::String(h.clone()).to_string();
        out.push_str(&format!("vault_hint = {escaped}\n"));
    }
    out
}

pub fn insert_vault_root_keys(existing_str: &str, new_v: &VaultConfig) -> String {
    let vault_block = format_vault_root_keys(new_v);
    let mut header_end_byte = 0;
    let mut saw_comment = false;

    for line in existing_str.split_inclusive('\n') {
        let trimmed = line.trim();
        if !saw_comment && trimmed.is_empty() {
            header_end_byte += line.len();
            continue;
        }
        if trimmed.starts_with('#') {
            saw_comment = true;
            header_end_byte += line.len();
        } else {
            break;
        }
    }

    let header = existing_str[..header_end_byte].trim_end();
    let rest = existing_str[header_end_byte..].trim_start_matches(['\r', '\n']);

    match (!header.is_empty(), !rest.is_empty()) {
        (true, true) => format!("{header}\n\n{vault_block}\n{rest}"),
        (true, false) => format!("{header}\n\n{vault_block}"),
        (false, true) => format!("{vault_block}\n{rest}"),
        (false, false) => vault_block,
    }
}

pub fn update_vault_manifest_section(
    manifest_str: &str,
    old_cfg: &VaultConfig,
    new_cfg: &VaultConfig,
) -> String {
    let mut updated = manifest_str.replace(
        &format!("vault_id = \"{}\"", old_cfg.vault_id),
        &format!("vault_id = \"{}\"", new_cfg.vault_id),
    );
    updated = updated.replace(
        &format!("password_slot = \"{}\"", old_cfg.password_slot),
        &format!("password_slot = \"{}\"", new_cfg.password_slot),
    );
    updated = updated.replace(
        &format!("recovery_slot = \"{}\"", old_cfg.recovery_slot),
        &format!("recovery_slot = \"{}\"", new_cfg.recovery_slot),
    );
    if new_cfg.vault_hint != old_cfg.vault_hint {
        match (&old_cfg.vault_hint, &new_cfg.vault_hint) {
            (Some(old_h), Some(new_h)) => {
                let old_val = toml::Value::String(old_h.clone()).to_string();
                let new_val = toml::Value::String(new_h.clone()).to_string();
                updated = updated.replace(
                    &format!("vault_hint = {old_val}"),
                    &format!("vault_hint = {new_val}"),
                );
            }
            (None, Some(new_h)) => {
                let new_val = toml::Value::String(new_h.clone()).to_string();
                let target = format!("recovery_slot = \"{}\"", new_cfg.recovery_slot);
                updated = updated.replace(&target, &format!("{target}\nvault_hint = {new_val}"));
            }
            (Some(old_h), None) => {
                let old_val = toml::Value::String(old_h.clone()).to_string();
                updated = updated.replace(&format!("vault_hint = {old_val}\n"), "");
                updated = updated.replace(&format!("vault_hint = {old_val}"), "");
            }
            (None, None) => {}
        }
    }
    updated
}

/// Creates a lazy [`Resource`] for `<repo>/dotler.toml`.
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
