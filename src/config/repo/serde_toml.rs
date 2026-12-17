use std::collections::BTreeMap;

use serde::ser::SerializeMap;
use serde::{Deserialize, Serialize};

use crate::config::ConfigError;

use super::hierarchy::validate_group_segment;
use super::{GroupConfig, ROOT_VAULT_KEYS, RepoConfig, VaultConfig};

impl RepoConfig {
    fn build_root_tables(&self) -> BTreeMap<String, toml::Table> {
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
        root_tables
    }

    pub(super) fn from_toml_table(mut table: toml::Table) -> Result<Self, ConfigError> {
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

impl Serialize for RepoConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let root_tables = self.build_root_tables();
        let vault_field_count = match &self.vault {
            Some(v) if v.vault_hint.is_some() => 4,
            Some(_) => 3,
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

impl<'de> Deserialize<'de> for RepoConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let table = toml::Table::deserialize(deserializer)?;
        RepoConfig::from_toml_table(table).map_err(serde::de::Error::custom)
    }
}
