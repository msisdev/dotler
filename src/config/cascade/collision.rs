use std::path::{Path, PathBuf};

use crate::config::ConfigError;
use crate::config::path_security::{normalize_lexical_path, resolve_with_existing_ancestors};
use crate::config::repo::{GroupConfig, RepoConfig, is_delegated_to_subgroup};
use crate::config::selection::{
    SelectionMode, SelectionRule, evaluate_selection, parse_selection_rules,
};

use super::OsInfo;

struct ActiveGroup<'a> {
    name: &'a str,
    base: String,
    rules: Vec<SelectionRule>,
    delegated_subpaths: Vec<String>,
    concrete_files: Vec<String>,
    wildcard_rules: Vec<SelectionRule>,
}

fn collision(path: impl Into<String>, group1: &str, group2: &str) -> ConfigError {
    ConfigError::CrossGroupFileCollision {
        path: path.into(),
        group1: group1.to_string(),
        group2: group2.to_string(),
    }
}

fn clean_rule_pattern(rule: &SelectionRule) -> &str {
    rule.pattern
        .trim_start_matches("./")
        .trim_start_matches('/')
}

fn is_included(rules: &[SelectionRule], path: &str) -> bool {
    matches!(evaluate_selection(rules, path), Some(m) if m != SelectionMode::Exclude)
}

fn is_effectively_included(group: &ActiveGroup<'_>, path: &str) -> bool {
    !is_delegated_to_subgroup(path, &group.delegated_subpaths) && is_included(&group.rules, path)
}

fn normalize_group_base(raw: &str) -> String {
    let trimmed = raw.trim_end_matches('/');
    if trimmed.is_empty() {
        return String::new();
    }
    if trimmed == "~" || trimmed.starts_with("~/") {
        return trimmed.to_string();
    }
    if trimmed == "." {
        return ".".to_string();
    }
    if let Some(mut rest) = trimmed.strip_prefix("./") {
        while let Some(next) = rest.strip_prefix("./") {
            rest = next;
        }
        let clean = rest.trim_start_matches('/');
        if clean.is_empty() || clean == "." {
            return ".".to_string();
        }
        return format!("./{clean}");
    }
    trimmed.to_string()
}

fn expand_normalized_root_base(raw: &str, home_root: &Path, cwd_root: &Path) -> String {
    let norm = normalize_group_base(raw);
    let expanded = if norm == "~" {
        home_root.to_path_buf()
    } else if let Some(rest) = norm.strip_prefix("~/") {
        home_root.join(rest)
    } else if norm == "." {
        cwd_root.to_path_buf()
    } else if let Some(rest) = norm.strip_prefix("./") {
        cwd_root.join(rest)
    } else {
        PathBuf::from(&norm)
    };
    let normalized = normalize_lexical_path(&expanded);
    let s = normalized.to_string_lossy().replace('\\', "/");
    if s.len() > 1 {
        s.trim_end_matches('/').to_string()
    } else {
        s
    }
}

fn join_base_and_pattern(base: &str, rel: &str) -> String {
    if base == "/" {
        format!("/{rel}")
    } else {
        format!("{base}/{rel}")
    }
}

fn rel_to_base(target_path: &str, base: &str) -> Option<String> {
    if target_path == base {
        Some(String::new())
    } else if base == "~" {
        target_path.strip_prefix("~/").map(str::to_string)
    } else if base == "." {
        target_path.strip_prefix("./").map(str::to_string)
    } else if base == "/" {
        target_path.strip_prefix('/').map(str::to_string)
    } else {
        target_path
            .strip_prefix(base)
            .and_then(|rest| rest.strip_prefix('/'))
            .map(str::to_string)
    }
}

fn check_wildcard_vs_concrete(
    wc_group: &ActiveGroup<'_>,
    concrete_group: &ActiveGroup<'_>,
    g1: &str,
    g2: &str,
) -> Result<(), ConfigError> {
    for file in &concrete_group.concrete_files {
        if let Some(rel) = rel_to_base(file, &wc_group.base)
            && !rel.is_empty()
            && is_effectively_included(wc_group, &rel)
        {
            return Err(collision(file.clone(), g1, g2));
        }
    }
    Ok(())
}

impl ActiveGroup<'_> {
    fn effective_wildcard_targets(&self) -> Vec<String> {
        self.wildcard_rules
            .iter()
            .map(clean_rule_pattern)
            .filter(|p| is_effectively_included(self, p))
            .map(|p| join_base_and_pattern(&self.base, p))
            .collect()
    }
}

fn check_wildcard_target_overlap(
    src: &ActiveGroup<'_>,
    dst: &ActiveGroup<'_>,
    g1: &str,
    g2: &str,
) -> Result<(), ConfigError> {
    for target in src.effective_wildcard_targets() {
        if let Some(rel) = rel_to_base(&target, &dst.base)
            && !rel.is_empty()
            && is_effectively_included(dst, &rel)
        {
            return Err(collision(target, g1, g2));
        }
    }
    Ok(())
}

fn build_active_group<'a>(
    group_name: &'a str,
    group: &GroupConfig,
    normalized_base: String,
    delegated_subpaths: Vec<String>,
) -> Result<Option<ActiveGroup<'a>>, ConfigError> {
    let rules = parse_selection_rules(&group.files)?;
    if rules.is_empty() {
        return Ok(None);
    }
    let mut concrete_files = Vec::new();
    let mut wildcard_rules = Vec::new();

    for rule in &rules {
        let raw_pattern = clean_rule_pattern(rule);
        let is_dir_slash = raw_pattern.ends_with('/');
        let clean_pattern = raw_pattern.trim_end_matches('/');
        if clean_pattern.is_empty() {
            continue;
        }
        if clean_pattern.contains('*') || clean_pattern.contains('?') || clean_pattern.contains('[')
        {
            if rule.mode != SelectionMode::Exclude {
                wildcard_rules.push(rule.clone());
            }
        } else if is_dir_slash {
            let probe = format!("{clean_pattern}/*");
            if rule.mode != SelectionMode::Exclude
                && !is_delegated_to_subgroup(&probe, &delegated_subpaths)
                && is_included(&rules, &probe)
            {
                wildcard_rules.push(SelectionRule::new(probe, rule.mode, rule.line_no));
            }
        } else if !is_delegated_to_subgroup(clean_pattern, &delegated_subpaths)
            && is_included(&rules, clean_pattern)
        {
            let target_file = join_base_and_pattern(&normalized_base, clean_pattern);
            if !concrete_files.contains(&target_file) {
                concrete_files.push(target_file);
            }
        }
    }

    Ok(Some(ActiveGroup {
        name: group_name,
        base: normalized_base,
        rules,
        delegated_subpaths,
        concrete_files,
        wildcard_rules,
    }))
}

fn check_wildcard_pair_collisions(
    g1: &ActiveGroup<'_>,
    g2: &ActiveGroup<'_>,
) -> Result<(), ConfigError> {
    let g2_targets = g2.effective_wildcard_targets();
    for target1 in g1.effective_wildcard_targets() {
        if g2_targets.contains(&target1) {
            return Err(collision(target1, g1.name, g2.name));
        }
    }
    Ok(())
}

fn check_group_pair_collisions(
    g1: &ActiveGroup<'_>,
    g2: &ActiveGroup<'_>,
) -> Result<(), ConfigError> {
    for file1 in &g1.concrete_files {
        if g2.concrete_files.contains(file1) {
            return Err(collision(file1.clone(), g1.name, g2.name));
        }
    }
    check_wildcard_vs_concrete(g1, g2, g1.name, g2.name)?;
    check_wildcard_vs_concrete(g2, g1, g1.name, g2.name)?;
    check_wildcard_target_overlap(g1, g2, g1.name, g2.name)?;
    check_wildcard_target_overlap(g2, g1, g1.name, g2.name)?;
    check_wildcard_pair_collisions(g1, g2)
}

impl RepoConfig {
    pub fn detect_cross_group_collisions(
        &self,
        devices: &[String],
        os_info: &OsInfo,
    ) -> Result<(), ConfigError> {
        self.detect_cross_group_collisions_with_mapper(devices, os_info, normalize_group_base)
    }

    /// Detects cross-group target file collisions after expanding `~` against `home_dir`
    /// and `.` against `cwd`.
    pub fn detect_cross_group_collisions_with_roots(
        &self,
        devices: &[String],
        os_info: &OsInfo,
        home_dir: &Path,
        cwd: &Path,
    ) -> Result<(), ConfigError> {
        let home_root = resolve_with_existing_ancestors(home_dir);
        let cwd_root = resolve_with_existing_ancestors(cwd);
        self.detect_cross_group_collisions_with_mapper(devices, os_info, |raw| {
            expand_normalized_root_base(raw, &home_root, &cwd_root)
        })
    }

    fn detect_cross_group_collisions_with_mapper(
        &self,
        devices: &[String],
        os_info: &OsInfo,
        mut map_base: impl FnMut(&str) -> String,
    ) -> Result<(), ConfigError> {
        let mut active_groups = Vec::new();

        for (group_name, group) in &self.groups {
            if self.is_anchor_only_group(group_name) {
                continue;
            }
            let Some(target_base) = self.resolve_target_path(group_name, devices, os_info) else {
                continue;
            };
            if let Some(active) = build_active_group(
                group_name.as_str(),
                group,
                map_base(&target_base),
                self.descendant_subpaths(group_name),
            )? {
                active_groups.push(active);
            }
        }

        for i in 0..active_groups.len() {
            for j in (i + 1)..active_groups.len() {
                check_group_pair_collisions(&active_groups[i], &active_groups[j])?;
            }
        }

        Ok(())
    }
}
