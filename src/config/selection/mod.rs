use std::path::Path;

#[cfg(test)]
use crate::config::ConfigError;

mod glob;
mod hints;
mod parser;

use glob::GlobPattern;
pub use parser::parse_selection_rules;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionMode {
    PlaintextInclude,
    EncryptedInclude,
    FullEncryptedInclude,
    TemplateInclude,
    EncryptedTemplateInclude,
    FullEncryptedTemplateInclude,
    Exclude,
}

impl SelectionMode {
    pub fn is_encrypted(self) -> bool {
        matches!(
            self,
            Self::EncryptedInclude
                | Self::FullEncryptedInclude
                | Self::EncryptedTemplateInclude
                | Self::FullEncryptedTemplateInclude
        )
    }

    pub fn is_full_encrypted(self) -> bool {
        matches!(
            self,
            Self::FullEncryptedInclude | Self::FullEncryptedTemplateInclude
        )
    }

    pub fn is_content_encrypted(self) -> bool {
        matches!(
            self,
            Self::EncryptedInclude | Self::EncryptedTemplateInclude
        )
    }

    pub fn is_template(self) -> bool {
        matches!(
            self,
            Self::TemplateInclude
                | Self::EncryptedTemplateInclude
                | Self::FullEncryptedTemplateInclude
        )
    }

    pub fn is_included(self) -> bool {
        !matches!(self, Self::Exclude)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionRule {
    pub pattern: String,
    pub mode: SelectionMode,
    pub line_no: usize,
    compiled_glob: Option<GlobPattern>,
    compiled_trimmed_glob: Option<GlobPattern>,
}

impl SelectionRule {
    pub fn new(pattern: String, mode: SelectionMode, line_no: usize) -> Self {
        let trimmed = pattern.trim_start_matches("./").trim_end_matches('/');
        let compiled_glob = GlobPattern::new(&pattern).ok();
        let compiled_trimmed_glob = if trimmed.is_empty() {
            None
        } else if trimmed == pattern {
            compiled_glob.clone()
        } else {
            GlobPattern::new(trimmed).ok()
        };
        Self {
            pattern,
            mode,
            line_no,
            compiled_glob,
            compiled_trimmed_glob,
        }
    }

    pub(crate) fn matches(&self, path: &str) -> bool {
        let normalized_path: std::borrow::Cow<'_, str> = if path.contains('\\') {
            std::borrow::Cow::Owned(path.replace('\\', "/"))
        } else {
            std::borrow::Cow::Borrowed(path)
        };
        let path = normalized_path.as_ref();

        if self.pattern == path || self.pattern == "*" {
            return true;
        }

        let trimmed_pattern = self.pattern.trim_start_matches("./").trim_end_matches('/');
        let trimmed_path = path.trim_start_matches("./").trim_end_matches('/');

        if !trimmed_pattern.is_empty() {
            if trimmed_pattern == trimmed_path {
                return true;
            }
            if let Some(rest) = trimmed_path.strip_prefix(trimmed_pattern)
                && rest.starts_with('/')
            {
                return true;
            }
        }

        if let Some(ref glob_pattern) = self.compiled_glob
            && glob_pattern.matches(path)
        {
            return true;
        }

        if let Some(ref glob_pattern) = self.compiled_trimmed_glob {
            if glob_pattern.matches(trimmed_path) {
                return true;
            }
            for (idx, ch) in trimmed_path.char_indices() {
                if ch == '/' && glob_pattern.matches(&trimmed_path[..idx]) {
                    return true;
                }
            }
        }

        false
    }
}

pub fn evaluate_selection(rules: &[SelectionRule], relative_path: &str) -> Option<SelectionMode> {
    let mut last_mode = None;

    for rule in rules {
        if rule.matches(relative_path) {
            last_mode = Some(rule.mode);
        }
    }

    last_mode
}

fn rule_probe_path(rules: &[SelectionRule], rule: &SelectionRule) -> String {
    let trimmed = rule.pattern.trim_start_matches("./").trim_end_matches('/');
    let dir_prefix = format!("{trimmed}/");
    let is_dir_pattern = rule.pattern.ends_with('/')
        || (!trimmed.is_empty()
            && rules
                .iter()
                .any(|r| r.pattern.trim_start_matches("./").starts_with(&dir_prefix)));
    if is_dir_pattern {
        format!("{trimmed}/__probe__")
    } else {
        rule.pattern.clone()
    }
}

pub fn rules_have_effective_encryption(rules: &[SelectionRule]) -> bool {
    rules.iter().any(|rule| {
        if !rule.mode.is_encrypted() {
            return false;
        }
        let probe = rule_probe_path(rules, rule);
        evaluate_selection(rules, &probe).is_some_and(|m| m.is_encrypted())
    })
}

pub fn rules_have_effective_full_encryption(rules: &[SelectionRule]) -> bool {
    rules.iter().any(|rule| {
        if !rule.mode.is_full_encrypted() {
            return false;
        }
        let probe = rule_probe_path(rules, rule);
        evaluate_selection(rules, &probe).is_some_and(|m| m.is_full_encrypted())
    })
}

/// Returns `(line_no, normalized_pattern)` for non-wildcard literal single-file rules using `+ee`
/// whose filenames remain visible in `dotler.toml` itself.
pub fn find_literal_full_enc_rules(
    rules: &[SelectionRule],
    target_base: Option<&Path>,
    group_repo_dir: Option<&Path>,
) -> Vec<(usize, String)> {
    let mut out = Vec::new();
    for rule in rules {
        if !rule.mode.is_full_encrypted() || rule.pattern.ends_with('/') {
            continue;
        }
        let trimmed = rule.pattern.trim_start_matches("./").trim_end_matches('/');
        if trimmed.is_empty()
            || trimmed.contains('*')
            || trimmed.contains('?')
            || trimmed.contains('[')
        {
            continue;
        }
        let dir_prefix = format!("{trimmed}/");
        let is_dir = rules
            .iter()
            .any(|r| r.pattern.trim_start_matches("./").starts_with(&dir_prefix))
            || target_base.is_some_and(|b| b.join(trimmed).is_dir())
            || group_repo_dir.is_some_and(|d| d.join(trimmed).is_dir());
        if is_dir {
            continue;
        }
        if evaluate_selection(rules, trimmed).is_some_and(|m| m.is_full_encrypted()) {
            out.push((rule.line_no, trimmed.to_string()));
        }
    }
    out
}

#[cfg(test)]
mod tests;
