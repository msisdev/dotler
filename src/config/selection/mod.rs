use std::path::Path;

use crate::config::ConfigError;
use crate::config::path_security::validate_rule_pattern;

mod glob;

use glob::GlobPattern;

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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedEncKind {
    Content,
    Full,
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

fn parse_exclude_rule(
    trimmed: &str,
    stripped: &str,
    line_no: usize,
) -> Result<SelectionRule, ConfigError> {
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    match tokens.len() {
        0 => Err(ConfigError::InvalidSelectionAttribute {
            attribute: trimmed.to_string(),
            line_no,
            hint: "Pattern cannot be empty after prefix '!'.".to_string(),
        }),
        1 => {
            let pattern = tokens[0].to_string();
            validate_rule_pattern(&pattern)?;
            Ok(SelectionRule::new(pattern, SelectionMode::Exclude, line_no))
        }
        _ => {
            let trailing = tokens[1..].join(" ");
            let hint = if matches!(
                tokens[1],
                "enc"
                    | "enc=cont"
                    | "enc=full"
                    | "tmpl"
                    | "encrypt"
                    | "fenc"
                    | "encn"
                    | "template"
                    | "tmp"
                    | "tpl"
            ) || tokens[1].starts_with("enc=")
            {
                "Exclusion prefix '!' already specifies selection mode; trailing attribute is redundant."
                    .to_string()
            } else if tokens[1] == "encrpyt" || tokens[1].contains("encr") {
                "Supported selection attributes are 'enc' ('enc=cont'), 'enc=full', and 'tpl'. Check for typos."
                    .to_string()
            } else {
                "Expected single pattern after prefix '!' with no trailing attributes.".to_string()
            };
            Err(ConfigError::InvalidSelectionAttribute {
                attribute: trailing,
                line_no,
                hint,
            })
        }
    }
}

fn parse_selection_attributes(
    attrs: &[&str],
    line_no: usize,
) -> Result<SelectionMode, ConfigError> {
    let mut enc_kind: Option<ParsedEncKind> = None;
    let mut has_tpl = false;

    for &attr in attrs {
        match attr {
            "enc" | "enc=cont" => {
                if enc_kind.is_some() {
                    return Err(ConfigError::InvalidSelectionAttribute {
                        attribute: attrs.join(" "),
                        line_no,
                        hint: "Duplicate encryption attribute on the same rule. Use a single 'enc' ('enc=cont') or 'enc=full'."
                            .to_string(),
                    });
                }
                enc_kind = Some(ParsedEncKind::Content);
            }
            "enc=full" => {
                if enc_kind.is_some() {
                    return Err(ConfigError::InvalidSelectionAttribute {
                        attribute: attrs.join(" "),
                        line_no,
                        hint: "Duplicate encryption attribute on the same rule. Use a single 'enc' ('enc=cont') or 'enc=full'."
                            .to_string(),
                    });
                }
                enc_kind = Some(ParsedEncKind::Full);
            }
            "tpl" => {
                if has_tpl {
                    return Err(ConfigError::InvalidSelectionAttribute {
                        attribute: attrs.join(" "),
                        line_no,
                        hint: "Duplicate 'tpl' attribute on the same rule.".to_string(),
                    });
                }
                has_tpl = true;
            }
            "encrypt" => {
                return Err(ConfigError::InvalidSelectionAttribute {
                    attribute: attr.to_string(),
                    line_no,
                    hint: "Use 'enc' ('enc=cont') or 'enc=full' instead of 'encrypt'. Supported selection attributes are 'enc', 'enc=cont', 'enc=full', and 'tpl'."
                        .to_string(),
                });
            }
            "fenc" | "encn" | "encp" => {
                return Err(ConfigError::InvalidSelectionAttribute {
                    attribute: attr.to_string(),
                    line_no,
                    hint: format!(
                        "Use 'enc=full' instead of '{attr}' to encrypt both file path and content. Supported selection attributes are 'enc', 'enc=cont', 'enc=full', and 'tpl'."
                    ),
                });
            }
            _ if attr.starts_with("enc=") => {
                return Err(ConfigError::InvalidSelectionAttribute {
                    attribute: attr.to_string(),
                    line_no,
                    hint: "Unsupported 'enc=' mode. Use 'enc' ('enc=cont') for content-only encryption or 'enc=full' to encrypt both file path and content, optionally combined with 'tpl'."
                        .to_string(),
                });
            }
            "template" | "tmp" | "tmpl" => {
                return Err(ConfigError::InvalidSelectionAttribute {
                    attribute: attr.to_string(),
                    line_no,
                    hint: format!(
                        "Use 'tpl' instead of '{attr}'. Supported selection attributes are 'enc', 'enc=cont', 'enc=full', and 'tpl'."
                    ),
                });
            }
            _ => {
                return Err(ConfigError::InvalidSelectionAttribute {
                    attribute: attr.to_string(),
                    line_no,
                    hint: "Supported selection attributes are 'enc' ('enc=cont'), 'enc=full', and 'tpl'. Check for typos."
                        .to_string(),
                });
            }
        }
    }

    Ok(match (enc_kind, has_tpl) {
        (Some(ParsedEncKind::Content), false) => SelectionMode::EncryptedInclude,
        (Some(ParsedEncKind::Full), false) => SelectionMode::FullEncryptedInclude,
        (None, true) => SelectionMode::TemplateInclude,
        (Some(ParsedEncKind::Content), true) => SelectionMode::EncryptedTemplateInclude,
        (Some(ParsedEncKind::Full), true) => SelectionMode::FullEncryptedTemplateInclude,
        (None, false) => SelectionMode::PlaintextInclude,
    })
}

fn parse_include_rule(trimmed: &str, line_no: usize) -> Result<SelectionRule, ConfigError> {
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    match tokens.len() {
        1 => {
            let pattern = tokens[0].to_string();
            validate_rule_pattern(&pattern)?;
            Ok(SelectionRule::new(
                pattern,
                SelectionMode::PlaintextInclude,
                line_no,
            ))
        }
        2 | 3 => {
            let pattern = tokens[0].to_string();
            validate_rule_pattern(&pattern)?;
            let mode = parse_selection_attributes(&tokens[1..], line_no)?;
            Ok(SelectionRule::new(pattern, mode, line_no))
        }
        _ => Err(ConfigError::InvalidSelectionAttribute {
            attribute: tokens[1..].join(" "),
            line_no,
            hint: "Expected format: '<pattern>', '<pattern> enc' ('enc=cont'), '<pattern> enc=full', '<pattern> tpl', '<pattern> enc tpl', '<pattern> enc=full tpl', or '!<pattern>'."
                .to_string(),
        }),
    }
}

pub fn parse_selection_rules(files_content: &str) -> Result<Vec<SelectionRule>, ConfigError> {
    let mut rules = Vec::new();

    for (idx, line) in files_content.lines().enumerate() {
        let line_no = idx + 1;
        let trimmed = line.trim();

        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        let rule = if let Some(stripped) = trimmed.strip_prefix('!') {
            parse_exclude_rule(trimmed, stripped, line_no)?
        } else {
            parse_include_rule(trimmed, line_no)?
        };
        rules.push(rule);
    }

    Ok(rules)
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

/// Returns `(line_no, normalized_pattern)` for non-wildcard literal single-file rules using `enc=full`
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
