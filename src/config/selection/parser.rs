use crate::config::ConfigError;
use crate::config::path_security::validate_rule_pattern;

use super::glob::GlobPattern;
use super::{SelectionMode, SelectionRule};

fn validate_glob_syntax(pattern: &str, line_no: usize) -> Result<(), ConfigError> {
    let trimmed = pattern.trim_start_matches("./").trim_end_matches('/');
    let raw_ok = GlobPattern::new(pattern).is_ok();
    let trimmed_ok = trimmed.is_empty() || trimmed == pattern || GlobPattern::new(trimmed).is_ok();
    if !raw_ok || !trimmed_ok {
        return Err(invalid_attr(
            pattern,
            line_no,
            "Invalid glob pattern syntax (e.g. '***', embedded '**', or unclosed '['). Use valid '*', '**', '?', or '[...]' syntax.",
        ));
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ParsedEncKind {
    Content,
    Full,
}

fn invalid_attr(
    attribute: impl Into<String>,
    line_no: usize,
    hint: impl Into<String>,
) -> ConfigError {
    ConfigError::InvalidSelectionAttribute {
        attribute: attribute.into(),
        line_no,
        hint: hint.into(),
    }
}

fn assign_enc_kind(
    enc_kind: &mut Option<ParsedEncKind>,
    kind: ParsedEncKind,
    attrs: &[&str],
    line_no: usize,
) -> Result<(), ConfigError> {
    if enc_kind.is_some() {
        return Err(invalid_attr(
            attrs.join(" "),
            line_no,
            "Duplicate encryption attribute on the same rule. Use a single 'enc' ('enc=cont') or 'enc=full'.",
        ));
    }
    *enc_kind = Some(kind);
    Ok(())
}

fn parse_exclude_rule(
    trimmed: &str,
    stripped: &str,
    line_no: usize,
) -> Result<SelectionRule, ConfigError> {
    let tokens: Vec<&str> = stripped.split_whitespace().collect();
    match tokens.len() {
        0 => Err(invalid_attr(
            trimmed,
            line_no,
            "Pattern cannot be empty after prefix '!'.",
        )),
        1 => {
            let pattern = tokens[0].to_string();
            validate_rule_pattern(&pattern)?;
            validate_glob_syntax(&pattern, line_no)?;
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
            } else if tokens[1] == "encrpyt" || tokens[1].contains("encr") {
                "Supported selection attributes are 'enc' ('enc=cont'), 'enc=full', and 'tpl'. Check for typos."
            } else {
                "Expected single pattern after prefix '!' with no trailing attributes."
            };
            Err(invalid_attr(trailing, line_no, hint))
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
                assign_enc_kind(&mut enc_kind, ParsedEncKind::Content, attrs, line_no)?;
            }
            "enc=full" => {
                assign_enc_kind(&mut enc_kind, ParsedEncKind::Full, attrs, line_no)?;
            }
            "tpl" => {
                if has_tpl {
                    return Err(invalid_attr(
                        attrs.join(" "),
                        line_no,
                        "Duplicate 'tpl' attribute on the same rule.",
                    ));
                }
                has_tpl = true;
            }
            "encrypt" => {
                return Err(invalid_attr(
                    attr,
                    line_no,
                    "Use 'enc' ('enc=cont') or 'enc=full' instead of 'encrypt'. Supported selection attributes are 'enc', 'enc=cont', 'enc=full', and 'tpl'.",
                ));
            }
            "fenc" | "encn" | "encp" => {
                return Err(invalid_attr(
                    attr,
                    line_no,
                    format!(
                        "Use 'enc=full' instead of '{attr}' to encrypt both file path and content. Supported selection attributes are 'enc', 'enc=cont', 'enc=full', and 'tpl'."
                    ),
                ));
            }
            _ if attr.starts_with("enc=") => {
                return Err(invalid_attr(
                    attr,
                    line_no,
                    "Unsupported 'enc=' mode. Use 'enc' ('enc=cont') for content-only encryption or 'enc=full' to encrypt both file path and content, optionally combined with 'tpl'.",
                ));
            }
            "template" | "tmp" | "tmpl" => {
                return Err(invalid_attr(
                    attr,
                    line_no,
                    format!(
                        "Use 'tpl' instead of '{attr}'. Supported selection attributes are 'enc', 'enc=cont', 'enc=full', and 'tpl'."
                    ),
                ));
            }
            _ => {
                return Err(invalid_attr(
                    attr,
                    line_no,
                    "Supported selection attributes are 'enc' ('enc=cont'), 'enc=full', and 'tpl'. Check for typos.",
                ));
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
            validate_glob_syntax(&pattern, line_no)?;
            Ok(SelectionRule::new(
                pattern,
                SelectionMode::PlaintextInclude,
                line_no,
            ))
        }
        2 | 3 => {
            let pattern = tokens[0].to_string();
            validate_rule_pattern(&pattern)?;
            validate_glob_syntax(&pattern, line_no)?;
            let mode = parse_selection_attributes(&tokens[1..], line_no)?;
            Ok(SelectionRule::new(pattern, mode, line_no))
        }
        _ => Err(invalid_attr(
            tokens[1..].join(" "),
            line_no,
            "Expected format: '<pattern>', '<pattern> enc' ('enc=cont'), '<pattern> enc=full', '<pattern> tpl', '<pattern> enc tpl', '<pattern> enc=full tpl', or '!<pattern>'.",
        )),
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
