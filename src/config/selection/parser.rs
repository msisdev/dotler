//! 2-column `<mode> <pattern>` parser and syntax validation for `dotler.toml` `files` rules.

use crate::config::ConfigError;
use crate::config::path_security::validate_rule_pattern;

use super::glob::GlobPattern;
use super::hints::{
    PREFIX_SYNTAX_GUIDE, invalid_attr, is_legacy_attr, parse_extra_tokens_error,
    parse_legacy_bang_error, parse_single_token_error, suggest_legacy_prefix,
};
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

pub(super) fn parse_mode_prefix(
    prefix: &str,
    line_no: usize,
) -> Result<SelectionMode, ConfigError> {
    if prefix == "-" {
        return Ok(SelectionMode::Exclude);
    }
    if prefix.starts_with('-') {
        return Err(invalid_attr(
            prefix,
            line_no,
            format!(
                "Exclusion prefix '-' does not accept options ('{prefix}'). Use '- <pattern>' with no modifiers."
            ),
        ));
    }

    let Some(opts) = prefix.strip_prefix('+') else {
        return Err(invalid_attr(
            prefix,
            line_no,
            format!("Invalid mode prefix '{prefix}'. {PREFIX_SYNTAX_GUIDE}"),
        ));
    };

    if let Some(bad) = opts.chars().find(|&c| c != 'e' && c != 't') {
        return Err(invalid_attr(
            prefix,
            line_no,
            format!(
                "Unsupported option character '{bad}' in mode prefix '{prefix}'. Valid modifiers after '+' are 'e', 'ee', and 't'. {PREFIX_SYNTAX_GUIDE}"
            ),
        ));
    }

    let e_count = opts.chars().filter(|&c| c == 'e').count();
    let t_count = opts.chars().filter(|&c| c == 't').count();

    if e_count >= 3 {
        return Err(invalid_attr(
            prefix,
            line_no,
            format!(
                "Too many 'e' modifiers in mode prefix '{prefix}' (maximum is 'ee' for full encryption). Use '+e' for content encryption or '+ee' for full encryption."
            ),
        ));
    }
    if t_count > 1 {
        return Err(invalid_attr(
            prefix,
            line_no,
            format!(
                "Duplicate 't' modifier in mode prefix '{prefix}'. Use at most one 't' modifier (e.g. '+t', '+et', '+eet')."
            ),
        ));
    }
    if e_count == 2 && !opts.contains("ee") {
        return Err(invalid_attr(
            prefix,
            line_no,
            format!(
                "Separated 'e' modifiers in mode prefix '{prefix}' are not allowed. Keep 'ee' adjacent: use '+eet' or '+tee'."
            ),
        ));
    }

    Ok(match (e_count, t_count) {
        (0, 0) => SelectionMode::PlaintextInclude,
        (0, 1) => SelectionMode::TemplateInclude,
        (1, 0) => SelectionMode::EncryptedInclude,
        (1, 1) => SelectionMode::EncryptedTemplateInclude,
        (2, 0) => SelectionMode::FullEncryptedInclude,
        (2, 1) => SelectionMode::FullEncryptedTemplateInclude,
        _ => unreachable!(),
    })
}

fn parse_rule_line(trimmed: &str, line_no: usize) -> Result<SelectionRule, ConfigError> {
    if trimmed.starts_with('!') {
        return Err(parse_legacy_bang_error(trimmed, line_no));
    }

    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    match tokens.as_slice() {
        [single] => Err(parse_single_token_error(single, line_no)),
        [first, second] => {
            if first.starts_with('+') || first.starts_with('-') {
                let mode = parse_mode_prefix(first, line_no)?;
                validate_rule_pattern(second)?;
                validate_glob_syntax(second, line_no)?;
                Ok(SelectionRule::new((*second).to_string(), mode, line_no))
            } else if is_legacy_attr(second) {
                let suggested = suggest_legacy_prefix(None, &[second]);
                Err(invalid_attr(
                    *second,
                    line_no,
                    format!(
                        "Legacy trailing attribute '{second}' is no longer supported. Use '{suggested} {first}' instead. {PREFIX_SYNTAX_GUIDE}"
                    ),
                ))
            } else {
                Err(invalid_attr(
                    *first,
                    line_no,
                    format!("Invalid mode prefix '{first}'. {PREFIX_SYNTAX_GUIDE}"),
                ))
            }
        }
        [_, _, ..] => Err(parse_extra_tokens_error(trimmed, &tokens, line_no)),
        [] => unreachable!(),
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

        rules.push(parse_rule_line(trimmed, line_no)?);
    }

    Ok(rules)
}
