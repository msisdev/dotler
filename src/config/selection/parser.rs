use crate::config::ConfigError;
use crate::config::path_security::validate_rule_pattern;

use super::glob::GlobPattern;
use super::{SelectionMode, SelectionRule};

const PREFIX_SYNTAX_GUIDE: &str = "Use '<mode> <pattern>' prefix syntax: '+' (plain), '+t' (template), '+e' (content-encrypted), '+ee' (full-encrypted), '+et'/'+te' or '+eet'/'+tee' (encrypted + template), or '-' (exclude).";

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

fn is_legacy_attr(tok: &str) -> bool {
    matches!(
        tok,
        "enc"
            | "enc=cont"
            | "enc=full"
            | "tpl"
            | "encrypt"
            | "fenc"
            | "encn"
            | "encp"
            | "template"
            | "tmp"
            | "tmpl"
    ) || tok.starts_with("enc=")
}

fn suggest_legacy_prefix(attrs: &[&str]) -> &'static str {
    let mut enc_level: u8 = 0;
    let mut has_tpl = false;
    for &attr in attrs {
        match attr {
            "enc=full" | "fenc" | "encn" | "encp" => enc_level = 2,
            "enc" | "enc=cont" | "encrypt" => enc_level = enc_level.max(1),
            "tpl" | "template" | "tmp" | "tmpl" => has_tpl = true,
            _ if attr.starts_with("enc=") => enc_level = enc_level.max(1),
            _ => {}
        }
    }
    match (enc_level, has_tpl) {
        (0, false) => "+",
        (0, true) => "+t",
        (1, false) => "+e",
        (1, true) => "+et",
        (2, false) => "+ee",
        _ => "+eet",
    }
}

fn parse_mode_prefix(prefix: &str, line_no: usize) -> Result<SelectionMode, ConfigError> {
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

fn parse_single_token_error(trimmed: &str, line_no: usize) -> ConfigError {
    if trimmed == "+" || trimmed == "-" {
        return invalid_attr(
            trimmed,
            line_no,
            format!(
                "Pattern cannot be empty after prefix '{trimmed}'. Expected '{trimmed} <pattern>'."
            ),
        );
    }
    if let Some(rest) = trimmed.strip_prefix('-') {
        if rest.chars().all(|c| c.is_ascii_alphabetic()) {
            return invalid_attr(
                trimmed,
                line_no,
                format!(
                    "Exclusion prefix '-' does not accept options ('{trimmed}') and requires a pattern. Use '- <pattern>'."
                ),
            );
        }
        return invalid_attr(
            trimmed,
            line_no,
            format!(
                "Expected whitespace between exclusion prefix '-' and pattern (e.g. '- {rest}'). {PREFIX_SYNTAX_GUIDE}"
            ),
        );
    }
    if let Some(rest) = trimmed.strip_prefix('+') {
        if parse_mode_prefix(trimmed, line_no).is_ok() {
            return invalid_attr(
                trimmed,
                line_no,
                format!(
                    "Pattern cannot be empty after mode prefix '{trimmed}'. Expected '{trimmed} <pattern>'."
                ),
            );
        }
        if rest.contains(['.', '/', '*', '?', '[']) {
            return invalid_attr(
                trimmed,
                line_no,
                format!(
                    "Expected whitespace between mode prefix and pattern (e.g. '+ {rest}'). {PREFIX_SYNTAX_GUIDE}"
                ),
            );
        }
        return parse_mode_prefix(trimmed, line_no).unwrap_err();
    }
    invalid_attr(
        trimmed,
        line_no,
        format!(
            "Missing mode prefix on rule '{trimmed}'. Use '+ {trimmed}' for plaintext include. {PREFIX_SYNTAX_GUIDE}"
        ),
    )
}

fn parse_rule_line(trimmed: &str, line_no: usize) -> Result<SelectionRule, ConfigError> {
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();

    if trimmed.starts_with('!') {
        let pat = trimmed
            .trim_start_matches('!')
            .split_whitespace()
            .next()
            .filter(|s| !s.is_empty())
            .unwrap_or("<pattern>");
        return Err(invalid_attr(
            trimmed,
            line_no,
            format!(
                "Legacy exclusion syntax '!' is no longer supported. Use '- {pat}' instead. {PREFIX_SYNTAX_GUIDE}"
            ),
        ));
    }

    match tokens.as_slice() {
        [single] => Err(parse_single_token_error(single, line_no)),
        [first, second] => {
            if first.starts_with('+') || first.starts_with('-') {
                let mode = parse_mode_prefix(first, line_no)?;
                validate_rule_pattern(second)?;
                validate_glob_syntax(second, line_no)?;
                Ok(SelectionRule::new((*second).to_string(), mode, line_no))
            } else if is_legacy_attr(second) {
                let suggested = suggest_legacy_prefix(&[second]);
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
        [first, second, rest @ ..] => {
            if first.starts_with('+') || first.starts_with('-') {
                parse_mode_prefix(first, line_no)?;
                let trailing = rest.join(" ");
                if *first == "-" {
                    return Err(invalid_attr(
                        trailing,
                        line_no,
                        format!(
                            "Exclusion rule '- <pattern>' does not accept trailing attributes. Use '- {second}'."
                        ),
                    ));
                }
                if rest.iter().any(|t| is_legacy_attr(t)) {
                    let suggested = suggest_legacy_prefix(rest);
                    return Err(invalid_attr(
                        trailing,
                        line_no,
                        format!(
                            "Legacy trailing attributes are no longer supported. Move options to the prefix: '{suggested} {second}'. {PREFIX_SYNTAX_GUIDE}"
                        ),
                    ));
                }
                return Err(invalid_attr(
                    trailing,
                    line_no,
                    format!(
                        "Expected 2-column format '<mode> <pattern>' with no extra tokens. {PREFIX_SYNTAX_GUIDE}"
                    ),
                ));
            }
            let all_trailing = &tokens[1..];
            if all_trailing.iter().any(|t| is_legacy_attr(t)) {
                let suggested = suggest_legacy_prefix(all_trailing);
                let trailing = all_trailing.join(" ");
                return Err(invalid_attr(
                    trailing,
                    line_no,
                    format!(
                        "Legacy trailing attributes are no longer supported. Use '{suggested} {first}' instead. {PREFIX_SYNTAX_GUIDE}"
                    ),
                ));
            }
            Err(invalid_attr(
                trimmed,
                line_no,
                format!("Expected 2-column format '<mode> <pattern>'. {PREFIX_SYNTAX_GUIDE}"),
            ))
        }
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
