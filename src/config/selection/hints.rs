//! Diagnostic helpers and legacy-syntax migration hints for `files` selection rules.

use crate::config::ConfigError;

use super::SelectionMode;
use super::parser::parse_mode_prefix;

pub(super) const PREFIX_SYNTAX_GUIDE: &str = "Use '<mode> <pattern>' prefix syntax: '+' (plain), '+t' (template), '+e' (content-encrypted), '+ee' (full-encrypted), '+et'/'+te' or '+eet'/'+tee' (encrypted + template), or '-' (exclude).";

pub(super) fn invalid_attr(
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

pub(super) fn is_legacy_attr(tok: &str) -> bool {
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

pub(super) fn suggest_legacy_prefix(
    base_mode: Option<SelectionMode>,
    attrs: &[&str],
) -> &'static str {
    let mut enc_level: u8 = match base_mode {
        Some(m) if m.is_full_encrypted() => 2,
        Some(m) if m.is_content_encrypted() => 1,
        _ => 0,
    };
    let mut has_tpl = base_mode.is_some_and(SelectionMode::is_template);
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

pub(super) fn parse_legacy_bang_error(trimmed: &str, line_no: usize) -> ConfigError {
    let pat = trimmed
        .trim_start_matches('!')
        .split_whitespace()
        .next()
        .filter(|s| !s.is_empty())
        .unwrap_or("<pattern>");
    invalid_attr(
        trimmed,
        line_no,
        format!(
            "Legacy exclusion syntax '!' is no longer supported. Use '- {pat}' instead. {PREFIX_SYNTAX_GUIDE}"
        ),
    )
}

pub(super) fn parse_single_token_error(trimmed: &str, line_no: usize) -> ConfigError {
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

pub(super) fn parse_extra_tokens_error(
    trimmed: &str,
    tokens: &[&str],
    line_no: usize,
) -> ConfigError {
    let [first, second, rest @ ..] = tokens else {
        unreachable!();
    };
    if first.starts_with('+') || first.starts_with('-') {
        let base_mode = match parse_mode_prefix(first, line_no) {
            Ok(mode) => mode,
            Err(err) => return err,
        };
        let trailing = rest.join(" ");
        if *first == "-" {
            return invalid_attr(
                trailing,
                line_no,
                format!(
                    "Exclusion rule '- <pattern>' does not accept trailing attributes. Use '- {second}'."
                ),
            );
        }
        if rest.iter().any(|t| is_legacy_attr(t)) {
            let suggested = suggest_legacy_prefix(Some(base_mode), rest);
            return invalid_attr(
                trailing,
                line_no,
                format!(
                    "Legacy trailing attributes are no longer supported. Move options to the prefix: '{suggested} {second}'. {PREFIX_SYNTAX_GUIDE}"
                ),
            );
        }
        return invalid_attr(
            trailing,
            line_no,
            format!(
                "Expected 2-column format '<mode> <pattern>' with no extra tokens. {PREFIX_SYNTAX_GUIDE}"
            ),
        );
    }
    let all_trailing = &tokens[1..];
    if all_trailing.iter().any(|t| is_legacy_attr(t)) {
        let suggested = suggest_legacy_prefix(None, all_trailing);
        let trailing = all_trailing.join(" ");
        return invalid_attr(
            trailing,
            line_no,
            format!(
                "Legacy trailing attributes are no longer supported. Use '{suggested} {first}' instead. {PREFIX_SYNTAX_GUIDE}"
            ),
        );
    }
    invalid_attr(
        trimmed,
        line_no,
        format!("Expected 2-column format '<mode> <pattern>'. {PREFIX_SYNTAX_GUIDE}"),
    )
}
