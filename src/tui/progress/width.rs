//! Terminal column width estimation, home path shortening, and tail truncation utilities.

use std::path::Path;

/// Computes the terminal display column width of a plain string, counting East Asian
/// Wide/Fullwidth characters and emojis as 2 columns, while treating zero-width joiner
/// sequences and skin-tone modifiers as single grapheme cells.
pub(super) fn display_width(s: &str) -> usize {
    let mut total = 0;
    let mut after_zwj = false;
    for c in s.chars() {
        if c == '\u{200D}' {
            after_zwj = true;
            continue;
        }
        let w = char_display_width(c);
        if after_zwj {
            if w > 0 {
                after_zwj = false;
            }
            continue;
        }
        total += w;
    }
    total
}

pub(super) fn shorten_home_path(path: &Path) -> String {
    if let Some(home) = std::env::home_dir()
        && let Ok(rel) = path.strip_prefix(&home)
    {
        if rel.as_os_str().is_empty() {
            return "~".to_string();
        }
        return format!("~/{}", rel.display());
    }
    path.display().to_string()
}

fn char_display_width(c: char) -> usize {
    let u = c as u32;
    if c.is_control()
        || u == 0x200C
        || u == 0x200D
        || (0x0300..=0x036F).contains(&u)
        || (0xFE00..=0xFE0F).contains(&u)
        || (0xE0100..=0xE01EF).contains(&u)
        || (0x1F3FB..=0x1F3FF).contains(&u)
    {
        0
    } else if (0x1100..=0x115F).contains(&u)
        || (0x2600..=0x27BF).contains(&u)
        || (0x2E80..=0x303E).contains(&u)
        || (0x3040..=0xA4CF).contains(&u)
        || (0xAC00..=0xD7A3).contains(&u)
        || (0xF900..=0xFAFF).contains(&u)
        || (0xFE10..=0xFE6F).contains(&u)
        || (0xFF00..=0xFF60).contains(&u)
        || (0xFFE0..=0xFFE6).contains(&u)
        || (0x1F300..=0x1FAFF).contains(&u)
        || (0x20000..=0x3FFFD).contains(&u)
    {
        2
    } else {
        1
    }
}

pub(super) fn truncate_to_columns(s: &str, max_cols: usize) -> String {
    if display_width(s) <= max_cols {
        return s.to_string();
    }
    if max_cols <= 3 {
        let mut out = String::new();
        let mut used = 0;
        for c in s.chars() {
            let w = char_display_width(c);
            if used + w > max_cols {
                break;
            }
            out.push(c);
            used += w;
        }
        return out;
    }
    let budget = max_cols - 3;
    let mut rev_chars = Vec::new();
    let mut used = 0;
    for c in s.chars().rev() {
        let w = char_display_width(c);
        if used + w > budget {
            break;
        }
        rev_chars.push(c);
        used += w;
    }
    rev_chars.reverse();
    let tail: String = rev_chars.into_iter().collect();
    format!("...{tail}")
}
