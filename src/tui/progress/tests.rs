//! Unit tests for two-line inline progress formatting and Unicode display width handling.

use std::path::Path;

use crate::tui::strip_ansi;

use super::ProgressReporter;

#[test]
fn two_line_format_and_long_relative_path_filename_fallback() {
    let mut rep = ProgressReporter::new(6, true);
    rep.current = 3;

    let (line1, line2) = rep.format_two_lines(
        "nvim",
        Path::new("~/.config/nvim"),
        "lua/plugins/telescope.lua",
        Some(4300),
        80,
    );
    let p1 = strip_ansi(&line1);
    let p2 = strip_ansi(&line2);

    assert_eq!(p1, "████████████░░░░░░░░░░░░  3/6  [nvim] ~/.config/nvim");
    assert_eq!(p2, "  lua/plugins/telescope.lua (4.2 KB)");
    assert!(!p1.contains('%'), "percentage must not be displayed");

    // Narrow terminal column limit triggers .../<filename> fallback on line2
    // and truncates line1 so neither line ever wraps onto an extra row.
    let (narrow_line1, _) = rep.format_two_lines(
        "nvim",
        Path::new("/home/hexed/.config/nvim"),
        "lua/plugins/deeply/nested/dir/telescope.lua",
        Some(4300),
        54,
    );
    let p1_narrow = strip_ansi(&narrow_line1);
    assert!(ProgressReporter::display_width(&p1_narrow) <= 54);
    assert!(p1_narrow.ends_with(".config/nvim"));

    let (very_narrow_line1, narrow_line2) = rep.format_two_lines(
        "nvim",
        Path::new("/home/hexed/.config/nvim"),
        "lua/plugins/deeply/nested/dir/telescope.lua",
        Some(4300),
        30,
    );
    let p1_very_narrow = strip_ansi(&very_narrow_line1);
    let p2_narrow = strip_ansi(&narrow_line2);
    assert!(ProgressReporter::display_width(&p1_very_narrow) <= 30);
    assert_eq!(p2_narrow, "  .../telescope.lua (4.2 KB)");
}

#[test]
fn cjk_wide_path_and_narrow_terminal_under_25_columns_never_overflow() {
    let mut rep = ProgressReporter::new(2, true);
    rep.current = 1;

    // CJK relative path is 20 chars (with 2-space prefix) but 31 terminal columns (> 25)
    let (_, cjk_line2) = rep.format_two_lines(
        "nvim",
        Path::new("~/.config/nvim"),
        "폴더/하위폴더/설정/초기화.lua",
        None,
        25,
    );
    let plain_cjk = strip_ansi(&cjk_line2);
    assert_eq!(plain_cjk, "  .../초기화.lua");
    assert!(ProgressReporter::display_width(&plain_cjk) <= 25);

    // Ultra-narrow terminal (< 25 cols, e.g. 20 cols) drops size suffix or clips so it never wraps
    let (_, tiny_line2) = rep.format_two_lines(
        "nvim",
        Path::new("~/.config/nvim"),
        "lua/plugins/telescope.lua",
        Some(4300),
        20,
    );
    let plain_tiny = strip_ansi(&tiny_line2);
    assert_eq!(plain_tiny, "  .../telescope.lua");
    assert!(ProgressReporter::display_width(&plain_tiny) <= 20);
}

#[test]
fn finish_renders_done_and_non_interactive_emits_zero_bytes() {
    let mut rep = ProgressReporter::new(6, true);
    let mut buf = Vec::new();
    for _ in 0..6 {
        rep.inc_to(
            &mut buf,
            "nvim",
            Path::new("~/.config/nvim"),
            "init.lua",
            None,
        )
        .unwrap();
    }
    rep.finish_to(&mut buf).unwrap();
    let plain = strip_ansi(&String::from_utf8(buf).unwrap());
    assert!(plain.contains("████████████████████████  6/6  Done"));

    // Non-interactive emits 0 bytes
    let mut silent_rep = ProgressReporter::new(6, false);
    let mut silent_buf = Vec::new();
    silent_rep
        .inc_to(
            &mut silent_buf,
            "nvim",
            Path::new("~/.config/nvim"),
            "init.lua",
            None,
        )
        .unwrap();
    silent_rep.finish_to(&mut silent_buf).unwrap();
    assert!(silent_buf.is_empty());
}

#[test]
fn inc_to_with_zero_total_keeps_current_zero_and_display_width_handles_emoji_zwj() {
    let mut rep = ProgressReporter::new(0, true);
    let mut buf = Vec::new();
    rep.inc_to(
        &mut buf,
        "nvim",
        Path::new("~/.config/nvim"),
        "init.lua",
        None,
    )
    .unwrap();
    assert_eq!(rep.current, 0);
    assert!(buf.is_empty());

    // U+2600..U+27BF symbols, skin-tone modifiers, and ZWJ sequences
    assert_eq!(ProgressReporter::display_width("☀️"), 2);
    assert_eq!(ProgressReporter::display_width("✅"), 2);
    assert_eq!(ProgressReporter::display_width("👍🏽"), 2);
    assert_eq!(ProgressReporter::display_width("👩\u{200D}💻"), 2);
}
