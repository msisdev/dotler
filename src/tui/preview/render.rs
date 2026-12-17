//! Formatting and output writers for inline badge previews and summary footers.

use std::io::{self, Write};

use super::{ALL_OK_MESSAGE, BadgeOp, PreviewCounts, PreviewItem, SUMMARY_HEADER};

/// Formats a single [`PreviewItem`] as two flush-left lines (OS path on line 1, Repo path on line 2).
pub fn render_item(item: &PreviewItem) -> String {
    format!(
        "{} {}\n{}{} {}",
        item.os_op.render_styled(),
        item.os_path.display(),
        item.arrow.as_str(),
        item.repo_op.render_styled(),
        item.repo_path.display(),
    )
}

/// Formats the inline summary footer section (`<Summary>` header and flush-left badge counts).
pub fn render_footer(counts: &PreviewCounts) -> String {
    let mut styled_parts = vec![
        format!(
            "{}create {}",
            BadgeOp::Create.render_styled(),
            counts.create
        ),
        format!(
            "{}overwrite {}",
            BadgeOp::Overwrite.render_styled(),
            counts.overwrite
        ),
        format!(
            "{}delete {}",
            BadgeOp::Delete.render_styled(),
            counts.delete
        ),
    ];

    if counts.untrack > 0 {
        styled_parts.push(format!(
            "{}untrack {}",
            BadgeOp::Untrack.render_styled(),
            counts.untrack
        ));
    }
    if counts.skip > 0 {
        styled_parts.push(format!(
            "{}skip {}",
            BadgeOp::Skip.render_styled(),
            counts.skip
        ));
    }

    styled_parts.push(format!(
        "{}okay {}",
        BadgeOp::Okay.render_styled(),
        counts.okay
    ));

    format!("{SUMMARY_HEADER}\n{}", styled_parts.join("   "))
}

/// Formats the entire inline preview and returns the formatted string along with [`PreviewCounts`].
pub fn format_preview(items: &[PreviewItem], view_all: bool) -> (String, PreviewCounts) {
    let counts = PreviewCounts::from_items(items);
    if counts.total_updates() == 0 {
        return (format!("{ALL_OK_MESSAGE}\n"), counts);
    }

    let mut group_order: Vec<String> = Vec::new();
    for item in items {
        if !item.is_visible(view_all) {
            continue;
        }
        if !group_order.contains(&item.group_name) {
            group_order.push(item.group_name.clone());
        }
    }

    let mut out = String::new();
    for group_name in &group_order {
        out.push_str(&format!("[{group_name}]\n"));
        for item in items
            .iter()
            .filter(|i| &i.group_name == group_name && i.is_visible(view_all))
        {
            out.push_str(&render_item(item));
            out.push('\n');
        }
        out.push('\n');
    }

    out.push_str(&render_footer(&counts));
    out.push('\n');

    (out, counts)
}

/// Writes the inline preview and summary footer to the given writer.
pub fn render_preview_to<W: Write>(
    writer: &mut W,
    items: &[PreviewItem],
    view_all: bool,
) -> io::Result<PreviewCounts> {
    let (formatted, counts) = format_preview(items, view_all);
    writer.write_all(formatted.as_bytes())?;
    writer.flush()?;
    Ok(counts)
}

/// Writes the inline preview and summary footer to standard output.
pub fn render_preview(items: &[PreviewItem], view_all: bool) -> io::Result<PreviewCounts> {
    let mut stdout = io::stdout();
    render_preview_to(&mut stdout, items, view_all)
}
