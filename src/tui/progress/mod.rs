//! Two-line synchronous inline file progress bar (`<progress>/<total>`).

#[cfg(test)]
mod tests;
mod width;

use std::io::{self, Write};
use std::path::Path;

use crossterm::cursor::MoveUp;
use crossterm::style::{Attribute, Color, ResetColor, SetAttribute, SetForegroundColor};
use crossterm::terminal::{Clear, ClearType};

use width::{shorten_home_path, truncate_to_columns};

pub const PROGRESS_BAR_WIDTH: usize = 24;
pub const BAR_FILLED_CHAR: char = '█';
pub const BAR_EMPTY_CHAR: char = '░';
pub const DONE_LABEL: &str = "Done";

/// Synchronous two-line inline progress reporter without background threads or spinners.
#[derive(Debug, Clone)]
pub struct ProgressReporter {
    pub current: usize,
    pub total: usize,
    pub width: usize,
    pub interactive: bool,
    rendered_once: bool,
}

impl ProgressReporter {
    /// Creates a new [`ProgressReporter`] for `total` mutating file operations.
    pub fn new(total: usize, interactive: bool) -> Self {
        Self {
            current: 0,
            total,
            width: PROGRESS_BAR_WIDTH,
            interactive,
            rendered_once: false,
        }
    }

    /// Formats the proportional bar of width `self.width` using `█` and `░`.
    pub fn format_bar(&self, current: usize) -> String {
        let filled = (current.min(self.total) * self.width)
            .checked_div(self.total)
            .unwrap_or(self.width);
        let empty = self.width.saturating_sub(filled);

        let filled_str: String = std::iter::repeat_n(BAR_FILLED_CHAR, filled).collect();
        let empty_str: String = std::iter::repeat_n(BAR_EMPTY_CHAR, empty).collect();

        format!(
            "{}{}{}{}{}{}",
            SetForegroundColor(Color::AnsiValue(10)),
            filled_str,
            ResetColor,
            SetForegroundColor(Color::AnsiValue(7)),
            empty_str,
            ResetColor,
        )
    }

    /// Formats a byte count into a human-readable string (e.g., `"4.2 KB"`).
    pub fn format_bytes(bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = KB * 1024.0;
        if bytes as f64 >= MB {
            format!("{:.1} MB", bytes as f64 / MB)
        } else if bytes as f64 >= KB {
            format!("{:.1} KB", bytes as f64 / KB)
        } else {
            format!("{bytes} B")
        }
    }

    /// Computes the terminal display column width of a plain string, counting East Asian
    /// Wide/Fullwidth characters and emojis as 2 columns, while treating zero-width joiner
    /// sequences and skin-tone modifiers as single grapheme cells.
    pub fn display_width(s: &str) -> usize {
        width::display_width(s)
    }

    /// Formats the two-line progress output for the current file, truncating both lines
    /// so neither exceeds `term_cols` or wraps onto an extra physical terminal row.
    pub fn format_two_lines(
        &self,
        group_name: &str,
        group_base: &Path,
        rel_path: &str,
        bytes: Option<u64>,
        term_cols: usize,
    ) -> (String, String) {
        let line1 = self.format_header_line(group_name, group_base, term_cols);
        let line2 = Self::format_detail_line(rel_path, bytes, term_cols);
        (line1, line2)
    }

    fn format_header_line(&self, group_name: &str, group_base: &Path, term_cols: usize) -> String {
        let bar = self.format_bar(self.current);
        let count_plain = format!("{}/{}", self.current, self.total);
        let count_str = format!(
            "{}{count_plain}{}",
            SetAttribute(Attribute::Bold),
            SetAttribute(Attribute::Reset),
        );
        let base_short = shorten_home_path(group_base);
        let prefix_cols = self.width + 2 + Self::display_width(&count_plain) + 2;
        let group_bracket = format!("[{group_name}]");
        let group_cols = Self::display_width(&group_bracket);

        if term_cols == 0
            || prefix_cols + group_cols + 1 + Self::display_width(&base_short) <= term_cols
        {
            format!(
                "{bar}  {count_str}  {}{group_bracket}{} {base_short}",
                SetForegroundColor(Color::AnsiValue(12)),
                ResetColor,
            )
        } else if prefix_cols + group_cols + 1 < term_cols {
            let avail = term_cols - (prefix_cols + group_cols + 1);
            if avail >= 4 {
                let clipped_base = truncate_to_columns(&base_short, avail);
                format!(
                    "{bar}  {count_str}  {}{group_bracket}{} {clipped_base}",
                    SetForegroundColor(Color::AnsiValue(12)),
                    ResetColor,
                )
            } else {
                format!(
                    "{bar}  {count_str}  {}{group_bracket}{}",
                    SetForegroundColor(Color::AnsiValue(12)),
                    ResetColor,
                )
            }
        } else if prefix_cols < term_cols {
            let clipped_group = truncate_to_columns(&group_bracket, term_cols - prefix_cols);
            format!(
                "{bar}  {count_str}  {}{clipped_group}{}",
                SetForegroundColor(Color::AnsiValue(12)),
                ResetColor,
            )
        } else {
            format!("{bar}  {count_str}")
        }
    }

    fn format_detail_line(rel_path: &str, bytes: Option<u64>, term_cols: usize) -> String {
        let mut size_suffix = bytes
            .map(|b| format!(" ({})", Self::format_bytes(b)))
            .unwrap_or_default();
        let candidate_plain = format!("  {rel_path}{size_suffix}");
        let mut display_rel = if term_cols > 0 && Self::display_width(&candidate_plain) > term_cols
        {
            if rel_path.contains('/') || rel_path.contains('\\') {
                let file_name = Path::new(rel_path)
                    .file_name()
                    .map(|f| f.to_string_lossy().to_string())
                    .unwrap_or_else(|| rel_path.to_string());
                format!(".../{file_name}")
            } else {
                rel_path.to_string()
            }
        } else {
            rel_path.to_string()
        };

        if term_cols > 0
            && Self::display_width(&format!("  {display_rel}{size_suffix}")) > term_cols
        {
            // Omit size suffix if narrow terminal still overflows after filename fallback
            if !size_suffix.is_empty()
                && Self::display_width(&format!("  {display_rel}")) <= term_cols
            {
                size_suffix.clear();
            } else {
                let avail = term_cols.saturating_sub(2 + Self::display_width(&size_suffix));
                if avail >= 4 {
                    display_rel = truncate_to_columns(&display_rel, avail);
                } else {
                    size_suffix.clear();
                    display_rel = truncate_to_columns(&display_rel, term_cols.saturating_sub(2));
                }
            }
        }

        format!(
            "  {}{}{}{}",
            SetForegroundColor(Color::AnsiValue(7)),
            display_rel,
            size_suffix,
            ResetColor,
        )
    }

    /// Formats the final completion line (`<bar>  <total>/<total>  Done`).
    pub fn format_done_line(&self) -> String {
        let bar = self.format_bar(self.total);
        let count_str = format!(
            "{}{}/{}{}",
            SetAttribute(Attribute::Bold),
            self.total,
            self.total,
            SetAttribute(Attribute::Reset),
        );
        format!("{bar}  {count_str}  {DONE_LABEL}")
    }

    /// Advances progress by 1 file and writes the two-line update to the given writer.
    pub fn inc_to<W: Write>(
        &mut self,
        writer: &mut W,
        group_name: &str,
        group_base: &Path,
        rel_path: &str,
        bytes: Option<u64>,
    ) -> io::Result<()> {
        if self.total == 0 {
            return Ok(());
        }
        self.current = self.current.saturating_add(1).min(self.total);
        if !self.interactive {
            return Ok(());
        }

        let term_cols = crossterm::terminal::size()
            .map(|(c, _)| c as usize)
            .unwrap_or(80);
        let (line1, line2) =
            self.format_two_lines(group_name, group_base, rel_path, bytes, term_cols);

        if self.rendered_once {
            write!(
                writer,
                "\r{}{}\r{}{}\n{}",
                Clear(ClearType::CurrentLine),
                MoveUp(1),
                Clear(ClearType::CurrentLine),
                line1,
                line2
            )?;
        } else {
            write!(writer, "{line1}\n{line2}")?;
            self.rendered_once = true;
        }
        writer.flush()
    }

    /// Advances progress by 1 file and updates standard output.
    pub fn inc(
        &mut self,
        group_name: &str,
        group_base: &Path,
        rel_path: &str,
        bytes: Option<u64>,
    ) -> io::Result<()> {
        let mut stdout = io::stdout();
        self.inc_to(&mut stdout, group_name, group_base, rel_path, bytes)
    }

    /// Completes the progress bar by clearing the second line and writing `<total>/<total>  Done\n`.
    pub fn finish_to<W: Write>(&mut self, writer: &mut W) -> io::Result<()> {
        self.current = self.total;
        if !self.interactive || self.total == 0 {
            return Ok(());
        }

        let done_line = self.format_done_line();
        if self.rendered_once {
            write!(
                writer,
                "\r{}{}\r{}{}\n",
                Clear(ClearType::CurrentLine),
                MoveUp(1),
                Clear(ClearType::CurrentLine),
                done_line
            )?;
        } else {
            writeln!(writer, "{done_line}")?;
        }
        writer.flush()
    }

    /// Completes the progress bar on standard output.
    pub fn finish(&mut self) -> io::Result<()> {
        let mut stdout = io::stdout();
        self.finish_to(&mut stdout)
    }
}
