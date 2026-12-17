//! Inline badge preview and single-line summary footer renderer.

mod render;
#[cfg(test)]
mod tests;

use std::path::PathBuf;

use crossterm::style::{
    Attribute, Color, ResetColor, SetAttribute, SetBackgroundColor, SetForegroundColor,
};

pub use render::{format_preview, render_footer, render_item, render_preview, render_preview_to};

pub const ICON_LEFT_BAR: &str = "▐";
pub const ICON_RIGHT_BAR: &str = "▌";
pub const SUMMARY_HEADER: &str = "<Summary>";
pub const ALL_OK_MESSAGE: &str = "☀️ All files are ok.";

/// Three-column (`▐x▌`) status badge attached to an OS or repository path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BadgeOp {
    Okay,
    Skip,
    Create,
    Overwrite,
    Delete,
    Untrack,
}

impl BadgeOp {
    /// Returns the single lowercase character displayed in the center of the badge.
    pub fn symbol_char(&self) -> char {
        match self {
            Self::Okay => 'o',
            Self::Skip => 's',
            Self::Create => 'c',
            Self::Overwrite => 'w',
            Self::Delete => 'd',
            Self::Untrack => 'u',
        }
    }

    /// Returns the ANSI 16-color palette index for this badge.
    pub fn ansi_color_index(&self) -> u8 {
        match self {
            Self::Okay => 7,       // Gray
            Self::Skip => 12,      // Blue
            Self::Create => 10,    // Green
            Self::Overwrite => 11, // Yellow
            Self::Delete => 9,     // Red
            Self::Untrack => 13,   // Purple
        }
    }

    /// Returns the unstyled 3-column badge representation (e.g., `"▐w▌"`).
    pub fn plain_badge(&self) -> &'static str {
        match self {
            Self::Okay => "▐o▌",
            Self::Skip => "▐s▌",
            Self::Create => "▐c▌",
            Self::Overwrite => "▐w▌",
            Self::Delete => "▐d▌",
            Self::Untrack => "▐u▌",
        }
    }

    /// Renders the badge using ANSI 16-color half-blocks and inverted bold center character.
    pub fn render_styled(&self) -> String {
        let idx = self.ansi_color_index();
        let ch = self.symbol_char();
        format!(
            "{}{}{}{}{}{}{}{}{}{}",
            SetForegroundColor(Color::AnsiValue(idx)),
            ICON_LEFT_BAR,
            SetForegroundColor(Color::AnsiValue(0)),
            SetBackgroundColor(Color::AnsiValue(idx)),
            SetAttribute(Attribute::Bold),
            ch,
            ResetColor,
            SetForegroundColor(Color::AnsiValue(idx)),
            ICON_RIGHT_BAR,
            ResetColor,
        )
    }
}

/// Fixed 5-column direction and encryption/decryption arrow placed before the second-line badge.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PreviewArrow {
    PlainToRepo,
    EncryptToRepo,
    PlainToOs,
    DecryptToOs,
    DecryptInRepo,
}

impl PreviewArrow {
    /// Returns the exact 5-column string representation including trailing space.
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PlainToRepo => "───▸ ",
            Self::EncryptToRepo => "──🔒 ",
            Self::PlainToOs => "◂─── ",
            Self::DecryptToOs => "🔑── ",
            Self::DecryptInRepo => "──🔑 ",
        }
    }
}

/// Single file preview model with group name, top-line OS path, and bottom-line repository path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviewItem {
    pub group_name: String,
    pub os_path: PathBuf,
    pub os_op: BadgeOp,
    pub repo_path: PathBuf,
    pub repo_op: BadgeOp,
    pub arrow: PreviewArrow,
}

impl PreviewItem {
    /// Returns the primary operation of this item for summary counting.
    pub fn primary_op(&self) -> BadgeOp {
        for op in [self.os_op, self.repo_op] {
            if matches!(
                op,
                BadgeOp::Delete
                    | BadgeOp::Overwrite
                    | BadgeOp::Create
                    | BadgeOp::Untrack
                    | BadgeOp::Skip
            ) {
                return op;
            }
        }
        BadgeOp::Okay
    }

    /// Determines whether this item should be displayed in detail.
    ///
    /// In default mode (`view_all = false`), only `Overwrite` and `Delete` items are shown.
    pub fn is_visible(&self, view_all: bool) -> bool {
        if view_all {
            return true;
        }
        matches!(self.os_op, BadgeOp::Overwrite | BadgeOp::Delete)
            || matches!(self.repo_op, BadgeOp::Overwrite | BadgeOp::Delete)
    }
}

/// Aggregated file counts by operation across all preview items.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PreviewCounts {
    pub create: usize,
    pub overwrite: usize,
    pub delete: usize,
    pub untrack: usize,
    pub skip: usize,
    pub okay: usize,
}

impl PreviewCounts {
    /// Aggregates counts from a slice of [`PreviewItem`]s.
    pub fn from_items(items: &[PreviewItem]) -> Self {
        let mut counts = Self::default();
        for item in items {
            match item.primary_op() {
                BadgeOp::Create => counts.create += 1,
                BadgeOp::Overwrite => counts.overwrite += 1,
                BadgeOp::Delete => counts.delete += 1,
                BadgeOp::Untrack => counts.untrack += 1,
                BadgeOp::Skip => counts.skip += 1,
                BadgeOp::Okay => counts.okay += 1,
            }
        }
        counts
    }

    /// Returns the total number of mutating file operations (`create + overwrite + delete + untrack`).
    pub fn total_updates(&self) -> usize {
        self.create + self.overwrite + self.delete + self.untrack
    }
}
