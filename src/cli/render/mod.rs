//! Terminal inline formatting and ANSI report rendering for CLI commands.

mod engine;
mod vault_update;

#[cfg(test)]
pub(crate) mod tests;

use crossterm::style::{Attribute, Color, ResetColor, SetAttribute, SetForegroundColor};
use serde::{Deserialize, Serialize};

pub use crate::core::vault_loader::{
    VaultLsReport, VaultRepoStatusEntry, VaultRotateKeyReport, VaultRotateRecoveryReport,
    VaultRotateReport,
};

/// Formats the `Error:` label using ANSI 16-color index 9 (Negative Red) and Bold.
pub fn styled_error_label() -> String {
    format!(
        "{}{}Error:{}{}",
        SetForegroundColor(Color::AnsiValue(9)),
        SetAttribute(Attribute::Bold),
        SetAttribute(Attribute::Reset),
        ResetColor,
    )
}

/// Formats the `Hint:` label using ANSI 16-color index 12 (Info Blue) and Bold.
pub fn styled_hint_label() -> String {
    format!(
        "{}{}Hint:{}{}",
        SetForegroundColor(Color::AnsiValue(12)),
        SetAttribute(Attribute::Bold),
        SetAttribute(Attribute::Reset),
        ResetColor,
    )
}

/// Summary report returned by `vault init`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultInitReport {
    pub vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mnemonic: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Summary report returned by `vault from`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultFromReport {
    pub vault_id: String,
    #[serde(default)]
    pub rekeyed_files: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Summary report returned by `vault recover`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultRecoverReport {
    pub vault_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repo: Option<String>,
    pub status: String,
    pub new_mnemonic: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hint: Option<String>,
}

/// Summary report returned by `update`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpdateReport {
    pub status: String,
    pub check_only: bool,
    pub version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub install_method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade_command: Option<String>,
}

/// Wrapper around [`crate::engine::sync::SyncReport`] for `export` inline formatting.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ExportReport(pub crate::engine::sync::SyncReport);

/// Plain-text formatting contract for terminal output.
pub trait InlineRender {
    fn render_inline(&self) -> String;
}

impl InlineRender for () {
    fn render_inline(&self) -> String {
        String::new()
    }
}

impl InlineRender for String {
    fn render_inline(&self) -> String {
        self.clone()
    }
}

impl InlineRender for &str {
    fn render_inline(&self) -> String {
        self.to_string()
    }
}

impl InlineRender for serde_json::Value {
    fn render_inline(&self) -> String {
        serde_json::to_string_pretty(self).unwrap_or_default()
    }
}

impl<T: InlineRender> InlineRender for Option<T> {
    fn render_inline(&self) -> String {
        match self {
            Some(v) => v.render_inline(),
            None => String::new(),
        }
    }
}

impl<T: InlineRender> InlineRender for Vec<T> {
    fn render_inline(&self) -> String {
        let lines: Vec<String> = self.iter().map(|item| item.render_inline()).collect();
        lines.join("\n")
    }
}
