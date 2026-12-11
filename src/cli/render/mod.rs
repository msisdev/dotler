//! Terminal inline formatting and ANSI report rendering for CLI commands.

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

impl InlineRender for crate::engine::check::InitReport {
    fn render_inline(&self) -> String {
        format!(
            "Init done. ('{}' at '{}', device: {})\n{} {}",
            self.label,
            self.repo_path.display(),
            self.device,
            styled_hint_label(),
            self.hint
        )
    }
}

impl InlineRender for crate::engine::check::CheckReport {
    fn render_inline(&self) -> String {
        let mut out = format!("☀️ Config is ok. ({} groups)", self.groups_checked);
        for warning in &self.warnings {
            out.push_str(&format!("\n{} {}", styled_hint_label(), warning));
        }
        out
    }
}

impl InlineRender for crate::engine::sync::FileActionPlan {
    fn render_inline(&self) -> String {
        let mode_label = match (self.is_full_encrypted, self.is_encrypted, self.is_template) {
            (true, _, true) => "full-encrypted+template",
            (true, _, false) => "full-encrypted",
            (false, true, true) => "encrypted+template",
            (false, true, false) => "encrypted",
            (false, false, true) => "template",
            (false, false, false) => "plain",
        };
        format!(
            "[{}] {} -> {:?} ({})",
            self.group_name, self.relative_path, self.status, mode_label
        )
    }
}

impl InlineRender for crate::engine::sync::SyncReport {
    fn render_inline(&self) -> String {
        if self.skipped_encrypted > 0 {
            format!(
                "☀️ Import done. ({} imported, {} skipped, {} encrypted skipped)",
                self.processed, self.skipped, self.skipped_encrypted
            )
        } else {
            format!(
                "☀️ Import done. ({} imported, {} skipped)",
                self.processed, self.skipped
            )
        }
    }
}

impl InlineRender for ExportReport {
    fn render_inline(&self) -> String {
        if self.0.skipped_encrypted > 0 {
            format!(
                "☀️ Export done. ({} exported, {} skipped, {} encrypted skipped)",
                self.0.processed, self.0.skipped, self.0.skipped_encrypted
            )
        } else {
            format!(
                "☀️ Export done. ({} exported, {} skipped)",
                self.0.processed, self.0.skipped
            )
        }
    }
}

impl InlineRender for crate::engine::sync::TidyReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Tidy done. ({} encrypted, {} decrypted, {} removed, {} purged, {} untracked)",
            self.encrypted_in_repo,
            self.decrypted_in_repo,
            self.removed_from_repo,
            self.removed_os_orphans.len(),
            self.untracked_kept_orphans.len()
        )
    }
}

impl InlineRender for crate::engine::remote::RemoteRepoSummary {
    fn render_inline(&self) -> String {
        let mut out = String::new();
        out.push_str(&format!("Remote Repository: {}\n", self.url));
        if self.manifests.is_empty() {
            out.push_str(&format!("Vault Configured: {}\n", self.has_vault));
            out.push_str("Groups:\n");
            for g in &self.groups {
                out.push_str(&format!("  - {} (targets: {:?})\n", g.name, g.target_paths));
            }
        } else {
            for m in &self.manifests {
                out.push_str(&format!("Manifest: {}\n", m.path));
                out.push_str(&format!("  Vault Configured: {}\n", m.has_vault));
                out.push_str("  Groups:\n");
                for g in &m.groups {
                    out.push_str(&format!(
                        "    - {} (targets: {:?})\n",
                        g.name, g.target_paths
                    ));
                }
            }
        }
        out
    }
}

impl InlineRender for crate::engine::remote::CloneReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Clone done. ({} groups, '{}')",
            self.cloned_groups.len(),
            self.destination.display()
        )
    }
}

impl InlineRender for crate::engine::remote::InstallReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Install done. ({} installed, {} backed up)",
            self.installed_files.len(),
            self.backed_up_files.len()
        )
    }
}

impl InlineRender for crate::engine::remote::UninstallReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Uninstall done. ({} removed, {} restored)",
            self.removed_files.len(),
            self.restored_backups.len()
        )
    }
}

impl InlineRender for VaultInitReport {
    fn render_inline(&self) -> String {
        match &self.mnemonic {
            Some(m) => format!(
                "Vault init done. (id: {})\n🔑 Recovery mnemonic: {}",
                self.vault_id, m
            ),
            None => format!("Vault init done. (id: {})", self.vault_id),
        }
    }
}

impl InlineRender for VaultFromReport {
    fn render_inline(&self) -> String {
        if self.rekeyed_files > 0 {
            format!(
                "☀️ Vault from done. (id: {}, {} re-keyed)",
                self.vault_id, self.rekeyed_files
            )
        } else {
            format!("Vault from done. (id: {})", self.vault_id)
        }
    }
}

impl InlineRender for VaultRotateReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Passphrase rotation done. ({} rotated, {} skipped)",
            self.rotated_repos.len(),
            self.skipped_repos.len()
        )
    }
}

impl InlineRender for VaultRotateRecoveryReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Recovery mnemonic rotation done. (id: {}, {} rotated, {} skipped)\n🔑 New recovery mnemonic: {}",
            self.vault_id,
            self.rotated_repos.len(),
            self.skipped_repos.len(),
            self.new_mnemonic
        )
    }
}

impl InlineRender for VaultRotateKeyReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Master key rotation done. (id: {} -> {}, {} rotated, {} re-keyed)\n🔑 New recovery mnemonic: {}",
            self.old_vault_id,
            self.vault_id,
            self.rotated_repos.len(),
            self.rekeyed_files,
            self.new_mnemonic
        )
    }
}

impl InlineRender for VaultRecoverReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Vault recovery done. (id: {})\n🔑 New recovery mnemonic: {}",
            self.vault_id, self.new_mnemonic
        )
    }
}

impl InlineRender for VaultLsReport {
    fn render_inline(&self) -> String {
        let default_state = if self.default_slot_set {
            "set"
        } else {
            "empty"
        };
        let mut out = format!(
            "Default keyring slot: {default_state} (use_keyring: {})",
            self.use_keyring
        );
        if self.repos.is_empty() {
            out.push_str("\n  (no repositories registered)");
            return out;
        }
        for repo in &self.repos {
            let vid = repo.vault_id.as_deref().unwrap_or("none");
            out.push_str(&format!(
                "\n  {}  vault_id: {}  keyring: {}",
                repo.label, vid, repo.keyring_status
            ));
        }
        out
    }
}

impl InlineRender for UpdateReport {
    fn render_inline(&self) -> String {
        let target = self
            .target_version
            .as_deref()
            .unwrap_or(self.version.as_str());
        match self.status.as_str() {
            "updated" => format!("☀️ Update done. (v{} -> v{})", self.version, target),
            "managed_by_package_manager" => {
                let method = self.install_method.as_deref().unwrap_or("package-manager");
                let cmd = self
                    .upgrade_command
                    .as_deref()
                    .unwrap_or("your package manager upgrade command");
                if method == "homebrew-tap" && cmd.contains("brew untap msisdev/tap") {
                    format!(
                        "Update delegated to {method}. (v{} -> v{})\n{} 'dotler' is now in official homebrew-core! Migrate with '{cmd}', or run 'dotler update --force' to replace the binary directly.",
                        self.version,
                        target,
                        styled_hint_label()
                    )
                } else {
                    format!(
                        "Update delegated to {method}. (v{} -> v{})\n{} Run '{cmd}' to update, or 'dotler update --force' to replace the binary directly.",
                        self.version,
                        target,
                        styled_hint_label()
                    )
                }
            }
            "update_available" => match &self.upgrade_command {
                Some(cmd) if cmd.contains("brew untap msisdev/tap") => format!(
                    "Update check done. (v{} -> v{} available)\n{} 'dotler' is now in official homebrew-core! Migrate with '{cmd}'.",
                    self.version,
                    target,
                    styled_hint_label()
                ),
                Some(cmd) => format!(
                    "Update check done. (v{} -> v{} available)\n{} Run '{cmd}' to update.",
                    self.version,
                    target,
                    styled_hint_label()
                ),
                None => format!(
                    "Update check done. (v{} -> v{} available)",
                    self.version, target
                ),
            },
            "cancelled" => String::new(),
            _ => format!("Update check done. (v{}, up to date)", self.version),
        }
    }
}
