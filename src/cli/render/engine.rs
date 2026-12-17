//! Inline terminal renderers for check, sync, tidy, and remote Git reports.

use super::{ExportReport, InlineRender, styled_hint_label};
use crate::engine::check::{CheckReport, InitReport};
use crate::engine::remote::{CloneReport, InstallReport, RemoteRepoSummary, UninstallReport};
use crate::engine::sync::{FileActionPlan, SyncReport, TidyReport};

fn format_sync_summary(action: &str, verb_past: &str, report: &SyncReport) -> String {
    if report.skipped_encrypted > 0 {
        format!(
            "☀️ {action} done. ({} {verb_past}, {} skipped, {} encrypted skipped)",
            report.processed, report.skipped, report.skipped_encrypted
        )
    } else {
        format!(
            "☀️ {action} done. ({} {verb_past}, {} skipped)",
            report.processed, report.skipped
        )
    }
}

impl InlineRender for InitReport {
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

impl InlineRender for CheckReport {
    fn render_inline(&self) -> String {
        let mut out = format!("☀️ Config is ok. ({} groups)", self.groups_checked);
        for warning in &self.warnings {
            out.push_str(&format!("\n{} {}", styled_hint_label(), warning));
        }
        out
    }
}

impl InlineRender for FileActionPlan {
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

impl InlineRender for SyncReport {
    fn render_inline(&self) -> String {
        format_sync_summary("Import", "imported", self)
    }
}

impl InlineRender for ExportReport {
    fn render_inline(&self) -> String {
        format_sync_summary("Export", "exported", &self.0)
    }
}

impl InlineRender for TidyReport {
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

impl InlineRender for RemoteRepoSummary {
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

impl InlineRender for CloneReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Clone done. ({} groups, '{}')",
            self.cloned_groups.len(),
            self.destination.display()
        )
    }
}

impl InlineRender for InstallReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Install done. ({} installed, {} backed up)",
            self.installed_files.len(),
            self.backed_up_files.len()
        )
    }
}

impl InlineRender for UninstallReport {
    fn render_inline(&self) -> String {
        format!(
            "☀️ Uninstall done. ({} removed, {} restored)",
            self.removed_files.len(),
            self.restored_backups.len()
        )
    }
}
