//! Inline terminal renderers for vault management and self-update reports.

use super::{
    InlineRender, UpdateReport, VaultFromReport, VaultInitReport, VaultLsReport,
    VaultRecoverReport, VaultRotateKeyReport, VaultRotateRecoveryReport, VaultRotateReport,
    styled_hint_label,
};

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

fn render_managed_update(report: &UpdateReport, target: &str) -> String {
    let method = report
        .install_method
        .as_deref()
        .unwrap_or("package-manager");
    let cmd = report
        .upgrade_command
        .as_deref()
        .unwrap_or("your package manager upgrade command");
    if method == "homebrew-tap" && cmd.contains("brew untap msisdev/tap") {
        format!(
            "Update delegated to {method}. (v{} -> v{target})\n{} 'dotler' is now in official homebrew-core! Migrate with '{cmd}', or run 'dotler update --force' to replace the binary directly.",
            report.version,
            styled_hint_label()
        )
    } else {
        format!(
            "Update delegated to {method}. (v{} -> v{target})\n{} Run '{cmd}' to update, or 'dotler update --force' to replace the binary directly.",
            report.version,
            styled_hint_label()
        )
    }
}

fn render_available_update(report: &UpdateReport, target: &str) -> String {
    match &report.upgrade_command {
        Some(cmd) if cmd.contains("brew untap msisdev/tap") => format!(
            "Update check done. (v{} -> v{target} available)\n{} 'dotler' is now in official homebrew-core! Migrate with '{cmd}'.",
            report.version,
            styled_hint_label()
        ),
        Some(cmd) => format!(
            "Update check done. (v{} -> v{target} available)\n{} Run '{cmd}' to update.",
            report.version,
            styled_hint_label()
        ),
        None => format!(
            "Update check done. (v{} -> v{target} available)",
            report.version
        ),
    }
}

impl InlineRender for UpdateReport {
    fn render_inline(&self) -> String {
        let target = self
            .target_version
            .as_deref()
            .unwrap_or(self.version.as_str());
        match self.status.as_str() {
            "updated" => format!("☀️ Update done. (v{} -> v{target})", self.version),
            "managed_by_package_manager" => render_managed_update(self, target),
            "update_available" => render_available_update(self, target),
            "cancelled" => String::new(),
            _ => format!("Update check done. (v{}, up to date)", self.version),
        }
    }
}
