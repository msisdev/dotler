//! Dynamic agent briefing and onboarding hint definitions.
//!
//! Renders structured operational manuals for AI coding agents (`dotler ai`) and provides
//! standardized onboarding hints embedded in `dotler.toml` and `dotler init` output.

mod guide;
#[cfg(test)]
mod tests;

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::config::local::LocalConfig;
use crate::config::repo::{OsInfo, RECOGNIZED_OS_KEYS};

pub use guide::{
    DEFAULT_DOTLER_TOML, DOTLER_TOML_AI_HINT, INIT_AI_HINT, OFFICIAL_MANUAL_URL,
    SHARED_OPERATIONAL_GUIDE,
};

/// Snapshot of the local system configuration and OS environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EnvironmentSnapshot {
    pub os_family: String,
    pub os_distro: Option<String>,
    pub default_devices: Vec<String>,
    pub registered_repos: BTreeMap<String, String>,
    pub use_keyring: bool,
    pub keyring_ready: bool,
}

impl EnvironmentSnapshot {
    pub fn capture(local_config: &LocalConfig, os_info: &OsInfo, keyring_ready: bool) -> Self {
        Self {
            os_family: os_info.family.clone(),
            os_distro: if os_info.distro.is_empty() || os_info.distro == "unknown" {
                None
            } else {
                Some(os_info.distro.clone())
            },
            default_devices: local_config.default_devices.clone(),
            registered_repos: local_config.repos.clone(),
            use_keyring: local_config.use_keyring,
            keyring_ready,
        }
    }
}

/// Generates the one-shot markdown briefing for AI agents (`dotler ai`).
pub fn render_briefing(
    local_config: &LocalConfig,
    os_info: &OsInfo,
    keyring_ready: bool,
) -> String {
    let snapshot = EnvironmentSnapshot::capture(local_config, os_info, keyring_ready);
    let mut out = String::new();

    out.push_str("# Dotler Agent Briefing\n\n");

    // Section 1: System Overview & Active Device Profile
    out.push_str("## 1. System Overview & Active Device Profile\n");
    out.push_str(&format!("- OS Family: `{}`\n", snapshot.os_family));
    if let Some(ref distro) = snapshot.os_distro {
        out.push_str(&format!("- OS Distro: `{}`\n", distro));
        let distro_key = format!("os-{distro}");
        if distro != &snapshot.os_family && RECOGNIZED_OS_KEYS.contains(&distro_key.as_str()) {
            out.push_str(&format!(
                "- Matching OS Keys: `{}`, `os-{}`\n",
                distro_key, snapshot.os_family
            ));
        } else {
            out.push_str(&format!(
                "- Matching OS Keys: `os-{}`\n",
                snapshot.os_family
            ));
        }
    } else {
        out.push_str(&format!(
            "- Matching OS Keys: `os-{}`\n",
            snapshot.os_family
        ));
    }
    out.push_str(&format!(
        "- Default Devices Priority: {:?}\n",
        snapshot.default_devices
    ));
    if let Some(ref default_repo) = local_config.default_repo {
        out.push_str(&format!("- Default Repository: `{default_repo}`\n"));
    }
    out.push_str("- Registered Repositories:\n");
    if snapshot.registered_repos.is_empty() {
        out.push_str("  - (None configured in ~/.config/dotler/config.toml)\n");
    } else {
        for (label, path) in &snapshot.registered_repos {
            out.push_str(&format!("  - `{}`: `{}`\n", label, path));
        }
    }
    out.push_str(&format!(
        "- OS Keyring Master Password Status: `keyring_ready: {}` (`use_keyring: {}`)\n\n",
        snapshot.keyring_ready, snapshot.use_keyring
    ));

    out.push_str(SHARED_OPERATIONAL_GUIDE);
    out
}
