use std::fs;

use crate::config::repo::GroupConfig;

mod collision;

pub const RECOGNIZED_OS_KEYS: &[&str] = &[
    "os-arch",
    "os-debian",
    "os-ubuntu",
    "os-fedora",
    "os-nixos",
    "os-alpine",
    "os-freebsd",
    "os-openbsd",
    "os-nux",
    "os-mac",
    "os-win",
    "os-bsd",
];

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsInfo {
    pub distro: String,
    pub family: String,
}

impl OsInfo {
    pub fn new(distro: impl Into<String>, family: impl Into<String>) -> Self {
        let family_raw = family.into().to_lowercase();
        let family = match family_raw.as_str() {
            "linux" => "nux".to_string(),
            "macos" => "mac".to_string(),
            "windows" => "win".to_string(),
            _ => family_raw,
        };
        Self {
            distro: distro.into().to_lowercase(),
            family,
        }
    }

    pub fn detect() -> Self {
        let family = if cfg!(target_os = "linux") {
            "nux".to_string()
        } else if cfg!(target_os = "macos") {
            "mac".to_string()
        } else if cfg!(target_os = "windows") {
            "win".to_string()
        } else if cfg!(any(
            target_os = "freebsd",
            target_os = "openbsd",
            target_os = "netbsd"
        )) {
            "bsd".to_string()
        } else {
            std::env::consts::OS.to_lowercase()
        };

        let mut distro = "unknown".to_string();
        if family == "nux" {
            if let Ok(content) = fs::read_to_string("/etc/os-release")
                .or_else(|_| fs::read_to_string("/usr/lib/os-release"))
            {
                for line in content.lines() {
                    let trimmed = line.trim();
                    if let Some(val) = trimmed.strip_prefix("ID=") {
                        distro = val.trim_matches('"').trim_matches('\'').to_lowercase();
                        break;
                    }
                }
            }
        } else if family == "bsd" {
            distro = std::env::consts::OS.to_lowercase();
        } else {
            distro = family.clone();
        }

        Self { distro, family }
    }
}

pub fn resolve_group_target_path(
    group: &GroupConfig,
    devices: &[String],
    os_info: &OsInfo,
) -> Option<String> {
    // 1. Custom device cascade
    for dev in devices {
        if let Some(path) = group.paths.get(dev) {
            return Some(path.clone());
        }
    }

    // 2. Specific distro cascade
    let distro_key = format!("os-{}", os_info.distro);
    if let Some(path) = group.paths.get(&distro_key) {
        return Some(path.clone());
    }

    // 3. OS family cascade
    let family_key = format!("os-{}", os_info.family);
    if let Some(path) = group.paths.get(&family_key) {
        return Some(path.clone());
    }

    None
}

#[cfg(test)]
mod tests;
