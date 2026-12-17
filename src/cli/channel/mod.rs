//! Install channel detection and target triple resolution for self-updates.

#[cfg(test)]
mod tests;

use std::fs;
use std::path::{Path, PathBuf};

use crate::config::repo::OsInfo;
use crate::engine::EngineError;

/// Default GitHub repository `owner/name` for official releases.
pub const DEFAULT_GITHUB_REPO: &str = "msisdev/dotler";

/// Release notes marker indicating that `dotler` has graduated to official `homebrew-core`.
pub const HOMEBREW_CORE_RELEASE_MARKER: &str = "<!-- dotler:homebrew-core -->";

/// Classification of how the current `dotler` executable was installed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallMethod {
    Standalone,
    HomebrewTap,
    HomebrewCore,
    Scoop,
    Winget,
    Nix,
    Cargo,
    Pacman,
    Apt,
    Dnf,
    Apk,
    SystemPackage,
}

impl InstallMethod {
    /// Machine-readable identifier for JSON reports and inline status messages.
    pub fn as_str(&self) -> &'static str {
        match self {
            InstallMethod::Standalone => "standalone",
            InstallMethod::HomebrewTap => "homebrew-tap",
            InstallMethod::HomebrewCore => "homebrew",
            InstallMethod::Scoop => "scoop",
            InstallMethod::Winget => "winget",
            InstallMethod::Nix => "nix",
            InstallMethod::Cargo => "cargo",
            InstallMethod::Pacman => "pacman",
            InstallMethod::Apt => "apt",
            InstallMethod::Dnf => "dnf",
            InstallMethod::Apk => "apk",
            InstallMethod::SystemPackage => "system",
        }
    }

    /// Returns `true` if the binary is managed by an external package manager.
    pub fn is_package_manager(&self) -> bool {
        !matches!(self, InstallMethod::Standalone)
    }

    /// Returns the recommended package manager upgrade command, accounting for `homebrew-core` migration.
    pub fn upgrade_command_for(&self, homebrew_core_available: bool) -> Option<&'static str> {
        match self {
            InstallMethod::Standalone => None,
            InstallMethod::HomebrewTap => Some(if homebrew_core_available {
                "brew uninstall msisdev/tap/dotler && brew untap msisdev/tap && brew install dotler"
            } else {
                "brew upgrade msisdev/tap/dotler"
            }),
            InstallMethod::HomebrewCore => Some("brew upgrade dotler"),
            InstallMethod::Scoop => Some("scoop update dotler"),
            InstallMethod::Winget => Some("winget upgrade msisdev.dotler"),
            InstallMethod::Nix => Some("nix profile upgrade dotler"),
            InstallMethod::Cargo => Some("cargo install dotler"),
            InstallMethod::Pacman => Some("yay -Syu dotler-bin"),
            InstallMethod::Dnf => Some(
                "sudo dnf upgrade https://github.com/msisdev/dotler/releases/latest/download/dotler-x86_64.rpm",
            ),
            InstallMethod::Apt | InstallMethod::Apk | InstallMethod::SystemPackage => {
                Some("curl -fsSL https://msisdev.github.io/dotler/install.sh | sh")
            }
        }
    }

    /// Returns the default upgrade command when `homebrew-core` migration is not active.
    pub fn upgrade_command(&self) -> Option<&'static str> {
        self.upgrade_command_for(false)
    }
}

/// Resolved target release metadata from GitHub Releases or a custom mirror.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseMetadata {
    pub version: String,
    pub homebrew_core_available: bool,
}

/// Platform release archive descriptor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseTarget {
    pub triple: &'static str,
    pub archive_ext: &'static str,
    pub archive_name: String,
    pub checksum_name: String,
}

pub(crate) fn update_err(message: impl Into<String>) -> EngineError {
    EngineError::GitError {
        operation: "update".to_string(),
        message: message.into(),
    }
}

pub(crate) struct UpdateTempDir(PathBuf);

impl UpdateTempDir {
    pub(crate) fn new() -> Result<Self, std::io::Error> {
        let rand_id: u64 = crate::crypto::random_u64();
        let path = std::env::temp_dir().join(format!(".dotler-update-{rand_id:016x}"));
        fs::create_dir_all(&path)?;
        Ok(Self(path))
    }

    pub(crate) fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for UpdateTempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_homebrew_core_receipt(exe_path: &Path) -> bool {
    let resolved = fs::canonicalize(exe_path).unwrap_or_else(|_| exe_path.to_path_buf());
    for candidate in [exe_path, resolved.as_path()] {
        if let Some(bin_dir) = candidate.parent()
            && let Some(keg_dir) = bin_dir.parent()
        {
            let receipt_path = keg_dir.join("INSTALL_RECEIPT.json");
            if let Ok(raw) = fs::read_to_string(&receipt_path)
                && let Ok(json) = serde_json::from_str::<serde_json::Value>(&raw)
                && let Some(tap) = json
                    .get("source")
                    .and_then(|s| s.get("tap"))
                    .and_then(|t| t.as_str())
            {
                return tap == "homebrew/core";
            }
        }
    }
    false
}

fn detect_user_package_manager(candidate: &str, exe_path: &Path) -> Option<InstallMethod> {
    let lower = candidate.to_ascii_lowercase();
    if candidate.contains("/Cellar/dotler/")
        || candidate.contains("/opt/homebrew/")
        || candidate.contains("/home/linuxbrew/.linuxbrew/")
        || candidate.contains("/usr/local/Cellar/")
    {
        return Some(if is_homebrew_core_receipt(exe_path) {
            InstallMethod::HomebrewCore
        } else {
            InstallMethod::HomebrewTap
        });
    }
    if lower.contains("/scoop/apps/dotler/") || lower.contains("/scoop/shims/") {
        return Some(InstallMethod::Scoop);
    }
    if lower.contains("/microsoft/winget/packages/") || lower.contains("/windowsapps/") {
        return Some(InstallMethod::Winget);
    }
    if candidate.starts_with("/nix/store/")
        || candidate.contains("/.nix-profile/")
        || candidate.contains("/etc/profiles/per-user/")
    {
        return Some(InstallMethod::Nix);
    }
    if lower.contains("/.cargo/bin/") {
        return Some(InstallMethod::Cargo);
    }
    None
}

fn detect_system_package_manager(candidate: &str, os_info: &OsInfo) -> Option<InstallMethod> {
    if !(candidate.starts_with("/usr/bin/")
        || candidate.starts_with("/bin/")
        || candidate.starts_with("/sbin/"))
    {
        return None;
    }
    let distro = os_info
        .distro
        .strip_prefix("os-")
        .unwrap_or(os_info.distro.as_str());
    Some(match distro {
        "arch" => InstallMethod::Pacman,
        "debian" | "ubuntu" => InstallMethod::Apt,
        "fedora" => InstallMethod::Dnf,
        "alpine" => InstallMethod::Apk,
        _ => InstallMethod::SystemPackage,
    })
}

/// Detects the installation channel from the executable path and OS distribution metadata.
pub fn detect_install_method(exe_path: &Path, os_info: &OsInfo) -> InstallMethod {
    let raw_norm = exe_path.to_string_lossy().replace('\\', "/");
    let canon_norm = fs::canonicalize(exe_path)
        .ok()
        .map(|p| p.to_string_lossy().replace('\\', "/"))
        .unwrap_or_else(|| raw_norm.clone());

    for candidate in [&raw_norm, &canon_norm] {
        if let Some(method) = detect_user_package_manager(candidate, exe_path) {
            return method;
        }
    }
    for candidate in [&raw_norm, &canon_norm] {
        if let Some(method) = detect_system_package_manager(candidate, os_info) {
            return method;
        }
    }
    InstallMethod::Standalone
}

/// Resolves the release archive target triple and file names for the given OS, CPU architecture, and libc variant.
pub fn detect_release_target(
    os: &str,
    arch: &str,
    libc_env: Option<&str>,
) -> Result<ReleaseTarget, EngineError> {
    let norm_arch = match arch {
        "x86_64" | "amd64" => "x86_64",
        "aarch64" | "arm64" => "aarch64",
        other => {
            return Err(update_err(format!(
                "Unsupported CPU architecture '{other}' for prebuilt binary update. Install from source via 'cargo install dotler'."
            )));
        }
    };

    let libc_variant = libc_env.unwrap_or("musl");
    let (triple, archive_ext): (&'static str, &'static str) = match (os, norm_arch, libc_variant) {
        ("linux", "x86_64", "musl") => ("x86_64-unknown-linux-musl", "tar.gz"),
        ("linux", "x86_64", "gnu") => ("x86_64-unknown-linux-gnu", "tar.gz"),
        ("linux", "aarch64", "musl") => ("aarch64-unknown-linux-musl", "tar.gz"),
        ("linux", "aarch64", "gnu") => ("aarch64-unknown-linux-gnu", "tar.gz"),
        ("linux", _, bad_libc) => {
            return Err(update_err(format!(
                "Unsupported DOTLER_LIBC value '{bad_libc}' (expected 'musl' or 'gnu')."
            )));
        }
        ("macos" | "darwin", "x86_64", _) => ("x86_64-apple-darwin", "tar.gz"),
        ("macos" | "darwin", "aarch64", _) => ("aarch64-apple-darwin", "tar.gz"),
        ("windows", "x86_64", _) => ("x86_64-pc-windows-msvc", "zip"),
        ("windows", "aarch64", _) => ("aarch64-pc-windows-msvc", "zip"),
        (other_os, _, _) => {
            return Err(update_err(format!(
                "Unsupported operating system '{other_os}' for prebuilt binary update. Install from source via 'cargo install dotler'."
            )));
        }
    };

    let archive_name = format!("dotler-{triple}.{archive_ext}");
    let checksum_name = format!("{archive_name}.sha256");

    Ok(ReleaseTarget {
        triple,
        archive_ext,
        archive_name,
        checksum_name,
    })
}
