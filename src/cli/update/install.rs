//! Archive extraction and atomic executable replacement for self-updates.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::cli::channel::update_err;
use crate::engine::EngineError;

fn run_cmd_success(program: &str, args: &[&str]) -> bool {
    Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .map(|s| s.success())
        .unwrap_or(false)
}

fn run_cmd_stdout(program: &str, args: &[&str]) -> Option<String> {
    let out = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !out.status.success() {
        return None;
    }
    String::from_utf8(out.stdout).ok()
}

pub(super) fn validate_archive_entries(listing: &str) -> Result<(), EngineError> {
    for raw_line in listing.lines() {
        let entry = raw_line.trim();
        if entry.is_empty() {
            continue;
        }
        if entry.contains('\0') {
            return Err(update_err(
                "Release archive contains a path with a NUL byte.",
            ));
        }
        let norm = entry.replace('\\', "/");
        if norm.starts_with('/') {
            return Err(update_err(format!(
                "Refusing to extract absolute path '{entry}' from release archive."
            )));
        }
        let bytes = norm.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            return Err(update_err(format!(
                "Refusing to extract drive-qualified path '{entry}' from release archive."
            )));
        }
        if norm.split('/').any(|part| part == "..") {
            return Err(update_err(format!(
                "Refusing to extract path traversal entry '{entry}' from release archive."
            )));
        }
    }
    Ok(())
}

pub(super) fn validate_tar_verbose_listing(listing: &str) -> Result<(), EngineError> {
    for raw_line in listing.lines() {
        let line = raw_line.trim_start();
        if line.is_empty() {
            continue;
        }
        if matches!(line.as_bytes()[0], b'l' | b'h' | b'c' | b'b' | b'p') {
            return Err(update_err(format!(
                "Refusing to extract symlink or special file entry from release archive: '{line}'."
            )));
        }
    }
    Ok(())
}

fn powershell_single_quote_escape(value: &str) -> String {
    value.replace('\'', "''")
}

pub(super) fn format_powershell_expand_archive_cmd(
    archive_path: &Path,
    extract_dir: &Path,
) -> String {
    let arch = powershell_single_quote_escape(&archive_path.to_string_lossy());
    let dest = powershell_single_quote_escape(&extract_dir.to_string_lossy());
    format!("Expand-Archive -Path '{arch}' -DestinationPath '{dest}' -Force")
}

pub(super) fn extract_binary_from_archive(
    archive_path: &Path,
    archive_ext: &str,
    extract_dir: &Path,
) -> Result<PathBuf, EngineError> {
    let arch = archive_path.to_string_lossy();
    let dest = extract_dir.to_string_lossy();

    if archive_ext == "tar.gz" {
        let listing = run_cmd_stdout("tar", &["-tzf", &arch])
            .ok_or_else(|| update_err("Failed to inspect '.tar.gz' release archive with 'tar'."))?;
        validate_archive_entries(&listing)?;
        if let Some(verbose) = run_cmd_stdout("tar", &["-tvzf", &arch]) {
            validate_tar_verbose_listing(&verbose)?;
        }
        if !run_cmd_success("tar", &["-xzf", &arch, "-C", &dest]) {
            return Err(update_err("Archive extraction with 'tar -xzf' failed."));
        }
    } else if archive_ext == "zip" {
        if let Some(listing) = run_cmd_stdout("tar", &["-tf", &arch])
            .or_else(|| run_cmd_stdout("unzip", &["-Z1", &arch]))
        {
            validate_archive_entries(&listing)?;
        }
        let ps_cmd = format_powershell_expand_archive_cmd(archive_path, extract_dir);
        let extracted = run_cmd_success("tar", &["-xf", &arch, "-C", &dest])
            || run_cmd_success("unzip", &["-q", &arch, "-d", &dest])
            || run_cmd_success("powershell", &["-NoProfile", "-Command", &ps_cmd]);
        if !extracted {
            return Err(update_err("Failed to extract '.zip' release archive."));
        }
    } else {
        return Err(update_err(format!(
            "Unsupported archive extension '{archive_ext}'."
        )));
    }

    for bin_name in ["dotler", "dotler.exe"] {
        let candidate = extract_dir.join(bin_name);
        match fs::symlink_metadata(&candidate) {
            Ok(meta) if meta.file_type().is_file() => return Ok(candidate),
            Ok(meta) if meta.file_type().is_symlink() => {
                return Err(update_err(format!(
                    "Refusing to install symlinked binary '{bin_name}' from release archive."
                )));
            }
            _ => {}
        }
    }
    Err(update_err(
        "Extracted release archive did not contain the 'dotler' binary.",
    ))
}

pub(super) struct TempFileGuard {
    path: PathBuf,
    armed: bool,
}

impl TempFileGuard {
    pub(super) fn new(path: PathBuf) -> Self {
        Self { path, armed: true }
    }

    pub(super) fn defuse(&mut self) {
        self.armed = false;
    }
}

impl Drop for TempFileGuard {
    fn drop(&mut self) {
        if self.armed {
            let _ = fs::remove_file(&self.path);
        }
    }
}

/// Atomically replaces `target_exe` with `extracted_bin` in the same filesystem directory.
pub fn replace_executable_atomically(
    extracted_bin: &Path,
    target_exe: &Path,
) -> Result<(), EngineError> {
    if target_exe.is_dir() {
        return Err(EngineError::AtomicReplaceFailed(format!(
            "Target executable path '{}' is a directory.",
            target_exe.display()
        )));
    }
    let parent_dir = target_exe.parent().ok_or_else(|| {
        EngineError::AtomicReplaceFailed(format!(
            "Target executable path '{}' has no parent directory.",
            target_exe.display()
        ))
    })?;

    fs::create_dir_all(parent_dir)?;
    let tmp_dest = parent_dir.join(format!(".dotler-update-tmp-{}", std::process::id()));
    let mut tmp_guard = TempFileGuard::new(tmp_dest.clone());
    fs::copy(extracted_bin, &tmp_dest)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&tmp_dest, fs::Permissions::from_mode(0o755))?;
    }

    if let Err(rename_err) = fs::rename(&tmp_dest, target_exe) {
        // Rename aside active Windows binaries before placing the new executable.
        let backup_old = target_exe.with_extension("old-exe");
        let _ = fs::remove_file(&backup_old);
        if target_exe.is_file() && fs::rename(target_exe, &backup_old).is_ok() {
            if let Err(e) = fs::rename(&tmp_dest, target_exe) {
                let _ = fs::rename(&backup_old, target_exe);
                return Err(EngineError::Io(e));
            }
            let _ = fs::remove_file(&backup_old);
        } else {
            return Err(EngineError::Io(rename_err));
        }
    }
    tmp_guard.defuse();
    Ok(())
}
