//! Self-update engine: release metadata resolution, SHA-256 verification, and binary swap.

mod install;
mod release;

#[cfg(test)]
mod tests;

use std::fs;
use std::io::IsTerminal;
use std::path::PathBuf;

use crate::cli::channel::{UpdateTempDir, update_err};
use crate::cli::commands::UpdateArgs;
use crate::cli::output::UpdateReport;
use crate::config::repo::OsInfo;
use crate::engine::EngineError;
use crate::tui::confirm::{
    ConfirmError, ConfirmPrompt, DEFAULT_CONFIRM_TITLE, confirm_proceed_to_stream,
};

pub use crate::cli::channel::{
    DEFAULT_GITHUB_REPO, HOMEBREW_CORE_RELEASE_MARKER, InstallMethod, ReleaseMetadata,
    ReleaseTarget, detect_install_method, detect_release_target,
};
pub use install::replace_executable_atomically;
pub use release::{
    compare_semver, normalize_version, parse_release_metadata, resolve_target_release,
    verify_sha256_checksum,
};

use install::extract_binary_from_archive;
use release::fetch_release_asset;

struct UpdateContext {
    current_version: String,
    exe_path: PathBuf,
    install_method: InstallMethod,
    repo: String,
    base_url_override: Option<String>,
    release_meta: ReleaseMetadata,
    upgrade_cmd: Option<String>,
}

impl UpdateContext {
    fn report(
        &self,
        status: &str,
        check_only: bool,
        upgrade_command: Option<String>,
    ) -> UpdateReport {
        UpdateReport {
            status: status.to_string(),
            check_only,
            version: self.current_version.clone(),
            target_version: Some(self.release_meta.version.clone()),
            install_method: Some(self.install_method.as_str().to_string()),
            upgrade_command,
        }
    }
}

fn resolve_exe_path() -> Result<PathBuf, std::io::Error> {
    #[cfg(any(test, feature = "test-hooks"))]
    if let Ok(val) = std::env::var("DOTLER_UPDATE_EXE_PATH")
        && !val.trim().is_empty()
    {
        return Ok(PathBuf::from(val));
    }
    std::env::current_exe()
}

fn resolve_update_context(args: &UpdateArgs) -> Result<UpdateContext, EngineError> {
    let current_version = env!("CARGO_PKG_VERSION").to_string();
    let os_info = OsInfo::detect();

    let exe_path = resolve_exe_path()?;

    let install_method = detect_install_method(&exe_path, &os_info);
    let repo = std::env::var("DOTLER_REPO")
        .ok()
        .filter(|s| !s.trim().is_empty())
        .unwrap_or_else(|| DEFAULT_GITHUB_REPO.to_string());
    let base_url_override = std::env::var("DOTLER_RELEASE_BASE_URL")
        .ok()
        .filter(|s| !s.trim().is_empty());

    let release_meta =
        resolve_target_release(args.version.as_deref(), base_url_override.as_deref(), &repo)?;
    let upgrade_cmd = install_method
        .upgrade_command_for(release_meta.homebrew_core_available)
        .map(str::to_string);

    Ok(UpdateContext {
        current_version,
        exe_path,
        install_method,
        repo,
        base_url_override,
        release_meta,
        upgrade_cmd,
    })
}

fn check_update_preconditions(
    ctx: &UpdateContext,
    args: &UpdateArgs,
    is_interactive: bool,
    json_mode: bool,
) -> Result<Option<UpdateReport>, EngineError> {
    let is_up_to_date = if args.version.is_some() {
        ctx.current_version == ctx.release_meta.version
    } else {
        match compare_semver(&ctx.current_version, &ctx.release_meta.version) {
            Some(std::cmp::Ordering::Greater | std::cmp::Ordering::Equal) => true,
            Some(std::cmp::Ordering::Less) => false,
            None => ctx.current_version == ctx.release_meta.version,
        }
    };
    let needs_brew_core_migration = matches!(ctx.install_method, InstallMethod::HomebrewTap)
        && ctx.release_meta.homebrew_core_available;

    if args.check {
        let status = if is_up_to_date && !needs_brew_core_migration {
            "up_to_date"
        } else {
            "update_available"
        };
        return Ok(Some(ctx.report(status, true, ctx.upgrade_cmd.clone())));
    }
    if is_up_to_date && !needs_brew_core_migration && !args.force {
        return Ok(Some(ctx.report(
            "up_to_date",
            false,
            ctx.upgrade_cmd.clone(),
        )));
    }
    if ctx.install_method.is_package_manager() && !args.force {
        return Ok(Some(ctx.report(
            "managed_by_package_manager",
            false,
            ctx.upgrade_cmd.clone(),
        )));
    }
    if !args.yes && !json_mode {
        if !is_interactive && !ConfirmPrompt::has_mock_or_env_input() {
            return Err(EngineError::NonInteractiveConfirmationRequired {
                command: "update".to_string(),
            });
        }
        let mut stderr = std::io::stderr();
        let stderr_is_tty = stderr.is_terminal();
        let approved =
            match confirm_proceed_to_stream(&mut stderr, DEFAULT_CONFIRM_TITLE, stderr_is_tty) {
                Ok(val) => val,
                Err(ConfirmError::NonTtyError) => {
                    return Err(EngineError::NonInteractiveConfirmationRequired {
                        command: "update".to_string(),
                    });
                }
                Err(ConfirmError::TerminalIoError(e)) => return Err(EngineError::Io(e)),
            };
        if !approved {
            return Ok(Some(ctx.report("cancelled", false, None)));
        }
    }
    Ok(None)
}

fn download_and_install_release(ctx: &UpdateContext) -> Result<(), EngineError> {
    let libc_env = std::env::var("DOTLER_LIBC").ok();
    let release_target = detect_release_target(
        std::env::consts::OS,
        std::env::consts::ARCH,
        libc_env.as_deref(),
    )?;

    let archive_bytes = fetch_release_asset(
        ctx.base_url_override.as_deref(),
        &ctx.repo,
        &ctx.release_meta.version,
        &release_target.archive_name,
    )?;
    let checksum_bytes = fetch_release_asset(
        ctx.base_url_override.as_deref(),
        &ctx.repo,
        &ctx.release_meta.version,
        &release_target.checksum_name,
    )?;
    let checksum_text = String::from_utf8(checksum_bytes)
        .map_err(|_| update_err("Release checksum file is not valid UTF-8."))?;
    verify_sha256_checksum(&archive_bytes, &checksum_text)?;

    let tmp_dir = UpdateTempDir::new()?;
    let archive_path = tmp_dir.path().join(&release_target.archive_name);
    fs::write(&archive_path, &archive_bytes)?;

    let extracted_bin =
        extract_binary_from_archive(&archive_path, release_target.archive_ext, tmp_dir.path())?;
    replace_executable_atomically(&extracted_bin, &ctx.exe_path)
}

/// Executes the `dotler update` workflow.
pub fn run_update(
    args: &UpdateArgs,
    is_interactive: bool,
    json_mode: bool,
) -> Result<UpdateReport, EngineError> {
    let ctx = resolve_update_context(args)?;
    if let Some(early_report) = check_update_preconditions(&ctx, args, is_interactive, json_mode)? {
        return Ok(early_report);
    }
    download_and_install_release(&ctx)?;
    Ok(ctx.report("updated", false, None))
}
