//! Exclusive-lock MCP tool argument decoding and dispatch handlers.

use std::path::PathBuf;

use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use crate::agent::briefing::render_briefing;
use crate::config::local::{LOCAL_CONFIG_FILE, LocalConfig, expand_tilde, get_local_config};
use crate::config::repo::OsInfo;
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::core::vault_loader::collect_vault_ls_report;
use crate::crypto::keyring::OsKeyring;
use crate::engine::EngineError;
use crate::engine::check::{run_check, run_status};
use crate::engine::observer::NoopObserver;
use crate::engine::remote::run_git_ls;
use crate::engine::sync::{run_export, run_import};
use crate::engine::tidy::{TidyOrphanPolicy, run_tidy};

use super::schema::{
    BriefingArgs, CheckArgs, ExportArgs, GitLsArgs, ImportArgs, StatusArgs, TidyArgs, VaultLsArgs,
};
use super::{ToolCallResult, ToolContent};

fn text_result(text: String) -> ToolCallResult {
    ToolCallResult {
        content: vec![ToolContent {
            r#type: "text".to_string(),
            text,
        }],
        is_error: false,
    }
}

fn json_result<T: Serialize>(value: &T) -> ToolCallResult {
    text_result(serde_json::to_string_pretty(value).unwrap_or_default())
}

fn format_engine_error(prefix: &str, err: EngineError) -> String {
    format!("{prefix}: {err}\nHint: {}", err.hint())
}

fn parse_tool_args<T: DeserializeOwned>(tool_name: &str, args: Value) -> Result<T, String> {
    serde_json::from_value(args).map_err(|e| format!("Invalid arguments for {tool_name}: {e}"))
}

fn resolve_cwd_arg(cwd: Option<&str>) -> Result<Option<PathBuf>, String> {
    let Some(raw) = cwd else {
        return Ok(None);
    };
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Parameter 'cwd' cannot be empty.".to_string());
    }
    let path = expand_tilde(trimmed);
    if !path.is_dir() {
        return Err(format!(
            "Parameter 'cwd' does not point to an existing directory: '{}'.",
            path.display()
        ));
    }
    Ok(Some(path))
}

fn build_mcp_context(
    repo_arg: Option<String>,
    cwd_arg: Option<PathBuf>,
    skip_encrypted: bool,
) -> CoreContext {
    let mut ctx = CoreContext::new(repo_arg, None, false).with_skip_encrypted(skip_encrypted);
    if let Some(cwd) = cwd_arg {
        ctx = ctx.with_cwd(cwd);
    }
    ctx
}

fn load_local_config_or_default() -> LocalConfig {
    let local_cfg_res = get_local_config(expand_tilde(LOCAL_CONFIG_FILE));
    local_cfg_res.get().cloned().unwrap_or_default()
}

fn handle_briefing(args: Value) -> Result<ToolCallResult, String> {
    let parsed: BriefingArgs = parse_tool_args("dotler_briefing", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;
    let local_cfg = load_local_config_or_default();
    let os_info = OsInfo::detect();
    let ctx = build_mcp_context(None, cwd_arg, false);
    let active_vault_id = ctx
        .resolve_repo()
        .ok()
        .and_then(|r| r.repo_config.vault.map(|v| v.vault_id));
    let keyring_ready =
        local_cfg.use_keyring && OsKeyring::is_ready_for_vault(active_vault_id.as_deref());
    Ok(text_result(render_briefing(
        &local_cfg,
        &os_info,
        keyring_ready,
    )))
}

fn handle_check(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: CheckArgs = parse_tool_args("dotler_check", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    let ctx = build_mcp_context(parsed.repo, cwd_arg, false);
    let report = run_check(&ctx, parsed.group.as_deref(), lock)
        .map_err(|e| format_engine_error("Check failed", e))?;

    Ok(text_result(
        json!({
            "ok": true,
            "status": report.status,
            "groups_checked": report.groups_checked,
            "warnings": report.warnings,
            "message": "All manifest syntax, selection rules, and path security constraints validated successfully."
        })
        .to_string(),
    ))
}

fn handle_status(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: StatusArgs = parse_tool_args("dotler_status", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    let ctx = build_mcp_context(parsed.repo, cwd_arg, parsed.skip_encrypted);
    let plans = run_status(&ctx, parsed.group.as_deref(), lock)
        .map_err(|e| format_engine_error("Status planning failed", e))?;

    Ok(json_result(&plans))
}

fn handle_import(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: ImportArgs = parse_tool_args("dotler_import", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    let ctx = build_mcp_context(parsed.repo, cwd_arg, parsed.skip_encrypted);
    let mut obs = NoopObserver;
    let report = run_import(&ctx, &parsed.groups, false, parsed.dry_run, lock, &mut obs)
        .map_err(|e| format_engine_error("Import failed", e))?;

    Ok(json_result(&report))
}

fn handle_export(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: ExportArgs = parse_tool_args("dotler_export", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    let ctx = build_mcp_context(parsed.repo, cwd_arg, parsed.skip_encrypted);
    let mut obs = NoopObserver;
    let report = run_export(
        &ctx,
        &parsed.groups,
        parsed.force,
        parsed.dry_run,
        lock,
        &mut obs,
    )
    .map_err(|e| format_engine_error("Export failed", e))?;

    Ok(json_result(&report))
}

fn handle_tidy(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: TidyArgs = parse_tool_args("dotler_tidy", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    // Safe agent default is KeepOnOs (purge = false)
    let policy = if parsed.purge {
        TidyOrphanPolicy::PurgeFromOs
    } else {
        TidyOrphanPolicy::KeepOnOs
    };

    let ctx = build_mcp_context(parsed.repo, cwd_arg, parsed.skip_encrypted);
    let mut obs = NoopObserver;
    let report = run_tidy(&ctx, &parsed.groups, policy, parsed.dry_run, lock, &mut obs)
        .map_err(|e| format_engine_error("Tidy failed", e))?;

    Ok(json_result(&report))
}

fn handle_git_ls(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: GitLsArgs = parse_tool_args("dotler_git_ls", args)?;
    let summary = run_git_ls(&parsed.url, parsed.branch.as_deref(), lock)
        .map_err(|e| format_engine_error("Failed to inspect remote Git repository", e))?;

    Ok(json_result(&summary))
}

fn handle_vault_ls(args: Value) -> Result<ToolCallResult, String> {
    let parsed: VaultLsArgs = parse_tool_args("dotler_vault_ls", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;
    let local_cfg = load_local_config_or_default();
    let report = collect_vault_ls_report(&local_cfg, cwd_arg.as_deref());

    Ok(json_result(&report))
}

pub(super) fn dispatch_tool(
    name: &str,
    args: Value,
    lock: &DotlerLockGuard,
) -> Result<ToolCallResult, String> {
    match name {
        "dotler_briefing" => handle_briefing(args),
        "dotler_check" => handle_check(args, lock),
        "dotler_status" => handle_status(args, lock),
        "dotler_import" => handle_import(args, lock),
        "dotler_export" => handle_export(args, lock),
        "dotler_tidy" => handle_tidy(args, lock),
        "dotler_git_ls" => handle_git_ls(args, lock),
        "dotler_vault_ls" => handle_vault_ls(args),
        unknown => Err(format!("Unknown tool: {unknown}")),
    }
}
