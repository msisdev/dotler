//! MCP tool JSON schemas and exclusive-lock tool dispatch handlers.

use std::path::PathBuf;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agent::briefing::render_briefing;
use crate::config::local::{LOCAL_CONFIG_FILE, expand_tilde, get_local_config};
use crate::config::repo::OsInfo;
use crate::config::state::DotlerLockGuard;
use crate::core::context::CoreContext;
use crate::core::vault_loader::collect_vault_ls_report;
use crate::crypto::keyring::OsKeyring;
use crate::engine::check::{run_check, run_status};
use crate::engine::observer::NoopObserver;
use crate::engine::remote::run_git_ls;
use crate::engine::sync::{run_export, run_import};
use crate::engine::tidy::{TidyOrphanPolicy, run_tidy};

use super::{McpToolDefinition, ToolCallResult, ToolContent};

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BriefingArgs {
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckArgs {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct StatusArgs {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    group: Option<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ImportArgs {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportArgs {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    force: bool,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct TidyArgs {
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    groups: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    purge: bool,
    #[serde(default)]
    dry_run: bool,
    #[serde(default)]
    skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GitLsArgs {
    url: String,
    #[serde(default)]
    branch: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct VaultLsArgs {
    #[serde(default)]
    cwd: Option<String>,
}

/// Returns the schema definitions for all 8 exposed MCP tools.
pub fn list_tools() -> Vec<McpToolDefinition> {
    vec![
        McpToolDefinition {
            name: "dotler_briefing".to_string(),
            description: "Retrieve comprehensive agent briefing including dotler.toml syntax, selection rules (enc, tpl), device profile, and security guardrails.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Optional working directory path for ancestor dotler.toml discovery" }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_check".to_string(),
            description: "Statically validate dotler.toml and config.toml manifests, path security rules (~/ and . prefixes, no ..), cross-group collisions, and non-fatal warnings.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository label (defaults to ancestor dotler.toml or default_repo)" },
                    "group": { "type": "string", "description": "Optional group name filter" },
                    "cwd": { "type": "string", "description": "Optional working directory path for resolving '.' groups and ancestor dotler.toml" }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_status".to_string(),
            description: "Reconcile 3-way synchronization status between OS target paths, repository files, and SQLite state ledger.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository label (defaults to ancestor dotler.toml or default_repo)" },
                    "group": { "type": "string", "description": "Optional group name filter" },
                    "cwd": { "type": "string", "description": "Optional working directory path for resolving '.' groups and ancestor dotler.toml" },
                    "skip_encrypted": { "type": "boolean", "description": "Skip encrypted files and vault unlocking, returning only plaintext targets" }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_import".to_string(),
            description: "Ingest matching dotfiles from OS paths into repository (re-encrypting encrypted files using OS Keyring master key) and prune repository copies of tracked files deleted locally (preserving un-exported remote additions).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository label (defaults to ancestor dotler.toml or default_repo)" },
                    "groups": { "type": "array", "items": { "type": "string" }, "description": "Optional group name filters" },
                    "cwd": { "type": "string", "description": "Optional working directory path for resolving '.' groups and ancestor dotler.toml" },
                    "dry_run": { "type": "boolean", "description": "Simulate collection without modifying repository or database" },
                    "skip_encrypted": { "type": "boolean", "description": "Skip encrypted files and vault unlocking, importing only plaintext targets" }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_export".to_string(),
            description: "Deploy dotfiles from repository to OS paths with atomic temporary files and conflict detection.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository label (defaults to ancestor dotler.toml or default_repo)" },
                    "groups": { "type": "array", "items": { "type": "string" }, "description": "Optional group name filters" },
                    "cwd": { "type": "string", "description": "Optional working directory path for resolving '.' groups and ancestor dotler.toml" },
                    "force": { "type": "boolean", "description": "Overwrite locally modified files" },
                    "dry_run": { "type": "boolean", "description": "Simulate deployment without modifying target files or database" },
                    "skip_encrypted": { "type": "boolean", "description": "Skip encrypted files and vault unlocking, exporting only plaintext targets" }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_tidy".to_string(),
            description: "Reconcile in-repo file formats (plain vs .dotler.enc / .dotler.fenc), prune repository copies of tracked files deleted locally, and clean up untracked orphans (safely keeps OS files by default).".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "repo": { "type": "string", "description": "Repository label (defaults to ancestor dotler.toml or default_repo)" },
                    "groups": { "type": "array", "items": { "type": "string" }, "description": "Optional group name filters" },
                    "cwd": { "type": "string", "description": "Optional working directory path for resolving '.' groups and ancestor dotler.toml" },
                    "purge": { "type": "boolean", "description": "Permanently delete orphaned files from OS filesystem (defaults to false, keeping OS files intact)" },
                    "dry_run": { "type": "boolean", "description": "Simulate tidy operations without modifying files" },
                    "skip_encrypted": { "type": "boolean", "description": "Skip encrypted files and vault unlocking, tidying only plaintext targets" }
                },
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_git_ls".to_string(),
            description: "Inspect remote Git dotfile repository without cloning to list available groups, target OS paths, and encryption status.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "url": { "type": "string", "description": "Remote Git repository URL or shorthand (gh:, gl:, cb:, srht:, bb:)" },
                    "branch": { "type": "string", "description": "Optional branch name" }
                },
                "required": ["url"],
                "additionalProperties": false
            }),
        },
        McpToolDefinition {
            name: "dotler_vault_ls".to_string(),
            description: "Read-only inspection of registered and working-directory repository vaults (vault_id, vault_hint, use_keyring, default_slot_set, and keyring_status) without exposing any secrets.".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "cwd": { "type": "string", "description": "Optional working directory path for ancestor dotler.toml discovery" }
                },
                "additionalProperties": false
            }),
        },
    ]
}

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

fn handle_briefing(args: Value) -> Result<ToolCallResult, String> {
    let parsed: BriefingArgs = parse_tool_args("dotler_briefing", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;
    let local_cfg_res = get_local_config(expand_tilde(LOCAL_CONFIG_FILE));
    let default_cfg = crate::config::local::LocalConfig::default();
    let local_cfg = local_cfg_res.get().unwrap_or(&default_cfg);
    let os_info = OsInfo::detect();
    let ctx = build_mcp_context(None, cwd_arg, false);
    let active_vault_id = ctx
        .resolve_repo()
        .ok()
        .and_then(|r| r.repo_config.vault.map(|v| v.vault_id));
    let keyring_ready =
        local_cfg.use_keyring && OsKeyring::is_ready_for_vault(active_vault_id.as_deref());
    Ok(text_result(render_briefing(
        local_cfg,
        &os_info,
        keyring_ready,
    )))
}

fn handle_check(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: CheckArgs = parse_tool_args("dotler_check", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    let ctx = build_mcp_context(parsed.repo, cwd_arg, false);
    let report = run_check(&ctx, parsed.group.as_deref(), lock)
        .map_err(|e| format!("Check failed: {e}\nHint: {}", e.hint()))?;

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
        .map_err(|e| format!("Status planning failed: {e}\nHint: {}", e.hint()))?;

    Ok(json_result(&plans))
}

fn handle_import(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: ImportArgs = parse_tool_args("dotler_import", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;

    let ctx = build_mcp_context(parsed.repo, cwd_arg, parsed.skip_encrypted);
    let mut obs = NoopObserver;
    let report = run_import(&ctx, &parsed.groups, false, parsed.dry_run, lock, &mut obs)
        .map_err(|e| format!("Import failed: {e}\nHint: {}", e.hint()))?;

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
    .map_err(|e| format!("Export failed: {e}\nHint: {}", e.hint()))?;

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
        .map_err(|e| format!("Tidy failed: {e}\nHint: {}", e.hint()))?;

    Ok(json_result(&report))
}

fn handle_git_ls(args: Value, lock: &DotlerLockGuard) -> Result<ToolCallResult, String> {
    let parsed: GitLsArgs = parse_tool_args("dotler_git_ls", args)?;
    let summary = run_git_ls(&parsed.url, parsed.branch.as_deref(), lock).map_err(|e| {
        format!(
            "Failed to inspect remote Git repository: {e}\nHint: {}",
            e.hint()
        )
    })?;

    Ok(json_result(&summary))
}

fn handle_vault_ls(args: Value) -> Result<ToolCallResult, String> {
    let parsed: VaultLsArgs = parse_tool_args("dotler_vault_ls", args)?;
    let cwd_arg = resolve_cwd_arg(parsed.cwd.as_deref())?;
    let local_cfg_res = get_local_config(expand_tilde(LOCAL_CONFIG_FILE));
    let default_cfg = crate::config::local::LocalConfig::default();
    let local_cfg = local_cfg_res.get().unwrap_or(&default_cfg);
    let report = collect_vault_ls_report(local_cfg, cwd_arg.as_deref());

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
