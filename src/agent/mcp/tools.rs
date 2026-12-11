//! MCP tool JSON schemas and exclusive-lock tool dispatch handlers.

use std::path::PathBuf;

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

fn parse_cwd_arg(args: &Value) -> Result<Option<PathBuf>, String> {
    match args.get("cwd") {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) => {
            let trimmed = s.trim();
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
        Some(_) => Err("Parameter 'cwd' must be a string path.".to_string()),
    }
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

pub(super) fn dispatch_tool(
    name: &str,
    args: Value,
    lock: &DotlerLockGuard,
) -> Result<ToolCallResult, String> {
    match name {
        "dotler_briefing" => {
            let cwd_arg = parse_cwd_arg(&args)?;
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
            let briefing_text = render_briefing(local_cfg, &os_info, keyring_ready);
            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: briefing_text,
                }],
                is_error: false,
            })
        }

        "dotler_check" => {
            let repo_arg = args.get("repo").and_then(Value::as_str).map(str::to_string);
            let group_arg = args.get("group").and_then(Value::as_str);
            let cwd_arg = parse_cwd_arg(&args)?;

            let ctx = build_mcp_context(repo_arg, cwd_arg, false);
            let report = run_check(&ctx, group_arg, lock)
                .map_err(|e| format!("Check failed: {e}\nHint: {}", e.hint()))?;

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: json!({
                        "ok": true,
                        "status": report.status,
                        "groups_checked": report.groups_checked,
                        "warnings": report.warnings,
                        "message": "All manifest syntax, selection rules, and path security constraints validated successfully."
                    })
                    .to_string(),
                }],
                is_error: false,
            })
        }

        "dotler_status" => {
            let repo_arg = args.get("repo").and_then(Value::as_str).map(str::to_string);
            let group_arg = args.get("group").and_then(Value::as_str);
            let cwd_arg = parse_cwd_arg(&args)?;
            let skip_encrypted = args
                .get("skip_encrypted")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let ctx = build_mcp_context(repo_arg, cwd_arg, skip_encrypted);
            let plans = run_status(&ctx, group_arg, lock)
                .map_err(|e| format!("Status planning failed: {e}\nHint: {}", e.hint()))?;

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: serde_json::to_string_pretty(&plans).unwrap_or_default(),
                }],
                is_error: false,
            })
        }

        "dotler_import" => {
            let repo_arg = args.get("repo").and_then(Value::as_str).map(str::to_string);
            let groups: Vec<String> = args
                .get("groups")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let cwd_arg = parse_cwd_arg(&args)?;
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let skip_encrypted = args
                .get("skip_encrypted")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let ctx = build_mcp_context(repo_arg, cwd_arg, skip_encrypted);
            let mut obs = NoopObserver;
            let report = run_import(&ctx, &groups, false, dry_run, lock, &mut obs)
                .map_err(|e| format!("Import failed: {e}\nHint: {}", e.hint()))?;

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                }],
                is_error: false,
            })
        }

        "dotler_export" => {
            let repo_arg = args.get("repo").and_then(Value::as_str).map(str::to_string);
            let groups: Vec<String> = args
                .get("groups")
                .and_then(|v| serde_json::from_value(v.clone()).ok())
                .unwrap_or_default();
            let cwd_arg = parse_cwd_arg(&args)?;
            let force = args.get("force").and_then(Value::as_bool).unwrap_or(false);
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let skip_encrypted = args
                .get("skip_encrypted")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            let ctx = build_mcp_context(repo_arg, cwd_arg, skip_encrypted);
            let mut obs = NoopObserver;
            let report = run_export(&ctx, &groups, force, dry_run, lock, &mut obs)
                .map_err(|e| format!("Export failed: {e}\nHint: {}", e.hint()))?;

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                }],
                is_error: false,
            })
        }

        "dotler_tidy" => {
            let repo_arg = args.get("repo").and_then(Value::as_str).map(str::to_string);
            let group_filters: Vec<String> = args
                .get("groups")
                .and_then(Value::as_array)
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(str::to_string)
                        .collect()
                })
                .unwrap_or_default();
            if let Some(obj) = args.as_object() {
                for key in obj.keys() {
                    if !matches!(
                        key.as_str(),
                        "repo" | "groups" | "cwd" | "purge" | "dry_run" | "skip_encrypted"
                    ) {
                        return Err(format!(
                            "Unknown argument '{key}' for dotler_tidy. Allowed arguments: repo, groups, cwd, purge, dry_run, skip_encrypted."
                        ));
                    }
                }
            }

            let cwd_arg = parse_cwd_arg(&args)?;
            let purge = args.get("purge").and_then(Value::as_bool).unwrap_or(false);
            let dry_run = args
                .get("dry_run")
                .and_then(Value::as_bool)
                .unwrap_or(false);
            let skip_encrypted = args
                .get("skip_encrypted")
                .and_then(Value::as_bool)
                .unwrap_or(false);

            // Safe agent default is KeepOnOs (purge = false)
            let policy = if purge {
                TidyOrphanPolicy::PurgeFromOs
            } else {
                TidyOrphanPolicy::KeepOnOs
            };

            let ctx = build_mcp_context(repo_arg, cwd_arg, skip_encrypted);
            let mut obs = NoopObserver;
            let report = run_tidy(&ctx, &group_filters, policy, dry_run, lock, &mut obs)
                .map_err(|e| format!("Tidy failed: {e}\nHint: {}", e.hint()))?;

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                }],
                is_error: false,
            })
        }

        "dotler_git_ls" => {
            let url_str = args
                .get("url")
                .and_then(Value::as_str)
                .ok_or_else(|| "Missing required parameter 'url'".to_string())?;
            let branch = args.get("branch").and_then(Value::as_str);

            let summary = run_git_ls(url_str, branch, lock)
                .map_err(|e| format!("Failed to inspect remote Git repository: {e}"))?;

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: serde_json::to_string_pretty(&summary).unwrap_or_default(),
                }],
                is_error: false,
            })
        }

        "dotler_vault_ls" => {
            let cwd_arg = parse_cwd_arg(&args)?;
            let local_cfg_res = get_local_config(expand_tilde(LOCAL_CONFIG_FILE));
            let default_cfg = crate::config::local::LocalConfig::default();
            let local_cfg = local_cfg_res.get().unwrap_or(&default_cfg);
            let report = collect_vault_ls_report(local_cfg, cwd_arg.as_deref());

            Ok(ToolCallResult {
                content: vec![ToolContent {
                    r#type: "text".to_string(),
                    text: serde_json::to_string_pretty(&report).unwrap_or_default(),
                }],
                is_error: false,
            })
        }

        unknown => Err(format!("Unknown tool: {unknown}")),
    }
}
