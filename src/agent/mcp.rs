//! Model Context Protocol (MCP) JSON-RPC 2.0 stdio server implementation.
//!
//! Provides a stateless, idle-zero-lock stdio server exposing 8 dotfile management tools.

use std::io::{BufRead, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agent::AgentError;
use crate::agent::briefing::render_briefing;
use crate::config::local::{LOCAL_CONFIG_FILE, expand_tilde, get_local_config};
use crate::config::repo::OsInfo;
use crate::config::state::{DOTLER_LOCK_PATH, DotlerLockGuard, get_lock};
use crate::core::context::CoreContext;
use crate::core::vault_loader::collect_vault_ls_report;
use crate::crypto::keyring::OsKeyring;
use crate::engine::check::{run_check, run_status};
use crate::engine::observer::NoopObserver;
use crate::engine::remote::run_git_ls;
use crate::engine::sync::{run_export, run_import};
use crate::engine::tidy::{TidyOrphanPolicy, run_tidy};

/// JSON-RPC 2.0 incoming request frame.
#[derive(Debug, Clone, Deserialize)]
pub struct McpRequest {
    pub jsonrpc: String,
    pub id: Option<Value>,
    pub method: String,
    #[serde(default)]
    pub params: Option<Value>,
}

/// JSON-RPC 2.0 outgoing response frame.
#[derive(Debug, Clone, Serialize)]
pub struct McpResponse {
    pub jsonrpc: String,
    pub id: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<McpErrorObject>,
}

/// JSON-RPC 2.0 error object.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct McpErrorObject {
    pub code: i64,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub data: Option<Value>,
}

/// Model Context Protocol tool schema definition.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct McpToolDefinition {
    pub name: String,
    pub description: String,
    pub input_schema: Value,
}

/// Content item inside an MCP tool call response.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolContent {
    pub r#type: String,
    pub text: String,
}

/// Tool execution result envelope.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ToolCallResult {
    pub content: Vec<ToolContent>,
    pub is_error: bool,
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

/// Runs the MCP JSON-RPC 2.0 server over reader and writer streams.
pub fn run_mcp_server<R: BufRead, W: Write>(
    mut reader: R,
    mut writer: W,
) -> Result<(), AgentError> {
    let mut line = String::new();
    while reader.read_line(&mut line)? > 0 {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            line.clear();
            continue;
        }

        if let Some(resp) = handle_raw_line(trimmed) {
            let serialized = serde_json::to_string(&resp)?;
            writer.write_all(serialized.as_bytes())?;
            writer.write_all(b"\n")?;
            writer.flush()?;
        }
        line.clear();
    }
    Ok(())
}

fn handle_raw_line(line: &str) -> Option<McpResponse> {
    let req: McpRequest = match serde_json::from_str(line) {
        Ok(r) => r,
        Err(e) => {
            return Some(McpResponse {
                jsonrpc: "2.0".to_string(),
                id: Value::Null,
                result: None,
                error: Some(McpErrorObject {
                    code: -32700,
                    message: format!("Parse error: {}", e),
                    data: None,
                }),
            });
        }
    };

    let id = req.id.unwrap_or(Value::Null);

    // Notifications (no id)
    if id.is_null() && req.method.starts_with("notifications/") {
        return None;
    }

    match req.method.as_str() {
        "initialize" => Some(McpResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({
                "protocolVersion": "2024-11-05",
                "capabilities": {
                    "tools": {}
                },
                "serverInfo": {
                    "name": "dotler",
                    "version": env!("CARGO_PKG_VERSION")
                }
            })),
            error: None,
        }),

        "tools/list" => Some(McpResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({
                "tools": list_tools()
            })),
            error: None,
        }),

        "tools/call" => {
            let params = req.params.unwrap_or(Value::Null);
            let tool_name = params.get("name").and_then(Value::as_str).unwrap_or("");
            let arguments = params.get("arguments").cloned().unwrap_or(json!({}));

            Some(execute_tool_with_lock(id, tool_name, arguments))
        }

        unknown => Some(McpResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: None,
            error: Some(McpErrorObject {
                code: -32601,
                message: format!("Method not found: {}", unknown),
                data: None,
            }),
        }),
    }
}

/// Executes a tool call under a single exclusive `DotlerLockGuard`.
fn execute_tool_with_lock(id: Value, name: &str, args: Value) -> McpResponse {
    let lock_res = get_lock(expand_tilde(DOTLER_LOCK_PATH));

    // Acquire lock with 5000ms timeout
    let guard = match lock_res.get() {
        Ok(g) => g,
        Err(_) => {
            return McpResponse {
                jsonrpc: "2.0".to_string(),
                id,
                result: None,
                error: Some(McpErrorObject {
                    code: -32000,
                    message: "Failed to acquire dotler.lock: lock contention timeout".to_string(),
                    data: Some(json!({
                        "error_code": "LOCK_TIMEOUT",
                        "hint": "Another dotler process holds ~/.config/dotler/dotler.lock. Wait for it to complete or terminate stale processes."
                    })),
                }),
            };
        }
    };

    // Dispatch tool execution under DotlerLockGuard
    let tool_res = dispatch_tool(name, args, guard);

    // Guard drops here upon function return: Lock released cleanly, No-Unlink preserved
    match tool_res {
        Ok(result) => McpResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(serde_json::to_value(result).unwrap_or(json!({}))),
            error: None,
        },
        Err(err_msg) => McpResponse {
            jsonrpc: "2.0".to_string(),
            id,
            result: Some(json!({
                "content": [{
                    "type": "text",
                    "text": err_msg
                }],
                "isError": true
            })),
            error: None,
        },
    }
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

fn dispatch_tool(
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn test_list_tools_schema_zero_secrets() {
        let tools = list_tools();
        assert_eq!(tools.len(), 8);

        for tool in tools {
            let schema = serde_json::to_string(&tool.input_schema)
                .unwrap()
                .to_lowercase();
            assert!(!schema.contains("password"));
            assert!(!schema.contains("passphrase"));
            assert!(!schema.contains("mnemonic"));
            assert_ne!(tool.name, "vault");
            assert_ne!(tool.name, "key");
        }
    }

    #[test]
    fn test_mcp_initialize_and_tools_list_handshake() {
        let input = "{\"jsonrpc\": \"2.0\", \"id\": 1, \"method\": \"initialize\"}\n{\"jsonrpc\": \"2.0\", \"id\": 2, \"method\": \"tools/list\"}\n";
        let reader = Cursor::new(input.as_bytes());
        let mut output = Vec::new();

        run_mcp_server(reader, &mut output).unwrap();

        let out_str = String::from_utf8(output).unwrap();
        let lines: Vec<&str> = out_str.lines().collect();
        assert_eq!(lines.len(), 2);

        let resp1: Value = serde_json::from_str(lines[0]).unwrap();
        assert_eq!(resp1["jsonrpc"], "2.0");
        assert_eq!(resp1["id"], 1);
        assert_eq!(resp1["result"]["serverInfo"]["name"], "dotler");

        let resp2: Value = serde_json::from_str(lines[1]).unwrap();
        assert_eq!(resp2["jsonrpc"], "2.0");
        assert_eq!(resp2["id"], 2);
        let tools = resp2["result"]["tools"].as_array().unwrap();
        assert_eq!(tools.len(), 8);
    }
}
