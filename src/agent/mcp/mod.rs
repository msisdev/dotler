//! Model Context Protocol (MCP) JSON-RPC 2.0 stdio server implementation.
//!
//! Provides a stateless, idle-zero-lock stdio server exposing 8 dotfile management tools.

mod tools;

use std::io::{BufRead, Write};

use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

use crate::agent::AgentError;
use crate::config::local::expand_tilde;
use crate::config::state::{DOTLER_LOCK_PATH, get_lock};

pub use tools::list_tools;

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
    let tool_res = tools::dispatch_tool(name, args, guard);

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
