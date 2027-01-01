//! Unit tests for MCP JSON-RPC 2.0 protocol framing, lock mapping, and strict tool schemas.

use std::io::Cursor;
use std::time::Duration;

use serde_json::{Value, json};

use crate::config::LockError;
use crate::config::state::DotlerLock;

use super::tools::dispatch_tool;
use super::{handle_raw_line, list_tools, map_lock_error, run_mcp_server};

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

#[test]
fn test_mcp_rejects_non_2_0_jsonrpc_and_silences_all_notifications() {
    // Non-2.0 jsonrpc must return JSON-RPC -32600 Invalid Request
    let invalid = handle_raw_line("{\"jsonrpc\": \"1.0\", \"id\": 7, \"method\": \"initialize\"}")
        .expect("invalid jsonrpc version must return an error response");
    assert_eq!(invalid.id, json!(7));
    assert_eq!(invalid.error.as_ref().unwrap().code, -32600);

    // Any valid JSON-RPC 2.0 notification (id omitted) MUST receive no response regardless of prefix
    assert!(
        handle_raw_line("{\"jsonrpc\": \"2.0\", \"method\": \"notifications/initialized\"}")
            .is_none()
    );
    assert!(handle_raw_line("{\"jsonrpc\": \"2.0\", \"method\": \"initialized\"}").is_none());
    assert!(handle_raw_line("{\"jsonrpc\": \"2.0\", \"method\": \"ping\"}").is_none());
}

#[test]
fn test_mcp_map_lock_error_distinguishes_timeout_and_io() {
    let timeout_resp = map_lock_error(json!(1), &LockError::Timeout { timeout_ms: 5000 });
    let timeout_err = timeout_resp.error.as_ref().unwrap();
    assert_eq!(timeout_err.code, -32000);
    assert_eq!(
        timeout_err.data.as_ref().unwrap()["error_code"],
        "LOCK_TIMEOUT"
    );

    let io_resp = map_lock_error(
        json!(2),
        &LockError::Io(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "permission denied",
        )),
    );
    let io_err = io_resp.error.as_ref().unwrap();
    assert_eq!(io_err.code, -32000);
    assert_eq!(io_err.data.as_ref().unwrap()["error_code"], "IO_ERROR");
}

#[test]
fn test_mcp_all_tools_reject_unknown_fields_and_wrong_types() {
    let tmp = tempfile::tempdir().unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let tool_names = [
        "dotler_briefing",
        "dotler_check",
        "dotler_status",
        "dotler_import",
        "dotler_export",
        "dotler_tidy",
        "dotler_git_ls",
        "dotler_vault_ls",
    ];

    for tool in tool_names {
        let payload = if tool == "dotler_git_ls" {
            json!({ "url": "gh:user/repo", "unexpected_extra": true })
        } else {
            json!({ "unexpected_extra": true })
        };
        let err = dispatch_tool(tool, payload, &lock)
            .expect_err(&format!("{tool} must reject unknown fields"));
        assert!(
            err.contains("unknown field"),
            "{tool} error should mention unknown field, got: {err}"
        );
    }

    // Wrong parameter types must also be rejected instead of silently coerced
    let wrong_bool = dispatch_tool("dotler_status", json!({ "skip_encrypted": "yes" }), &lock)
        .expect_err("skip_encrypted string must fail type validation");
    assert!(wrong_bool.contains("Invalid arguments for dotler_status"));

    let wrong_groups = dispatch_tool("dotler_import", json!({ "groups": "shell" }), &lock)
        .expect_err("groups string must fail array validation");
    assert!(wrong_groups.contains("Invalid arguments for dotler_import"));
}

#[test]
fn test_mcp_git_ls_error_includes_hint() {
    let tmp = tempfile::tempdir().unwrap();
    let lock = DotlerLock::new(tmp.path().join("dotler.lock"))
        .acquire(Duration::from_millis(500), Duration::from_millis(10))
        .unwrap();

    let err = dispatch_tool("dotler_git_ls", json!({ "url": "not a valid url" }), &lock)
        .expect_err("invalid git_ls URL must error");
    assert!(
        err.contains("Hint:"),
        "dotler_git_ls error must include Hint:, got: {err}"
    );
}

#[test]
fn test_mcp_ping_request_returns_empty_result() {
    let req = json!({
        "jsonrpc": "2.0",
        "id": 7,
        "method": "ping"
    });
    let resp =
        handle_raw_line(&req.to_string()).expect("ping request with id must return a response");
    assert_eq!(resp.jsonrpc, "2.0");
    assert_eq!(resp.id, json!(7));
    assert!(resp.error.is_none());
    assert_eq!(resp.result, Some(json!({})));
}

#[test]
fn test_mcp_tools_call_null_arguments_matches_omitted_arguments() {
    let _keyring_guard = crate::crypto::keyring::MockKeyringGuard::new();
    let null_args_req = json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {
            "name": "dotler_briefing",
            "arguments": null
        }
    });
    let omitted_args_req = json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "dotler_briefing"
        }
    });

    let null_resp = handle_raw_line(&null_args_req.to_string())
        .expect("tools/call with null arguments must respond");
    let omitted_resp = handle_raw_line(&omitted_args_req.to_string())
        .expect("tools/call with omitted arguments must respond");

    assert!(null_resp.error.is_none());
    assert!(omitted_resp.error.is_none());
    let null_result = null_resp.result.expect("null arguments result");
    let omitted_result = omitted_resp.result.expect("omitted arguments result");
    assert_eq!(null_result["isError"], false);
    assert_eq!(null_result, omitted_result);
}
