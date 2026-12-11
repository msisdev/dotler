//! Structured JSON envelopes, engine error rendering, and deterministic process exit codes.

use serde::{Deserialize, Serialize};
use std::io::Write;

pub use crate::cli::render::{
    ExportReport, InlineRender, UpdateReport, VaultFromReport, VaultInitReport, VaultLsReport,
    VaultRecoverReport, VaultRepoStatusEntry, styled_error_label, styled_hint_label,
};
pub use crate::core::vault_loader::{
    VaultRotateKeyReport, VaultRotateRecoveryReport, VaultRotateReport,
};

pub const EXIT_SUCCESS: i32 = 0;
pub const EXIT_SYNC_CONFLICT: i32 = 1;
pub const EXIT_CONFIG_OR_ARGS_ERROR: i32 = 2;
pub const EXIT_SECURITY_BLOCKED: i32 = 3;
pub const EXIT_AUTH_OR_LOCK_ERROR: i32 = 4;

/// Common top-level structured JSON success envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonEnvelope<T> {
    pub ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub command: Option<String>,
    pub data: Option<T>,
}

impl<T: Serialize> JsonEnvelope<T> {
    pub fn success(command: impl Into<String>, data: T) -> Self {
        Self {
            ok: true,
            command: Some(command.into()),
            data: Some(data),
        }
    }
}

/// Actionable, structured error payload for AI agents and scripts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JsonErrorPayload {
    pub ok: bool,
    pub error_code: String,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    pub hint: String,
}

impl JsonErrorPayload {
    pub fn new(
        error_code: impl Into<String>,
        message: impl Into<String>,
        location: Option<String>,
        hint: impl Into<String>,
    ) -> Self {
        Self {
            ok: false,
            error_code: error_code.into(),
            message: message.into(),
            location,
            hint: hint.into(),
        }
    }
}

/// Success output renderer writing to a custom writer.
pub fn render_success_to<W: Write, T>(
    writer: &mut W,
    command_name: &str,
    data: &T,
    json_mode: bool,
) -> i32
where
    T: Serialize + InlineRender,
{
    if json_mode {
        let envelope = JsonEnvelope::success(command_name, data);
        let s = serde_json::to_string(&envelope).expect("JSON serialization cannot fail");
        let _ = writeln!(writer, "{s}");
    } else {
        let text = data.render_inline();
        if !text.is_empty() {
            let _ = writeln!(writer, "{text}");
        }
    }
    EXIT_SUCCESS
}

/// Success output renderer writing to stdout.
pub fn render_success<T>(command_name: &str, data: &T, json_mode: bool) -> i32
where
    T: Serialize + InlineRender,
{
    let mut stdout = std::io::stdout();
    render_success_to(&mut stdout, command_name, data, json_mode)
}

/// Converts an [`crate::engine::EngineError`] into a structured [`JsonErrorPayload`].
pub fn engine_error_to_json_payload(err: &crate::engine::EngineError) -> JsonErrorPayload {
    JsonErrorPayload::new(
        err.error_code(),
        err.to_string(),
        err.location(),
        err.hint(),
    )
}

fn write_error_payload<W1: Write, W2: Write>(
    stdout: &mut W1,
    stderr: &mut W2,
    payload: &JsonErrorPayload,
    json_mode: bool,
) {
    if json_mode {
        let s = serde_json::to_string(payload).expect("JSON serialization cannot fail");
        let _ = writeln!(stdout, "{s}");
    } else {
        let _ = writeln!(stderr, "{} {}", styled_error_label(), payload.message);
        if let Some(ref loc) = payload.location {
            let _ = writeln!(stderr, "Location: {loc}");
        }
        let _ = writeln!(stderr, "{} {}", styled_hint_label(), payload.hint);
    }
}

/// Renders an [`crate::engine::EngineError`] directly to custom stdout and stderr writers.
pub fn render_engine_error<W1: Write, W2: Write>(
    stdout: &mut W1,
    stderr: &mut W2,
    err: &crate::engine::EngineError,
    json_mode: bool,
) -> i32 {
    let payload = engine_error_to_json_payload(err);
    write_error_payload(stdout, stderr, &payload, json_mode);
    err.exit_code()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli::render::tests::strip_ansi;
    use crate::engine::EngineError;
    use serde_json::{Value, json};
    use std::path::PathBuf;

    #[test]
    fn test_json_envelope_zero_ansi() {
        let mut buf = Vec::new();
        let payload = json!({ "status": "ok", "count": 42 });
        let code = render_success_to(&mut buf, "test_cmd", &payload, true);
        assert_eq!(code, EXIT_SUCCESS);

        let out = String::from_utf8(buf).unwrap();
        assert!(!out.contains("\x1b["), "Must not contain ANSI escape codes");
        let env: JsonEnvelope<Value> = serde_json::from_str(&out).unwrap();
        assert!(env.ok);
        assert_eq!(env.command, Some("test_cmd".to_string()));
        assert_eq!(env.data.unwrap()["count"], 42);
    }

    #[test]
    fn test_json_error_payload_zero_ansi() {
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let err = EngineError::HardBlockedPath {
            path: PathBuf::from("/etc/passwd"),
            reason: "outside home".to_string(),
        };
        let code = render_engine_error(&mut stdout_buf, &mut stderr_buf, &err, true);
        assert_eq!(code, EXIT_SECURITY_BLOCKED);
        assert!(stderr_buf.is_empty());

        let out = String::from_utf8(stdout_buf).unwrap();
        assert!(
            !out.contains("\x1b["),
            "Error JSON must not contain ANSI codes"
        );
        let payload: JsonErrorPayload = serde_json::from_str(&out).unwrap();
        assert!(!payload.ok);
        assert_eq!(payload.error_code, "SECURITY_BLOCKED");
        assert_eq!(payload.location.as_deref(), Some("/etc/passwd"));
        assert!(!payload.hint.is_empty());
    }

    #[test]
    fn test_exit_codes_mapping() {
        assert_eq!(EXIT_SUCCESS, 0);
        assert_eq!(EXIT_SYNC_CONFLICT, 1);
        assert_eq!(EXIT_CONFIG_OR_ARGS_ERROR, 2);
        assert_eq!(EXIT_SECURITY_BLOCKED, 3);
        assert_eq!(EXIT_AUTH_OR_LOCK_ERROR, 4);

        let lock_err = EngineError::LockTimeout { timeout_ms: 5000 };
        assert_eq!(lock_err.exit_code(), EXIT_AUTH_OR_LOCK_ERROR);
        assert_eq!(
            engine_error_to_json_payload(&lock_err).location.as_deref(),
            Some("~/.config/dotler/dotler.lock")
        );

        let sec_err = EngineError::HardBlockedPath {
            path: PathBuf::from("/etc/passwd"),
            reason: "outside home".to_string(),
        };
        assert_eq!(sec_err.exit_code(), EXIT_SECURITY_BLOCKED);

        let conflict_err = EngineError::SyncConflict {
            path: PathBuf::from("/home/user/.bashrc"),
            reason: "modified locally".to_string(),
        };
        assert_eq!(conflict_err.exit_code(), EXIT_SYNC_CONFLICT);
    }

    #[test]
    fn test_non_json_error_colors_error_and_hint_labels() {
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        let err = EngineError::FileNotFound {
            path: PathBuf::from("/tmp/missing.toml"),
        };
        let code = render_engine_error(&mut stdout_buf, &mut stderr_buf, &err, false);
        assert_eq!(code, EXIT_CONFIG_OR_ARGS_ERROR);
        assert!(stdout_buf.is_empty());

        let raw_stderr = String::from_utf8(stderr_buf).unwrap();
        assert!(raw_stderr.contains("\x1b[38;5;9m") && raw_stderr.contains("\x1b[38;5;12m"));
        assert!(raw_stderr.contains("Error:") && raw_stderr.contains("Hint:"));
        let plain = strip_ansi(&raw_stderr);
        assert!(plain.contains("Error: "));
        assert!(plain.contains("Location: /tmp/missing.toml"));
        assert!(plain.contains("Hint: "));
    }

    #[test]
    fn test_render_engine_error_forwards_granular_lock_and_config_locations() {
        use crate::config::{ConfigError, DOTLER_LOCK_PATH, LockError};

        let lock_err = EngineError::Lock(LockError::Timeout { timeout_ms: 5000 });
        let mut stdout_buf = Vec::new();
        let mut stderr_buf = Vec::new();
        assert_eq!(
            render_engine_error(&mut stdout_buf, &mut stderr_buf, &lock_err, true),
            EXIT_AUTH_OR_LOCK_ERROR
        );
        let lock_payload: JsonErrorPayload =
            serde_json::from_slice(&stdout_buf).expect("valid lock JSON payload");
        assert_eq!(lock_payload.error_code, "LOCK_TIMEOUT");
        assert_eq!(lock_payload.location.as_deref(), Some(DOTLER_LOCK_PATH));

        stdout_buf.clear();
        stderr_buf.clear();
        let collision_err = EngineError::Config(ConfigError::CrossGroupFileCollision {
            path: "~/shared.conf".to_string(),
            group1: "base".to_string(),
            group2: "extra".to_string(),
        });
        assert_eq!(
            render_engine_error(&mut stdout_buf, &mut stderr_buf, &collision_err, false),
            EXIT_CONFIG_OR_ARGS_ERROR
        );
        let plain_collision = strip_ansi(&String::from_utf8(stderr_buf).unwrap());
        assert!(plain_collision.contains("Location: ~/shared.conf"));

        stdout_buf.clear();
        let mut stderr_attr = Vec::new();
        let attr_err = EngineError::Config(ConfigError::InvalidSelectionAttribute {
            line_no: 7,
            attribute: "encrpyt".to_string(),
            hint: "Did you mean 'enc'?".to_string(),
        });
        assert_eq!(
            render_engine_error(&mut stdout_buf, &mut stderr_attr, &attr_err, true),
            EXIT_CONFIG_OR_ARGS_ERROR
        );
        let attr_payload: JsonErrorPayload =
            serde_json::from_slice(&stdout_buf).expect("valid config JSON payload");
        assert_eq!(attr_payload.location.as_deref(), Some("dotler.toml:7"));
        assert_eq!(attr_payload.hint, "Did you mean 'enc'?");
    }
}
