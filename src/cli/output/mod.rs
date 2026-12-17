//! Structured JSON envelopes, engine error rendering, and deterministic process exit codes.

#[cfg(test)]
mod tests;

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
