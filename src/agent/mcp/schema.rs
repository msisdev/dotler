//! MCP JSON Schema definitions and typed argument structs for the 8 exposed tools.

use serde::Deserialize;
use serde_json::{Value, json};

use super::McpToolDefinition;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct BriefingArgs {
    #[serde(default)]
    pub(super) cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct CheckArgs {
    #[serde(default)]
    pub(super) repo: Option<String>,
    #[serde(default)]
    pub(super) group: Option<String>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct StatusArgs {
    #[serde(default)]
    pub(super) repo: Option<String>,
    #[serde(default)]
    pub(super) group: Option<String>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
    #[serde(default)]
    pub(super) skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ImportArgs {
    #[serde(default)]
    pub(super) repo: Option<String>,
    #[serde(default)]
    pub(super) groups: Vec<String>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
    #[serde(default)]
    pub(super) dry_run: bool,
    #[serde(default)]
    pub(super) skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExportArgs {
    #[serde(default)]
    pub(super) repo: Option<String>,
    #[serde(default)]
    pub(super) groups: Vec<String>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
    #[serde(default)]
    pub(super) force: bool,
    #[serde(default)]
    pub(super) dry_run: bool,
    #[serde(default)]
    pub(super) skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct TidyArgs {
    #[serde(default)]
    pub(super) repo: Option<String>,
    #[serde(default)]
    pub(super) groups: Vec<String>,
    #[serde(default)]
    pub(super) cwd: Option<String>,
    #[serde(default)]
    pub(super) purge: bool,
    #[serde(default)]
    pub(super) dry_run: bool,
    #[serde(default)]
    pub(super) skip_encrypted: bool,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GitLsArgs {
    pub(super) url: String,
    #[serde(default)]
    pub(super) branch: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct VaultLsArgs {
    #[serde(default)]
    pub(super) cwd: Option<String>,
}

const REPO_DESC: &str = "Repository label (defaults to ancestor dotler.toml or default_repo)";
const GROUP_DESC: &str = "Optional group name filter";
const GROUPS_DESC: &str = "Optional group name filters";
const CWD_DISCOVERY_DESC: &str =
    "Optional working directory path for ancestor dotler.toml discovery";
const CWD_GROUP_DESC: &str =
    "Optional working directory path for resolving '.' groups and ancestor dotler.toml";

fn tool_def(
    name: &str,
    description: &str,
    properties: Value,
    required: &[&str],
) -> McpToolDefinition {
    let mut schema = json!({
        "type": "object",
        "properties": properties,
        "additionalProperties": false
    });
    if !required.is_empty() {
        schema["required"] = json!(required);
    }
    McpToolDefinition {
        name: name.to_string(),
        description: description.to_string(),
        input_schema: schema,
    }
}

fn string_prop(description: &str) -> Value {
    json!({ "type": "string", "description": description })
}

fn bool_prop(description: &str) -> Value {
    json!({ "type": "boolean", "description": description })
}

fn string_array_prop(description: &str) -> Value {
    json!({ "type": "array", "items": { "type": "string" }, "description": description })
}

fn read_tools() -> Vec<McpToolDefinition> {
    vec![
        tool_def(
            "dotler_briefing",
            "Retrieve comprehensive agent briefing including dotler.toml syntax, 2-column selection rules (+, +t, +e, +ee, -), device profile, and security guardrails.",
            json!({ "cwd": string_prop(CWD_DISCOVERY_DESC) }),
            &[],
        ),
        tool_def(
            "dotler_check",
            "Statically validate dotler.toml and config.toml manifests, path security rules (~/ and . prefixes, no ..), cross-group collisions, and non-fatal warnings.",
            json!({
                "repo": string_prop(REPO_DESC),
                "group": string_prop(GROUP_DESC),
                "cwd": string_prop(CWD_GROUP_DESC)
            }),
            &[],
        ),
        tool_def(
            "dotler_status",
            "Reconcile 3-way synchronization status between OS target paths, repository files, and SQLite state ledger.",
            json!({
                "repo": string_prop(REPO_DESC),
                "group": string_prop(GROUP_DESC),
                "cwd": string_prop(CWD_GROUP_DESC),
                "skip_encrypted": bool_prop("Skip encrypted files and vault unlocking, returning only plaintext targets")
            }),
            &[],
        ),
    ]
}

fn sync_tools() -> Vec<McpToolDefinition> {
    vec![
        tool_def(
            "dotler_import",
            "Ingest matching dotfiles from OS paths into repository (re-encrypting encrypted files using OS Keyring master key) and prune repository copies of tracked files deleted locally (preserving un-exported remote additions).",
            json!({
                "repo": string_prop(REPO_DESC),
                "groups": string_array_prop(GROUPS_DESC),
                "cwd": string_prop(CWD_GROUP_DESC),
                "dry_run": bool_prop("Simulate collection without modifying repository or database"),
                "skip_encrypted": bool_prop("Skip encrypted files and vault unlocking, importing only plaintext targets")
            }),
            &[],
        ),
        tool_def(
            "dotler_export",
            "Deploy dotfiles from repository to OS paths with atomic temporary files and conflict detection.",
            json!({
                "repo": string_prop(REPO_DESC),
                "groups": string_array_prop(GROUPS_DESC),
                "cwd": string_prop(CWD_GROUP_DESC),
                "force": bool_prop("Overwrite locally modified files"),
                "dry_run": bool_prop("Simulate deployment without modifying target files or database"),
                "skip_encrypted": bool_prop("Skip encrypted files and vault unlocking, exporting only plaintext targets")
            }),
            &[],
        ),
        tool_def(
            "dotler_tidy",
            "Reconcile in-repo file formats (plain vs .e.dotler / .ee.dotler, migrating legacy .dotler.enc / .dotler.fenc / .enc / .fenc), prune repository copies of tracked files deleted locally, and clean up untracked orphans (safely keeps OS files by default).",
            json!({
                "repo": string_prop(REPO_DESC),
                "groups": string_array_prop(GROUPS_DESC),
                "cwd": string_prop(CWD_GROUP_DESC),
                "purge": bool_prop("Permanently delete orphaned files from OS filesystem (defaults to false, keeping OS files intact)"),
                "dry_run": bool_prop("Simulate tidy operations without modifying files"),
                "skip_encrypted": bool_prop("Skip encrypted files and vault unlocking, tidying only plaintext targets")
            }),
            &[],
        ),
    ]
}

fn inspect_tools() -> Vec<McpToolDefinition> {
    vec![
        tool_def(
            "dotler_git_ls",
            "Inspect remote Git dotfile repository without cloning to list available groups, target OS paths, and encryption status.",
            json!({
                "url": string_prop("Remote Git repository URL or shorthand (gh:, gl:, cb:, srht:, bb:)"),
                "branch": string_prop("Optional branch name")
            }),
            &["url"],
        ),
        tool_def(
            "dotler_vault_ls",
            "Read-only inspection of registered and working-directory repository vaults (vault_id, vault_hint, use_keyring, default_slot_set, and keyring_status) without exposing any secrets.",
            json!({ "cwd": string_prop(CWD_DISCOVERY_DESC) }),
            &[],
        ),
    ]
}

/// Returns the schema definitions for all 8 exposed MCP tools.
pub fn list_tools() -> Vec<McpToolDefinition> {
    let mut tools = Vec::with_capacity(8);
    tools.extend(read_tools());
    tools.extend(sync_tools());
    tools.extend(inspect_tools());
    tools
}
