---
title: JSON, MCP & Exit Codes
description: Specification for --json output envelopes, MCP tool schemas, environment variables, and process exit codes.
---

## `--json` output envelopes

Single-line JSON on `stdout`, zero ANSI escape sequences.

### Success (`exit 0`)

| Field | Type | Required |
| :--- | :--- | :--- |
| `ok` | `true` | Yes |
| `command` | `string` | Optional |
| `data` | `any` | Yes |

### Error (`exit 1`–`4`)

| Field | Type | Required |
| :--- | :--- | :--- |
| `ok` | `false` | Yes |
| `error_code` | `string` | Yes |
| `message` | `string` | Yes |
| `location` | `string` | Optional |
| `hint` | `string` | Yes |

Canonical `error_code` values:

- **Arguments & config (`exit 2`)**: `CLI_ARGS_ERROR`, `CONFIG_ERROR`, `GROUP_NOT_FOUND`, `MISSING_MANIFEST`, `INVALID_URL`, `FILE_NOT_FOUND`, `PAYLOAD_EXCEEDED`, `CONFIRMATION_REQUIRED`, `GIT_ERROR`, `UPDATE_ERROR`, `STATE_ERROR`, `LOCK_ERROR`, `IO_ERROR`
- **Sync conflicts (`exit 1`)**: `LOCAL_EDIT_CONFLICT`, `ENCRYPTION_MISMATCH`
- **Security (`exit 3`)**: `SECURITY_BLOCKED`
- **Vault, crypto & locking (`exit 2` or `exit 4`)**: `LOCK_TIMEOUT`, `VAULT_LOCKED`, `VAULT_ID_MISMATCH`, `INVALID_SECRET`, `WEAK_PASSPHRASE`, `INVALID_MNEMONIC`, `CRYPTO_ERROR`

### Examples

```json
{"ok":true,"command":"check","data":{"status":"valid","groups_checked":2}}
{"ok":false,"error_code":"CONFIG_ERROR","message":"...","location":"dotler.toml:4","hint":"..."}
```

## MCP server (`dotler mcp`)

- Transport: `stdio`, JSON-RPC 2.0, stateless.
- Lock: acquires `~/.config/dotler/dotler.lock` per tool call only.
- Unknown tool arguments: rejected (`additionalProperties: false`).

| Tool | Required | Optional Parameters |
| :--- | :--- | :--- |
| `dotler_briefing` | *(none)* | `cwd?: string` |
| `dotler_check` | *(none)* | `repo?: string`, `group?: string`, `cwd?: string` |
| `dotler_status` | *(none)* | `repo?: string`, `group?: string`, `cwd?: string`, `skip_encrypted?: bool` |
| `dotler_import` | *(none)* | `repo?: string`, `groups?: string[]`, `cwd?: string`, `dry_run?: bool`, `skip_encrypted?: bool` |
| `dotler_export` | *(none)* | `repo?: string`, `groups?: string[]`, `cwd?: string`, `force?: bool`, `dry_run?: bool`, `skip_encrypted?: bool` |
| `dotler_tidy` | *(none)* | `repo?: string`, `groups?: string[]`, `cwd?: string`, `purge?: bool`, `dry_run?: bool`, `skip_encrypted?: bool` |
| `dotler_git_ls` | `url: string` | `branch?: string` |
| `dotler_vault_ls` | *(none)* | `cwd?: string` |

### Client config example

```json title="mcp.json"
{
  "mcpServers": {
    "dotler": {
      "command": "dotler",
      "args": ["mcp"]
    }
  }
}
```

## Environment variables

| Variable | Scope | Values / Default |
| :--- | :--- | :--- |
| `DOTLER_PASSPHRASE` | Vault & sync commands | Vault passphrase (Tier 2 fallback) |
| `DOTLER_LIBC` | `update`, `install.sh` | `musl` *(default)* or `gnu` |
| `DOTLER_REPO` | `update`, `install.sh`, `install.ps1` | `owner/name` *(default: `msisdev/dotler`)* |
| `DOTLER_RELEASE_BASE_URL` | `update`, `install.sh`, `install.ps1` | `http(s)://` mirror base URL (`file://` also supported by `dotler update`; installer scripts ignore `DOTLER_VERSION` when set) |
| `DOTLER_INSTALL_DIR` | `install.sh`, `install.ps1` | Target binary dir *(default: `~/.local/bin`)* |
| `DOTLER_VERSION` | `install.sh`, `install.ps1` | Release tag *(default: `latest`)* |

## Exit codes

| Code | Category | Triggers |
| :--- | :--- | :--- |
| `0` | Success | Completed, `--dry-run`, or declined prompt |
| `1` | Sync conflict | Local/repo conflict without `--force`, or format mismatch needing `tidy` |
| `2` | Config / argument error | Invalid flags, TOML error, unknown `os-*`, invalid attribute, missing group, cross-group collision, malformed mnemonic, or I/O error |
| `3` | Security blocked | `..`, boundary/symlink escape, repo symlink, or `.git` / `~/.config/dotler` target |
| `4` | Auth / lock error | Wrong passphrase or recovery mnemonic unlock failure, `DecryptionFailed`, `PromptCancelled`, `vault_id` mismatch, missing non-interactive passphrase, or lock timeout |
