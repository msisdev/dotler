---
title: AI Agent Workflow
description: Use dotler ai briefings, structured JSON output, dry-run mode, and secret-safe guardrails with AI coding agents.
---

`dotler` exposes three interfaces for AI coding agents alongside normal terminal use:

1. **One-shot briefing (`dotler ai`)**: Outputs an operational manual containing the current OS/distro keys, `default_devices`, registered repositories, `use_keyring` / `keyring_ready` status, `dotler.toml` syntax, and security rules — without exposing any secrets. `dotler init` also adds a short hint comment at the top of `dotler.toml` telling agents to run `dotler ai`.
2. **Structured CLI (`--json` & `--dry-run`)**: Every command supports `--json` (ANSI-free single-line JSON on `stdout`), `--dry-run`, and fixed exit codes (`0`–`4`).
3. **Built-in MCP server (`dotler mcp`)**: Exposes 8 stateless `stdio` JSON-RPC 2.0 tools serialized through `~/.config/dotler/dotler.lock`. See [MCP Server](/dotler/ai/mcp-server/).

## Recommended agent workflow

Agents operating via CLI or MCP should run changes in five steps:

1. Inspect or edit `dotler.toml` and target files.
2. Validate config and path safety: `dotler check --json`
3. Reconcile repository formats and orphans: `dotler tidy --json` (pass `--purge` only when explicitly asked to delete orphaned OS files).
4. Simulate without writing: `dotler import --dry-run --json` or `dotler export --dry-run --json`
5. Apply changes: `dotler import --json` or `dotler export --json`

## Structured JSON output

When `-j` / `--json` is passed, `dotler` disables interactive prompts and writes one JSON object to `stdout`:

```json
// Success (exit code 0)
{"ok":true,"command":"check","data":{"status":"valid","groups_checked":2}}

// Error (exit codes 1–4)
{"ok":false,"error_code":"INVALID_ATTRIBUTE","message":"...","location":"dotler.toml:4","hint":"..."}
```

See [Environment & Exit Codes](/dotler/reference/env-and-exit-codes/#exit-codes) for all exit code categories.

## Security guardrails

- **No secrets in agent context**: MCP schemas omit mutating `vault` commands and never accept or return passphrases or 12-word recovery mnemonics. Agents should never ask for passphrases/mnemonics in chat or run `vault init`, `vault from`, `vault rotate`, or `vault recover`.
- **Safe keyring inspection**: Agents can run `dotler vault ls --json` or MCP `dotler_vault_ls` to check `vault_id`, `vault_hint`, `use_keyring`, and per-repository `keyring_status` (`vault_slot`, `default_fallback`, `mismatch`, `locked`, `no_vault`, `disabled`, `missing_repo`).
  - If `use_keyring` is `true` and `keyring_status` is `locked` or `mismatch`, ask the user to run `dotler vault init` once in their terminal — or pass `--skip-encrypted` (`skip_encrypted: true`) when only plaintext files need syncing.
  - If `use_keyring` is `false` (`disabled`), ask the user to run encrypted commands in their own terminal (or with `DOTLER_PASSPHRASE`), or pass `--skip-encrypted` (`skip_encrypted: true`) for plaintext-only operations.
