# AI Support

Dotler treats AI coding agents as first-class operators alongside human terminal users through three layers:

1. **Self-Describing Briefing (`dotler ai`)**: `dotler init` prints an onboarding hint and embeds a top-of-file banner in `dotler.toml` instructing AI agents to run `dotler ai` first. `dotler ai` outputs a one-shot operational manual containing the active OS/distro keys, `default_devices`, registered repositories, `use_keyring` / `keyring_ready` status, `dotler.toml` syntax, and security rules—without exposing any secret material.
2. **Structured Non-Interactive CLI (`--json` & `--dry-run`)**: Every command supports `--json` (ANSI-free structured JSON on `stdout`), `--dry-run` simulation, and deterministic exit codes (`0`–`4`; see [CLI & Exit Codes](../reference/cli.md#exit-codes)).
3. **Built-in MCP Server (`dotler mcp`)**: Exposes 7 stateless `stdio` JSON-RPC 2.0 tools serialized safely via `~/.config/dotler/dotler.lock`.

## Recommended Agent Execution Loop

AI agents operating via CLI or MCP should follow the 5-step deterministic workflow:

1. Inspect or edit `dotler.toml` and target files.
2. Validate configuration and path safety: `dotler check --json`
3. Reconcile in-repo formats and clean up orphans: `dotler tidy --json` (pass `--purge` only when explicitly asked to delete orphaned OS files)
4. Simulate changes without disk mutation: `dotler import --dry-run --json` or `dotler export --dry-run --json`
5. Apply synchronized changes: `dotler import --json` or `dotler export --json`

## Structured JSON Envelopes

When `--json` (`-j`) is passed, `dotler` suppresses interactive TUI prompts and emits a single JSON line to `stdout`:

```json
// Success (exit code 0)
{"ok":true,"command":"check","data":{"status":"valid","groups_checked":2}}

// Error (exit codes 1–4)
{"ok":false,"error_code":"INVALID_ATTRIBUTE","message":"...","location":"dotler.toml:4","hint":"..."}
```

## MCP Server Configuration

Add `dotler mcp` to your AI client configuration (e.g., Claude Desktop, Cursor, Windsurf, or Antigravity):

```json
{
  "mcpServers": {
    "dotler": {
      "command": "dotler",
      "args": ["mcp"]
    }
  }
}
```

### Exposed MCP Tools

`dotler mcp` remains lock-free while idle and acquires `~/.config/dotler/dotler.lock` only for the duration of each tool call:

| Tool | Parameters | Description |
| :--- | :--- | :--- |
| `dotler_briefing` | *(none)* | Return the full `dotler ai` briefing and live environment snapshot |
| `dotler_check` | `repo?`, `group?` | Validate `dotler.toml` / `config.toml`, path safety, and group collisions |
| `dotler_status` | `repo?`, `group?` | Compute 3-way sync status across OS paths, repository, and `state.db` |
| `dotler_import` | `repo?`, `groups?`, `dry_run?` | Import OS files into the repository and prune locally deleted tracked files |
| `dotler_export` | `repo?`, `groups?`, `force?`, `dry_run?` | Deploy repository files to OS paths with conflict protection |
| `dotler_tidy` | `repo?`, `groups?`, `purge?`, `dry_run?` | Reconcile plain / `.dotler.enc` / `.dotler.fenc` formats and clean orphans (`purge: false` by default) |
| `dotler_git_ls` | `url`, `branch?` | Inspect remote Git repository manifests, groups, and vault status |

## Security Guardrails (Zero Secret Leakage)

- **No Secrets in Agent Context**: MCP tool schemas intentionally exclude `vault` commands and never accept passphrases or 12-word recovery mnemonics. Agents must **never** ask users for passphrases/mnemonics in chat or invoke `vault init`, `vault from`, `vault rotate`, or `vault recover` inside an agent shell.
- **Safe Keyring Inspection**: Agents can run `dotler vault ls --json` safely to inspect `vault_id`, `vault_hint`, `use_keyring`, and per-repository `keyring_status` (`vault_slot`, `default_fallback`, `mismatch`, `locked`, `no_vault`, `disabled`, `missing_repo`).
  - When `use_keyring` is `true` and `keyring_status` is `locked` or `mismatch`, ask the user to run `dotler vault init` once in their own terminal.
  - When `use_keyring` is `false` (`keyring_status` is `disabled`), OS keyring storage is intentionally turned off—ask the user to run encrypted commands in their terminal or with `DOTLER_PASSPHRASE` set rather than running `dotler vault init`.
