---
title: MCP Server
description: Connect AI clients to dotler's built-in stdio Model Context Protocol server.
---

`dotler mcp` runs a stateless `stdio` JSON-RPC 2.0 Model Context Protocol server.

It holds no lock while idle and acquires `~/.config/dotler/dotler.lock` only for the duration of each tool call, so CLI commands and MCP calls serialize safely.

## Client configuration

Add `dotler mcp` to your AI client configuration (for example, Claude Desktop, Cursor, Windsurf, or Antigravity):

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

## Available tools

| Tool | Parameters | Description |
| :--- | :--- | :--- |
| `dotler_briefing` | `cwd?` | Return the `dotler ai` briefing and live environment snapshot |
| `dotler_check` | `repo?`, `group?`, `cwd?` | Validate `dotler.toml` / `config.toml`, path safety, group collisions, and non-fatal `warnings` |
| `dotler_status` | `repo?`, `group?`, `cwd?`, `skip_encrypted?` | Compute 3-way sync status across OS paths, repository, and `state.db` |
| `dotler_import` | `repo?`, `groups?`, `cwd?`, `dry_run?`, `skip_encrypted?` | Import OS files into the repository and prune locally deleted tracked files |
| `dotler_export` | `repo?`, `groups?`, `cwd?`, `force?`, `dry_run?`, `skip_encrypted?` | Deploy repository files to OS paths with conflict protection |
| `dotler_tidy` | `repo?`, `groups?`, `cwd?`, `purge?`, `dry_run?`, `skip_encrypted?` | Reconcile plaintext / `.dotler.enc` / `.dotler.fenc` formats and clean orphans (`purge: false` by default) |
| `dotler_git_ls` | `url`, `branch?` | Inspect remote Git repository manifests, groups, and vault status |
| `dotler_vault_ls` | `cwd?` | Read-only inspection of repository vaults and OS keyring readiness without exposing secrets |

## Notes on `cwd` and `skip_encrypted`

- **Working directory (`cwd`)**: When an IDE or client spawns `dotler mcp` from a global directory, pass `cwd` so `.` / `./...` project-local groups and ancestor `dotler.toml` manifests resolve accurately.
- **Plaintext-only mode (`skip_encrypted`)**: Filtering `groups` to plaintext-only groups skips vault unlocking automatically. Pass `skip_encrypted: true` to inspect, sync, or tidy plaintext files in a mixed repository without unlocking the vault.
