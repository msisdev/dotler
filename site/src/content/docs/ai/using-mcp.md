---
title: Using MCP
description: Connect dotler to AI clients through its built-in MCP server.
---

`dotler` includes a built-in MCP server (`dotler mcp`). You do not need a separate wrapper or plugin.

## Connect your AI tool

Add `dotler mcp` to your AI client config (Claude Desktop, Cursor, Windsurf, or any MCP client):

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

## What MCP can access

`dotler mcp` exposes 8 tools:

- **Read & check**: `dotler_briefing`, `dotler_check`, `dotler_status`, `dotler_vault_ls`, `dotler_git_ls`
- **Sync & clean**: `dotler_import`, `dotler_export`, `dotler_tidy`

While idle, `dotler mcp` holds no lock. It takes `~/.config/dotler/dotler.lock` only while a tool call is running, so you can keep using `dotler` in your terminal at the same time.

## Project folder and plain-file options

- **`cwd`**: Some clients start MCP servers from a global folder. Passing `cwd` lets `dotler` find the nearest `dotler.toml` and resolve `.` project-local groups accurately.
- **`skip_encrypted`**: Set `skip_encrypted: true` to inspect, sync, or tidy plain files in a mixed repo without unlocking the vault.

See [JSON, MCP & Exit Codes](/dotler/spec/mcp-and-json/) for the full parameter table.
