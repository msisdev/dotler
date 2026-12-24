---
title: How AI Learns dotler
description: How AI coding tools pick up dotler on their own and connect through MCP.
---

You do not need to paste docs or explain `dotler.toml` to your AI assistant. `dotler` is set up so an AI can figure out your environment and rules by itself.

## A hint right inside `dotler.toml`

Every `dotler.toml` created by `dotler init` starts with a short banner:

```toml title="dotler.toml"
#       _       _   _
#    __| | ___ | |_| | ___ _ __
#   / _` |/ _ \| __| |/ _ \ '__|   https://msisdev.github.io/dotler/
#  | (_| | (_) | |_| |  __/ |      AI Hint: Run 'dotler ai'
#   \__,_|\___/ \__|_|\___|_|
# ──────────────────────────────────────────────────────────────────
```

When an AI opens your dotfiles repo, it sees that comment first and runs `dotler ai`. `dotler init` prints the same hint when you set up a repo.

## One command gives the full picture (`dotler ai`)

Running `dotler ai` prints everything the AI needs in one output:

- Your current OS and matching `os-*` keys.
- Your device names and registered dotfile folders.
- Whether your OS keyring is enabled and ready (without showing any passwords).
- The `dotler.toml` rules, safe command order, and security limits.

Because this snapshot is generated live on your machine, the AI does not have to guess your OS, paths, or syntax.

## Connect with MCP

`dotler` also ships with a built-in MCP server (`dotler mcp`). Add it to Claude Desktop, Cursor, Windsurf, or any MCP client:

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

See [JSON, MCP & Exit Codes](/dotler/spec/mcp-and-json/) for the exposed tools and parameters.
