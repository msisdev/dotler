---
title: How AI Learns dotler
description: How AI coding tools pick up dotler on their own without manual prompts.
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
```

When an AI opens your dotfiles repo, it sees that comment first and runs `dotler ai`. `dotler init` prints the same hint when you set up a repo.

## One command gives the full picture (`dotler ai`)

Running `dotler ai` prints everything the AI needs in one output:

- Your current OS and matching `os-*` keys (for example, `os-ubuntu` and `os-nux`).
- Your device names and registered dotfile folders.
- Whether your OS keyring is enabled and ready (without showing any passwords).
- The `dotler.toml` rules, safe command order, and security limits.

Because this snapshot is generated live on your machine, the AI does not have to guess your OS, paths, or syntax.

## Check first, write second

AI tools do not have to hope a change works. `dotler` gives them a safe way to check before touching disk:

1. Edit `dotler.toml` or your dotfiles.
2. Run `dotler check --json` to catch syntax errors, bad paths, or overlapping groups.
3. Run `dotler tidy --json` if rules or encryption modes changed.
4. Run `--dry-run --json` to preview what would change without writing anything.
5. Run `dotler import --json` or `dotler export --json` to apply.

When something is wrong, `--json` returns a plain error code, file location, and a hint telling the AI how to fix it:

```json
{"ok":false,"error_code":"INVALID_ATTRIBUTE","message":"...","location":"dotler.toml:4","hint":"..."}
```

See [JSON, MCP & Exit Codes](/dotler/spec/mcp-and-json/) for the exact fields and exit codes.
