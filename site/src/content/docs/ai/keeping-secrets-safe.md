---
title: Keeping Secrets Safe
description: How dotler keeps your passwords and files safe when an AI is running commands.
---

Letting an AI manage your dotfiles should not put your passwords or system files at risk. `dotler` enforces these limits in the tool itself, not just in instructions.

## Your password stays in your terminal

- Password and recovery commands (`vault init`, `vault from`, `vault rotate`, `vault recover`) are not exposed in MCP.
- No MCP tool accepts or returns a passphrase or a 12-word recovery phrase.
- When a vault needs a password, you type it in your own terminal. The AI never sees it.

## Working around locked files

An AI can check whether a vault is unlocked without touching any secrets:

```sh
dotler vault ls --json
```

This only reports status labels like `vault_slot`, `locked`, or `disabled`.

- If your vault is locked, the AI can ask you to unlock it in your terminal.
- If you only want to sync plain files right now, the AI can pass `--skip-encrypted` (or `skip_encrypted: true` in MCP). Plaintext groups work without unlocking the vault at all.

## Built-in file guards

Even if an AI writes a bad rule in `dotler.toml`, `dotler` stops before writing to disk:

- **Path limits**: Rules cannot escape `~` (for home groups) or `.` (for project groups). `..`, backslashes, `.git`, and `~/.config/dotler` are blocked.
- **No symlinks in repo**: Symlinks inside your dotfile repository are rejected.
- **Conflict guard**: `dotler export` stops instead of overwriting files you edited locally, unless `--force` is given.
- **Safe cleanup**: `dotler tidy` leaves your OS files on disk by default. It only deletes orphaned OS files when `--purge` is passed.
- **Locking**: CLI and MCP commands share `~/.config/dotler/dotler.lock` so concurrent runs wait their turn.
