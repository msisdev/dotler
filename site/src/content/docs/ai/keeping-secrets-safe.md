---
title: Keeping Secrets Safe
description: How dotler keeps your passwords and files safe when an AI is running commands.
---

Letting an AI manage your dotfiles should not put your passwords or system files at risk. `dotler` enforces these limits in the tool itself, not just in instructions.

## Your password stays in your terminal

- Password and recovery commands are not exposed in MCP.
- No MCP tool accepts or returns a passphrase or a 12-word recovery phrase.
- When a vault needs a password, you type it in your own terminal. The AI never sees it.

## Working around locked files

- An AI can check whether a vault is locked without touching any secrets, and ask you to unlock it in your terminal.
- If you only want to sync plain files right now, the AI can skip encrypted files and work on plaintext files without unlocking the vault.

## Built-in file guards

Even if an AI writes a bad rule in `dotler.toml`, `dotler` stops before writing to disk:

- **Path limits**: Rules cannot escape `~` (home groups) or `.` (project groups), or touch `.git` or `~/.config/dotler`.
- **Conflict guard**: `dotler export` stops instead of overwriting files you edited locally, unless `--force` is given.
- **Safe cleanup**: `dotler tidy` leaves your OS files on disk by default. It only deletes orphaned OS files when `--purge` is passed.
