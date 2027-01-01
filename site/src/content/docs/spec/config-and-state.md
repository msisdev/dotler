---
title: config.toml & Local Files
description: Specification for ~/.config/dotler/config.toml, repository lookup order, local files, and sync status values.
---

## `~/.config/dotler/config.toml`

| Key | Type | Default | Constraints |
| :--- | :--- | :--- | :--- |
| `default_devices` | `string[]` | `[]` | Priority-ordered Tier 1 device names |
| `default_repo` | `string` | *(none)* | Must match a key in `[repos]` |
| `use_keyring` | `bool` | `true` | `false` disables all OS keyring reads/writes |
| `[repos].<label>` | `string` | *(none)* | Label: `[A-Za-z0-9_-]+`; path must be inside `~` |

Unknown fields are rejected.

### Example

```toml title="~/.config/dotler/config.toml"
default_devices = ["laptop", "default"]
default_repo = "dotfiles"
use_keyring = true

[repos]
dotfiles = "~/dotfiles"
work = "~/work-dotfiles"
```

## Active repository lookup order

1. `-r <label>` / `--repo <label>`
2. Nearest `dotler.toml` in `cwd` or an ancestor directory
3. `default_repo` in `~/.config/dotler/config.toml`
4. Sole entry in `[repos]` (when count == 1)

## Local files (`~/.config/dotler/`)

Data files are created lazily on first write; `dotler.lock` is acquired per CLI command and MCP tool call:

| Path | Format | Created By | Purpose |
| :--- | :--- | :--- | :--- |
| `config.toml` | TOML | `init`, `git clone` | Local devices, repos, `use_keyring` |
| `state.db` | SQLite (`WAL`) | `import`, `export`, `tidy`, `git install` | `BLAKE3` 3-way sync & install ledger |
| `backups/` | Files | `git install` | Pre-overwrite OS file snapshots |
| `dotler.lock` | Lock file | CLI commands (except `mcp` startup) & MCP `tools/call` | Cross-process exclusive lock |

## Sync status values (`FileSyncStatus`)

| Status | Meaning |
| :--- | :--- |
| `Synced` | OS hash == repo hash |
| `ModifiedLocally` | OS changed since `state.db` (repo unchanged), or new untracked OS-only file (`db_hash = None`) |
| `ModifiedInRepo` | Repo changed since `state.db` (OS unchanged), or new untracked repo-only file (`db_hash = None`) |
| `Conflict` | Both OS and repo differ from `state.db` and each other (or both exist with different hashes when untracked) |
| `MissingLocally` | Previously tracked in `state.db` and absent on OS (whether present or absent in repo) |
| `MissingInRepo` | Previously tracked in `state.db` and present on OS but absent in repo, or literal file rule missing on both sides |
| `EncryptionMismatch` | Repo format does not match current `+` / `+e` / `+ee` rule (or uses a legacy `.dotler.enc` / `.dotler.fenc` / `.enc` / `.fenc` suffix) |
| `Orphaned` | Recorded in `state.db`, no longer matched by `dotler.toml` |
