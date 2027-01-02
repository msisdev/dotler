---
title: config.toml & Local Files
description: Specification for ~/.config/dotler/config.toml, per-OS paths, lifecycle, repository lookup order, local files, and sync status values.
---

`dotler` separates shared repository rules from machine-local settings:

| File | Scope | Shared in Git? | Purpose |
| :--- | :--- | :--- | :--- |
| `<repo>/dotler.toml` | Per repository | Yes | Groups, target paths, selection rules, and vault slots ([`dotler.toml` Spec](/dotler/spec/dotler-toml/)) |
| `~/.config/dotler/config.toml` | Per machine / OS | No | Local device profiles, registered repository paths, and OS keyring toggle |

`~/.config/dotler/` is hard-blocked from tracking in `dotler.toml` (violations fail with exit code `3`) so machine-local config, state, backups, and locks are never synced into a repository.

## Location across OSes

`dotler` always resolves its local directory as `<home>/.config/dotler/`:

| OS | Resolved Path |
| :--- | :--- |
| Linux / BSD | `$HOME/.config/dotler/config.toml` |
| macOS | `/Users/<user>/.config/dotler/config.toml` |
| Windows | `%USERPROFILE%\.config\dotler\config.toml` |

This path is fixed across platforms: `dotler` does **not** use `$XDG_CONFIG_HOME`, `~/Library/Application Support`, `%APPDATA%`, or `%LOCALAPPDATA%`.

## `~/.config/dotler/config.toml`

| Key | Type | Default | Constraints |
| :--- | :--- | :--- | :--- |
| `default_devices` | `string[]` | `[]` | Priority-ordered Tier 1 device names; non-empty, unique, no whitespace, `/`, or `\`, cannot start with `os-`, cannot be `files` or `vault` |
| `default_repo` | `string` | *(none)* | Must match an existing key in `[repos]` |
| `use_keyring` | `bool` | `true` | `false` disables all OS keyring reads and writes (see [Vault & Encryption Spec](/dotler/spec/vault/)) |
| `[repos].<label>` | `string` | *(none)* | Label: `[A-Za-z0-9_-]+`; path must start with `~` or `~/` and pass lexical path security checks (no `..`, `\`, `$VAR`, `%VAR%`, `.git`, or `~/.config/dotler`) |

- Unknown fields are rejected (exit code `2`).
- If `config.toml` does not exist yet, `dotler` runs with the defaults above (`default_devices = []`, `default_repo = None`, `use_keyring = true`, empty `[repos]`).
- When registering a repository via `dotler init` or `dotler git clone`, `dotler` also resolves symlinks canonically and rejects paths that escape `~`.

### Example

```toml title="~/.config/dotler/config.toml"
default_devices = ["laptop", "default"]
default_repo = "dotfiles"
use_keyring = true

[repos]
dotfiles = "~/dotfiles"
work = "~/work-dotfiles"
```

## Lifecycle & manual editing

- **`dotler init`**: Registers `<label> = "~/..."` in `[repos]`, sets `default_repo` only if it is currently unset, and appends `--device` / `-d` (default `"default"`) to the end of `default_devices` if not already present.
- **`dotler git clone`**: Registers the cloned directory in `[repos]`, sets `default_repo` only if currently unset, and adds `"default"` to `default_devices` only if `default_devices` is empty.
- **Manual edits**: There are no separate CLI subcommands to unregister a repository, change `default_repo`, reorder `default_devices`, or toggle `use_keyring`. Edit `~/.config/dotler/config.toml` directly (for example, set `use_keyring = false` on headless servers or CI).
- **Editing caveats**:
  - If you delete a key from `[repos]`, also update or remove `default_repo` when it points to that label; a dangling `default_repo` fails validation.
  - Subsequent `dotler init` or `dotler git clone` runs rewrite `config.toml` atomically with standard generated comments, so custom comments are not preserved.

## Active repository lookup order

1. `-r <label>` / `--repo <label>`
2. Nearest `dotler.toml` in `cwd` or an ancestor directory
3. `default_repo` in `~/.config/dotler/config.toml`
4. Sole entry in `[repos]` (when count == 1)

- Step 2 works even when the repository is not registered in `[repos]` or `config.toml` does not exist yet.
- Outside a repository directory with `-r` omitted, an empty `[repos]` table fails as unconfigured, and 2 or more entries without `default_repo` fail as ambiguous.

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
