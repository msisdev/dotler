---
title: Syncing, Status & Tidy
description: Validate configs, inspect 3-way sync state, import/export files, and reconcile formats or orphans with tidy.
---

`dotler` records every synced file in `~/.config/dotler/state.db` (SQLite `WAL`) using `BLAKE3` hashes. This allows 3-way conflict detection, idempotent skips, and orphan cleanup without symlinks.

## Validate configuration (`dotler check`)

Run `dotler check` (optionally filtered by group or subtree) before syncing:

```sh
dotler check
dotler check shell nvim
```

`dotler check` runs four checks:

1. Confirms requested group filters exist in `dotler.toml`.
2. Validates `config.toml` and `dotler.toml` syntax, `os-*` keys, path boundaries (`~` / `.`), and rule attributes (`enc`, `enc=cont`, `enc=full`, `tpl`).
3. Detects static and expanded cross-group target file collisions.
4. Verifies there are no symlinks in the repository, validates `.dotler.enc` / `.dotler.fenc` headers against `vault_id`, and warns if a literal filename is paired with `enc=full` (since the filename stays visible in `dotler.toml`).

## Inspect 3-way status (`dotler status`)

Compare OS files, repository files, and `~/.config/dotler/state.db`:

```sh
dotler status
dotler status shell
dotler status --skip-encrypted
dotler status --json
```

Each tracked file is classified by comparing its OS `BLAKE3` hash, decrypted/rendered repository `BLAKE3` hash, and last-synced ledger hash (`Identical`, `ModifiedLocally`, `ModifiedInRepo`, `NewOnOs`, `NewInRepo`, `DeletedLocally`, `Conflict`, or `EncryptionMismatch`).

## Import and export

### Import from OS to repository (`dotler import`)

```sh
# Import all active groups (shows preview and prompts for 'yes')
dotler import

# Import specific groups or subtrees without prompting
dotler import shell vault -y

# Preview full file list without writing to disk or state.db
dotler import --dry-run -a

# Sync only plaintext files without unlocking the vault
dotler import --skip-encrypted
```

- **Stable ciphertext**: If an encrypted file's plaintext (after `tpl` normalization) matches the repository copy, `dotler import` skips re-encryption so `.dotler.enc` / `.dotler.fenc` files do not churn in `git diff`.
- **Conflict protection**: If a file changed in the repository since your last sync and differs from the OS file, pass `-f` / `--force` to overwrite the repository copy.
- **Deleted local files**: If a file recorded in `state.db` was deleted on your OS while the repository copy stayed unchanged, `dotler import` removes the stale repository copy and its ledger entry. Files newly pulled from another machine that have never been exported locally are kept.

### Export from repository to OS (`dotler export`)

```sh
# Deploy repository files to OS target paths
dotler export

# Overwrite locally modified OS files
dotler export --force -y
```

- **Atomic writes**: Files are decrypted and `{{ $HOME }}`-rendered in memory, written to a sibling temp file, and renamed into place while preserving Unix permissions.
- **Conflict guard**: If an OS target file was modified locally since the last sync, `dotler export` stops with exit code `1` before writing conflicting changes unless `-f` / `--force` is passed.
- **Format mismatch guard**: If you changed `enc` / `enc=full` rules in `dotler.toml` without converting existing repository files yet, `dotler export` stops and asks you to run `dotler tidy` first.

### Shared preview and confirmation flags

All six mutating commands (`import`, `export`, `tidy`, `git clone`, `git install`, `git uninstall`) share these flags:

| Flag | Behavior |
| :--- | :--- |
| `--dry-run` | Show the preview (or JSON report) without modifying files or `state.db` |
| `-a`, `--all` | Expand every planned file in the terminal preview instead of summarizing |
| `-y`, `--yes` | Skip the interactive `yes` prompt (required in non-TTY scripts without `--json`) |

## Reconcile formats and orphans (`dotler tidy`)

Run `dotler tidy` after changing `enc` / `enc=full` / `tpl` rules, adding or removing `[<group>.<sub...>]` sub-groups, or removing files from `dotler.toml`:

```sh
# Reconcile repository formats and untrack orphans (keeps OS files on disk)
dotler tidy

# Also permanently delete orphaned files from the OS filesystem
dotler tidy --purge
```

`dotler tidy` performs four actions in one pass:

1. **In-place format conversion**: Converts repository files between plaintext, `.dotler.enc`, and `<32-hex>.dotler.fenc` to match current rules, and migrates legacy `.enc` / `.fenc` files whose `vault_id` matches `dotler.toml`.
2. **Sub-group relocation**: Moves existing archives between parent groups and dotted sub-groups (`[vault]` <-> `[vault.sleep]`) when sub-groups are added or removed.
3. **Repository pruning**: Removes repository files that are now excluded (`!<pattern>`) or deleted locally, then removes empty subdirectories bottom-up.
4. **Orphan handling (`state.db`)**:
   - **Default (`dotler tidy`)**: Untracks orphaned entries in `state.db` while leaving OS files untouched.
   - **Purge (`dotler tidy --purge`)**: Deletes those orphaned files from the OS (never touching untracked files or `git install` records) and prunes empty parent directories up to the group root.
   - **Project-local `.` isolation**: For `.` / `./...` groups, orphan evaluation is scoped strictly to the current working directory so other projects are unaffected.
