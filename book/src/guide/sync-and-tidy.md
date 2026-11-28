# Syncing, Status & Tidy

Dotler tracks every synchronized file in a machine-local SQLite (`WAL`) ledger at `~/.config/dotler/state.db` using `BLAKE3` content hashes. This enables 3-way conflict detection, idempotent skips, and deterministic orphan cleanup without symlinks.

## 1. Validate Configuration (`dotler check`)

Run `dotler check` (optionally scoped to specific groups or subtrees) before syncing:

```sh
dotler check
dotler check shell nvim
```

`dotler check` performs a 4-stage verification:

1. Verifies that any requested group filters exist in `dotler.toml`.
2. Validates `config.toml` and `dotler.toml` syntax, `os-*` keys, path boundaries (`~` / `.`), and selection attributes (`enc`, `enc=cont`, `enc=full`, `tpl`).
3. Detects static and root-expanded cross-group target file collisions.
4. Verifies zero symlinks inside the repository, checks `.dotler.enc` / `.dotler.fenc` headers against `vault_id`, and emits a warning if a literal filename is paired with `enc=full` (since the filename remains visible in `dotler.toml`).

## 2. Inspect 3-Way Status (`dotler status`)

Compare OS files, repository files, and `~/.config/dotler/state.db`:

```sh
dotler status
dotler status shell
dotler status --json
```

Each tracked path is classified by comparing its OS `BLAKE3` hash, decrypted/rendered repository `BLAKE3` hash, and last-synced ledger hash (e.g., `Identical`, `ModifiedLocally`, `ModifiedInRepo`, `NewOnOs`, `NewInRepo`, `DeletedLocally`, `Conflict`, or `EncryptionMismatch`).

## 3. Collect & Deploy Files (`dotler import` & `dotler export`)

### Importing from OS to Repository (`import`)

```sh
# Import all active groups (shows inline preview and prompts for 'yes')
dotler import

# Import specific groups or subtrees non-interactively
dotler import shell vault -y

# Preview full file list without modifying disk or state.db
dotler import --dry-run -a
```

- **Idempotent ciphertext stability**: If an encrypted file's plaintext (after `tpl` normalization) matches the repository copy, `dotler import` skips re-encryption so `.dotler.enc` / `.dotler.fenc` files do not churn in `git diff`.
- **Conflict protection**: If a file was modified in the repository since your last sync and differs from your local OS file, pass `-f` / `--force` to overwrite the repository copy.
- **Pruning locally deleted files**: If a file previously recorded in `state.db` was deleted from your OS path while the repository copy remained unchanged, `dotler import` removes the stale copy from the repository and cleans up its ledger entry—while preserving brand-new repository files from other machines that have never been exported locally.

### Exporting from Repository to OS (`export`)

```sh
# Deploy repository files to OS target paths
dotler export

# Overwrite locally modified OS files
dotler export --force -y
```

- **Atomic writes**: Files are decrypted and `{{ $HOME }}`-rendered in memory, written to a temporary sibling file in the target directory, and atomically renamed into place while preserving Unix file permissions.
- **Conflict guard**: If an OS target file was modified locally since the last sync, `dotler export` aborts with exit code `1` before writing any conflicting changes unless `--force` (`-f`) is passed.
- **Format mismatch guard**: If you changed `enc` / `enc=full` rules in `dotler.toml` without converting existing repository files yet, `dotler export` halts and instructs you to run `dotler tidy` first.

### Interactive Preview & Confirmation Flags

All 6 mutating workflows (`import`, `export`, `tidy`, `git clone`, `git install`, `git uninstall`) share the same interactive safety controls:

- `--dry-run`: Render the preview (or JSON simulation report) with zero filesystem or `state.db` mutations.
- `-a` / `--all`: Expand every planned file in the inline terminal preview instead of summarizing long lists.
- `-y` / `--yes`: Skip the interactive `yes` confirmation prompt (required in non-TTY scripts when `--json` is not used).

## 4. Reconcile Formats & Clean Up Orphans (`dotler tidy`)

Run `dotler tidy` after editing `dotler.toml` rules, changing encryption modes, adding/removing `[<group>.<sub...>]` sections, or deleting tracked files:

```sh
# Reconcile repository formats and untrack orphans (keeps OS files on disk)
dotler tidy

# Also permanently delete orphaned files from the OS filesystem
dotler tidy --purge
```

`dotler tidy` performs four operations in a single pass:

1. **In-place format conversion**: Converts repository artifacts across plaintext, `.dotler.enc` (`enc` / `enc=cont`), and `<32-hex>.dotler.fenc` (`enc=full`) to match current `files` rules, and automatically migrates legacy `.enc` / `.fenc` archives whose `vault_id` header matches `dotler.toml`.
2. **Hierarchical group relocation**: Moves existing archives between parent groups and dotted sub-groups (`[vault]` <-> `[vault.sleep]`) when sub-groups are added or removed.
3. **Repository & directory pruning**: Removes repository files that are now excluded (`!<pattern>`) or whose previously synced OS counterparts were deleted locally, then prunes empty subdirectories bottom-up.
4. **Deterministic orphan handling (`state.db`)**: Identifies files previously deployed by Dotler that are no longer selected by `dotler.toml`:
   - **Default (`dotler tidy`)**: Safely untracks orphaned entries in `state.db` while leaving the OS files untouched on disk.
   - **Purge (`dotler tidy --purge`)**: Permanently deletes those orphaned files from the OS filesystem (never touching untracked user files or `git install` records) and prunes empty parent directories up to the group root.
   - **Project-local `.` isolation**: For groups anchored at `.` or `./...`, orphan evaluation is strictly scoped to the current working directory so files synced in other project directories are never untracked or deleted.
