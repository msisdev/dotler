---
title: CLI Commands
description: Complete reference of dotler global flags and subcommands.
---

## Global flags

Global flags can be placed before or after any subcommand:

| Flag | Description |
| :--- | :--- |
| `-j`, `--json` | Emit ANSI-free structured JSON on `stdout` and disable interactive prompts |
| `-d`, `--device <DEVICE>` | Override active device profile for Tier 1 path resolution |
| `-r`, `--repo <LABEL>` | Target a registered repository label in `~/.config/dotler/config.toml` |
| `--dry-run` | Simulate mutating operations without modifying disk or `state.db` |
| `-v`, `--verbose` | Enable verbose output |
| `-h`, `--help` | Print command or subcommand help |
| `-V`, `--version` | Print `dotler` version |

## Repository & sync commands

| Command | Description |
| :--- | :--- |
| `dotler init [--label <LABEL>] [-d <DEVICE>] [--repo-path <PATH>] [--password-stdin]` | Create `dotler.toml`, register repository/device in `config.toml`, and verify existing vault in OS keyring when `use_keyring = true` |
| `dotler check [GROUPS...]` | Validate `dotler.toml` / `config.toml` syntax, path safety, group collisions, and `.dotler.enc` / `.dotler.fenc` headers |
| `dotler status [GROUPS...] [--skip-encrypted]` | Show 3-way sync status across OS paths, repository, and `state.db` |
| `dotler import [GROUPS...] [-f\|--force] [-y\|--yes] [-a\|--all] [--skip-encrypted]` | Collect OS files into the repository and prune locally deleted tracked files |
| `dotler export [GROUPS...] [-f\|--force] [-y\|--yes] [-a\|--all] [--skip-encrypted]` | Deploy repository files to OS paths with atomic writes and conflict protection |
| `dotler tidy [GROUPS...] [--purge] [-y\|--yes] [-a\|--all] [--skip-encrypted]` | Reconcile plaintext / `.dotler.enc` / `.dotler.fenc` formats, relocate sub-groups, and untrack (or `--purge` delete) orphaned OS files |

:::note[Subtree matching]
Passing a parent group name (for example, `vault`) to `check`, `status`, `import`, `export`, `tidy`, `git clone`, `git install`, or `git uninstall` matches `vault` and all `vault.*` sub-groups.
:::

## Vault & keyring commands (`dotler vault`)

| Command | Description |
| :--- | :--- |
| `dotler vault init [--password-stdin] [--hint <HINT>]` | Create a new 2-slot vault (with 12-word recovery mnemonic), or register an existing vault passphrase in the OS keyring |
| `dotler vault ls` | List candidate repositories, `vault_id`, `vault_hint`, `use_keyring`, and OS keyring readiness |
| `dotler vault from file <REPO_OR_PATH> [--password-stdin] [--hint <HINT>]` | Import vault slots from a registered repository label or local TOML/JSON path (re-keying encrypted files if needed) |
| `dotler vault from git <URL> [--password-stdin] [--hint <HINT>]` | Import vault slots from a remote Git repository's `dotler.toml` |
| `dotler vault from url <URL> [--password-stdin] [--hint <HINT>]` | Import vault slots via HTTP(S) (`TOML` with automatic `JSON` fallback) |
| `dotler vault rotate password [--password-stdin] [--hint <HINT>]` | Rotate passphrase across matching local repositories without re-encrypting files |
| `dotler vault rotate recovery [--password-stdin]` | Reissue a new 12-word recovery mnemonic across repositories sharing `vault_id` |
| `dotler vault rotate key [--password-stdin] [--hint <HINT>]` | Generate a new master key (`vault_id`), passphrase slot, and 12-word mnemonic, re-encrypting all `.dotler.enc` / `.dotler.fenc` files |
| `dotler vault recover [--mnemonic <12_WORDS>] [--password-stdin] [--hint <HINT>]` | Unlock vault via 12-word recovery mnemonic, set a new passphrase, and issue a new recovery mnemonic |

## Remote Git commands (`dotler git`)

| Command | Description |
| :--- | :--- |
| `dotler git ls <URL> [-b\|--branch <BRANCH>]` | Inspect remote `dotler.toml` manifests, groups, target paths, and vault status |
| `dotler git clone <URL> [GROUP[:ALIAS]...] [-b <BRANCH>] [-y] [-a]` | Clone all or selected groups into local management (with optional alias renaming and cross-vault re-keying) |
| `dotler git install <URL> <GROUPS...> [-p\|--path <PATH>] [-b <BRANCH>] [-d <DEVICE>] [-y] [-a]` | Install remote groups directly to OS paths with backups in `~/.config/dotler/backups/` |
| `dotler git uninstall [GROUPS...] [-y] [-a]` | Remove `git install` files and restore original backups |

## AI & self-update commands

| Command | Description |
| :--- | :--- |
| `dotler ai` | Print one-shot markdown operational briefing and environment snapshot |
| `dotler mcp` | Start stateless `stdio` JSON-RPC 2.0 Model Context Protocol server |
| `dotler update [--check] [--version <TAG>] [-f\|--force] [-y\|--yes]` | Check for updates or atomically self-update standalone binary with `SHA-256` verification |
