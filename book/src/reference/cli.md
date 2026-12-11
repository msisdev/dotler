# CLI & Exit Codes

## Global Flags

Global flags may be placed before or after any subcommand:

| Flag | Description |
| :--- | :--- |
| `-j`, `--json` | Emit structured, ANSI-free JSON on `stdout` and disable interactive prompts |
| `-d`, `--device <DEVICE>` | Override active device profile for Tier 1 target path resolution |
| `-r`, `--repo <LABEL>` | Target a specific repository label registered in `~/.config/dotler/config.toml` |
| `--dry-run` | Simulate mutating operations without modifying files or `state.db` |
| `-v`, `--verbose` | Enable verbose output |
| `-h`, `--help` | Print command or subcommand help |
| `-V`, `--version` | Print `dotler` version |

---

## Commands Overview

### Repository & Sync Commands

| Command | Description |
| :--- | :--- |
| `dotler init [--label <LABEL>] [-d <DEVICE>] [--repo-path <PATH>] [--password-stdin]` | Initialize `dotler.toml`, register repository/device in `config.toml`, and verify existing vault in OS keyring when `use_keyring = true` |
| `dotler check [GROUPS...]` | Validate `dotler.toml` / `config.toml` syntax, path security, cross-group collisions, and `.dotler.enc` / `.dotler.fenc` headers |
| `dotler status [GROUPS...] [--skip-encrypted]` | Display 3-way synchronization status across OS paths, repository, and `state.db` |
| `dotler import [GROUPS...] [-f\|--force] [-y\|--yes] [-a\|--all] [--skip-encrypted]` | Collect OS files into the repository and prune locally deleted tracked files |
| `dotler export [GROUPS...] [-f\|--force] [-y\|--yes] [-a\|--all] [--skip-encrypted]` | Deploy repository files to OS paths with atomic writes and conflict protection |
| `dotler tidy [GROUPS...] [--purge] [-y\|--yes] [-a\|--all] [--skip-encrypted]` | Reconcile plain / `.dotler.enc` / `.dotler.fenc` formats, relocate sub-groups, and untrack (or `--purge` delete) orphaned OS files |

> Passing a parent group name (e.g., `vault`) to `check`, `status`, `import`, `export`, `tidy`, `git clone`, `git install`, or `git uninstall` automatically matches `vault` and all `vault.*` dotted sub-groups.

### Vault & Keyring Commands (`dotler vault`)

| Command | Description |
| :--- | :--- |
| `dotler vault init [--password-stdin] [--hint <HINT>]` | Initialize a new 2-slot vault (printing a 12-word recovery mnemonic), or register an existing vault's passphrase in the OS keyring |
| `dotler vault ls` | List candidate repositories, `vault_id`, `vault_hint`, `use_keyring`, and OS keyring readiness status |
| `dotler vault from file <REPO_OR_PATH> [--password-stdin] [--hint <HINT>]` | Import vault slots from a registered repository label or local TOML/JSON path (re-keying existing encrypted files if needed) |
| `dotler vault from git <URL> [--password-stdin] [--hint <HINT>]` | Import vault slots from a remote Git repository `dotler.toml` |
| `dotler vault from url <URL> [--password-stdin] [--hint <HINT>]` | Import vault slots over HTTP(S) (`TOML` with automatic `JSON` fallback) |
| `dotler vault rotate password [--password-stdin] [--hint <HINT>]` | Rotate passphrase across matching local repositories without re-encrypting files |
| `dotler vault rotate recovery [--password-stdin]` | Reissue a new 12-word recovery mnemonic across repositories sharing `vault_id` without re-encrypting files |
| `dotler vault rotate key [--password-stdin] [--hint <HINT>]` | Generate a new master `VaultKey` (`vault_id`), passphrase slot, and 12-word mnemonic, re-encrypting all `.dotler.enc` / `.dotler.fenc` files |
| `dotler vault recover [--mnemonic <12_WORDS>] [--password-stdin] [--hint <HINT>]` | Unlock vault via 12-word recovery mnemonic, set a new passphrase, and rotate `recovery_slot` to a fresh 12-word mnemonic |

### Remote Git Commands (`dotler git`)

| Command | Description |
| :--- | :--- |
| `dotler git ls <URL> [-b\|--branch <BRANCH>]` | Inspect remote `dotler.toml` manifests, groups, target paths, and vault status |
| `dotler git clone <URL> [GROUP[:ALIAS]...] [-b <BRANCH>] [-d <DEVICE>] [-y] [-a]` | Clone all or selected groups into local management (with optional alias renaming and cross-vault re-keying) |
| `dotler git install <URL> <GROUPS...> [-p\|--path <PATH>] [-b <BRANCH>] [-d <DEVICE>] [-y] [-a]` | Install remote groups directly to OS paths with write-ahead backups in `~/.config/dotler/backups/` |
| `dotler git uninstall [GROUPS...] [-y] [-a]` | Remove `git install` files and atomically restore original backups |

### AI & Self-Update Commands

| Command | Description |
| :--- | :--- |
| `dotler ai` | Print one-shot markdown operational briefing and environment snapshot for AI coding agents |
| `dotler mcp` | Start stateless `stdio` JSON-RPC 2.0 Model Context Protocol (`MCP`) server |
| `dotler update [--check] [--version <TAG>] [-f\|--force] [-y\|--yes]` | Check for updates or atomically self-update standalone binary with `SHA-256` verification |

---

## Environment Variables

| Variable | Used By | Description |
| :--- | :--- | :--- |
| `DOTLER_PASSPHRASE` | Vault & sync commands | Non-interactive vault passphrase fallback (Tier 2 after OS keyring, or primary non-interactive source when `use_keyring = false`) |
| `DOTLER_LIBC` | `update`, `install.sh` | Linux prebuilt binary C library variant: `musl` (default) or `gnu` |
| `DOTLER_REPO` | `update`, `install.sh`, `install.ps1` | Override GitHub release repository `owner/name` (default: `msisdev/dotler`) |
| `DOTLER_RELEASE_BASE_URL` | `update`, `install.sh`, `install.ps1` | Custom HTTP(S) or `file://` mirror URL for release metadata and archives |
| `DOTLER_INSTALL_DIR` | `install.sh`, `install.ps1` | Custom binary installation directory (default: `~/.local/bin`) |
| `DOTLER_VERSION` | `install.sh`, `install.ps1` | Specific release tag to install (default: `latest`) |

---

## Exit Codes

Dotler returns deterministic exit codes across all CLI commands for reliable shell scripting and AI agent automation:

| Exit Code | Category | Typical Triggers |
| :--- | :--- | :--- |
| `0` | **Success** | Command completed (including `--dry-run` or user-declined interactive confirmation) |
| `1` | **Sync Conflict** | Target OS or repository file modified since last sync without `--force`, or format mismatch requiring `dotler tidy` |
| `2` | **Config / Argument Error** | Invalid CLI flags, `TOML` syntax error, unknown `os-*` key, invalid selection attribute, missing group, or I/O failure |
| `3` | **Security Blocked** | Path traversal (`..`), boundary/symlink escape, symlink inside repository, `.git` / `~/.config/dotler` target, or cross-group collision |
| `4` | **Auth / Lock Error** | Wrong passphrase or recovery mnemonic, `vault_id` mismatch, missing passphrase in non-interactive mode, or `dotler.lock` timeout |
