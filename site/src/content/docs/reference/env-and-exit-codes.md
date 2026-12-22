---
title: Environment & Exit Codes
description: Environment variables recognized by dotler and its installers, plus deterministic CLI exit codes.
---

## Environment variables

| Variable | Used By | Description |
| :--- | :--- | :--- |
| `DOTLER_PASSPHRASE` | Vault & sync commands | Non-interactive vault passphrase fallback (Tier 2 after OS keyring, or primary non-interactive source when `use_keyring = false`) |
| `DOTLER_LIBC` | `update`, `install.sh` | Linux prebuilt binary C library variant: `musl` (default) or `gnu` |
| `DOTLER_REPO` | `update`, `install.sh`, `install.ps1` | Override GitHub release repository `owner/name` (default: `msisdev/dotler`) |
| `DOTLER_RELEASE_BASE_URL` | `update`, `install.sh`, `install.ps1` | Custom HTTP(S) or `file://` mirror URL for release metadata and archives |
| `DOTLER_INSTALL_DIR` | `install.sh`, `install.ps1` | Custom binary installation directory (default: `~/.local/bin`) |
| `DOTLER_VERSION` | `install.sh`, `install.ps1` | Specific release tag to install (default: `latest`) |

## Exit codes

`dotler` returns fixed exit codes across all commands for shell scripts and AI agents:

| Exit Code | Category | Typical Triggers |
| :--- | :--- | :--- |
| `0` | **Success** | Command completed (including `--dry-run` or declined interactive confirmation) |
| `1` | **Sync Conflict** | Target OS or repository file changed since last sync without `--force`, or format mismatch requiring `dotler tidy` |
| `2` | **Config / Argument Error** | Invalid CLI flags, `TOML` syntax error, unknown `os-*` key, invalid rule attribute, missing group, or I/O error |
| `3` | **Security Blocked** | Path traversal (`..`), boundary or symlink escape, symlink inside repository, `.git` / `~/.config/dotler` target, or cross-group collision |
| `4` | **Auth / Lock Error** | Wrong passphrase or recovery mnemonic, `vault_id` mismatch, missing passphrase in non-interactive mode, or `dotler.lock` timeout |
