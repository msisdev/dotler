# Introduction

> **Warning: Experimental / Pre-Release**
> `dotler` is currently under active experimentation and has **not** been officially released yet. Commands, configuration formats, and behavior may change without notice.

**dotler** is a deterministic dotfile manager with selective encryption, symlink-free file synchronization, pure-Rust Git sharing, and built-in AI/MCP tooling.

A dotfile manager collects configuration files scattered across your file system into a single Git repository so you can version, share, and deploy them across machines without brittle symlink chains.

## Features

**Deterministic Configuration & Selection**
```toml
# dotler.toml

[ghostty]
os-nux = "~/.config/ghostty"
os-mac = "~/.config/ghostty"
os-win = "~/.config/ghostty"
files = """
*
!*.log
"""
```
- Declare device and OS target paths (`~` / `~/...` or project-local `.` / `./...`) and `.gitignore`-style selection rules in a single `./dotler.toml` ([Configuration & Selection Rules](./guide/configuration.md)).
- Organize nested workspaces with dotted sub-groups (`[vault.sleep]`) that derive OS paths automatically from their parent group.
- Validate configurations (`dotler check`), inspect 3-way sync state (`dotler status`), sync files (`dotler import` / `dotler export`), and reconcile formats or clean up orphans (`dotler tidy`) ([Syncing, Status & Tidy](./guide/sync-and-tidy.md)).

**Selective Encryption & Home Path Templates**
```toml
# dotler.toml

vault_id = "26ef..."
password_slot = "L0OX..."
recovery_slot = "1UKW..."

[gh]
os-nux = "~/.config/gh"
os-mac = "~/.config/gh"
os-win = "~/AppData/Roaming/GitHub CLI"
files = """
config.yml tpl
hosts.yml enc
tokens/* enc=full
"""
```
- Protect sensitive files in public repositories using envelope encryption (`XChaCha20-Poly1305` + `Argon2id`) with a 12-word recovery mnemonic (`dotler vault init`, `dotler vault rotate <password|recovery|key>`, `dotler vault recover`) ([Vault & Encryption](./guide/vault-and-encryption.md)).
- Choose content-only encryption (`enc` / `enc=cont` -> `.dotler.enc`) or full path-and-content encryption (`enc=full` -> `<32-hex>.dotler.fenc`) per rule.
- Share or align vaults across repositories and machines via `dotler vault from <file|git|url>`, backed by multi-vault OS keyring isolation (or opt out via `use_keyring = false`).
- Mark UTF-8 text files with `tpl` (combinable with `enc` or `enc=full`) for reversible `{{ $HOME }}` <-> OS home directory substitution across machines.

**Git Sharing (No `git` Binary Required)**
- Inspect, clone, and install dotfile groups from remote repositories (`gh:`/`github:`, `gl:`/`gitlab:`, `cb:`/`codeberg:`, `srht:`/`sourcehut:`, `bb:`/`bitbucket:`, or HTTPS URLs) using a built-in pure-Rust Git and HTTP engine ([Git & Remote Sharing](./guide/git-sharing.md)).
- `dotler git clone` clones all or selected groups (with optional `group:alias` renaming and automatic cross-vault re-keying).
- `dotler git install` deploys remote groups directly to your OS paths with automatic write-ahead backups and one-command rollback (`dotler git uninstall`).

**AI-Ready**
- One-shot operational briefing (`dotler ai`) and built-in onboarding hints in `dotler.toml` and `dotler init` ([AI Support](./getting-started/ai-support.md)).
- Structured JSON output (`--json`), non-destructive simulation (`--dry-run`), and deterministic exit codes (`0`–`4`) ([CLI & Exit Codes](./reference/cli.md)).
- Built-in Model Context Protocol server (`dotler mcp`) with zero-secret-leakage guardrails.

---
*This project was generated with AI.*
